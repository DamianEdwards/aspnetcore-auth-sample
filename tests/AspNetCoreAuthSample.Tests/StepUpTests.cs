using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AspNetCoreAuthSample.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;

namespace AspNetCoreAuthSample.Tests;

public sealed class StepUpTests
{
    private const string Manage = "/Account/Manage/";
    private const string Email = "sample@example.test";
    private const string Password = "Example-password-42!";

    [Fact]
    public async Task AuthenticatorSetupRendersAnInlineQrCodeAfterStepUp()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var gated = await browser.GetAsync(Manage + "EnableAuthenticator");
        Assert.Equal(Manage + "StepUp/mfa-management", Redirect(gated));
        using var verification = await VerifyAsync(browser, "mfa-management");
        Assert.Equal(Manage + "TwoFactorAuthentication", Redirect(verification));

        using var setup = await browser.GetAsync(Manage + "EnableAuthenticator");
        Assert.Equal(HttpStatusCode.OK, setup.StatusCode);
        Assert.True(setup.Headers.CacheControl?.NoStore);
        var html = await setup.Content.ReadAsStringAsync();
        Assert.Matches("<kbd>[a-z2-7 ]+</kbd>", html);
        var image = Regex.Match(html, "<img src=\"data:image/png;base64,([^\"]+)\"");
        Assert.True(image.Success, "The setup page should embed the QR image instead of linking to a QR service.");
        var png = Convert.FromBase64String(WebUtility.HtmlDecode(image.Groups[1].Value));
        Assert.Equal("89504E470D0A1A0A", Convert.ToHexString(png.AsSpan(0, 8)));
    }

    [Fact]
    public async Task CredentialGrantIsScopedAndExpires()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        foreach (var (page, query) in new[]
        {
            ("Passkeys", ""),
            ("RenamePasskey/example", ""),
            ("Email", "?destination=email"),
            ("ExternalLogins", "?destination=external"),
            ("SetPassword", "?destination=set-password")
        })
        {
            using var response = await browser.GetAsync(Manage + page);
            Assert.Equal(Manage + "StepUp/credentials" + query, Redirect(response));
        }

        using var creation = await PostAsync(browser, "/Account/PasskeyCreationOptions");
        Assert.Equal(HttpStatusCode.Forbidden, creation.StatusCode);

        using var activity = await VerifyAsync(browser, "recent-sign-ins");
        Assert.Equal(Manage + "RecentSignIns", Redirect(activity));
        using var unverified = await browser.GetAsync(Manage + "Passkeys");
        Assert.Equal(Manage + "StepUp/credentials", Redirect(unverified));
        using var verification = await VerifyAsync(browser, "credentials?destination=email");
        Assert.Equal(Manage + "Email", Redirect(verification));
        using var email = await browser.GetAsync(Manage + "Email");
        Assert.Equal(HttpStatusCode.OK, email.StatusCode);
        using var mfa = await browser.GetAsync(Manage + "TwoFactorAuthentication");
        Assert.Equal(Manage + "StepUp/mfa-management", Redirect(mfa));
        using var password = await browser.GetAsync(Manage + "ChangePassword");
        Assert.Equal(Manage + "StepUp/password-change", Redirect(password));

        app.Clock.Advance(TimeSpan.FromMinutes(5));
        using var expired = await browser.GetAsync(Manage + "Email");
        Assert.StartsWith(Manage + "StepUp/credentials", Redirect(expired));
    }

    [Fact]
    public async Task FreshUserVerifiedPasskeyAloneOpensCredentialManagement()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var point = key.ExportParameters(false).Q;
        byte[] credentialId = RandomNumberGenerator.GetBytes(32);
        // COSE EC2/ES256/P-256 public key.
        byte[] publicKey = [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20, .. point.X!,
            0x22, 0x58, 0x20, .. point.Y!];
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = (await users.FindByEmailAsync(Email))!;
            var stored = await users.AddOrUpdatePasskeyAsync(user,
                new UserPasskeyInfo(credentialId, publicKey, DateTimeOffset.UtcNow, 0, null, true, false, false, [], []));
            Assert.True(stored.Succeeded);
        }

        using var response = await PostAsync(browser, Manage + "CredentialPasskeyOptions");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var options = document.RootElement.GetProperty("options");
        Assert.Equal("required", options.GetProperty("userVerification").GetString());
        var clientData = JsonSerializer.SerializeToUtf8Bytes(new
        {
            type = "webauthn.get",
            challenge = options.GetProperty("challenge").GetString(),
            origin = "https://localhost"
        });
        // User present, user verified, and a signature count of 1.
        byte[] authData = [.. SHA256.HashData(Encoding.UTF8.GetBytes("localhost")), 5, 0, 0, 0, 1];
        var signature = key.SignData([.. authData, .. SHA256.HashData(clientData)], HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);
        var encodedId = WebEncoders.Base64UrlEncode(credentialId);
        var assertion = JsonSerializer.Serialize(new
        {
            id = encodedId, rawId = encodedId, type = "public-key", clientExtensionResults = new { },
            response = new
            {
                clientDataJSON = WebEncoders.Base64UrlEncode(clientData),
                authenticatorData = WebEncoders.Base64UrlEncode(authData),
                signature = WebEncoders.Base64UrlEncode(signature)
            }
        });
        var challengeId = document.RootElement.GetProperty("id").GetString()!;
        async Task<HttpResponseMessage> VerifyPasskeyAsync(string purpose) =>
            await PostAsync(browser, Manage + "StepUp/" + purpose, ("_handler", "step-up"),
                ("Input.Passkey.ChallengeId", challengeId), ("Input.Passkey.CredentialJson", assertion));
        using var result = await VerifyPasskeyAsync("credentials");
        Assert.Equal(Manage + "Passkeys", Redirect(result));
        using var protectedPage = await browser.GetAsync(Manage + "Passkeys");
        Assert.Equal(HttpStatusCode.OK, protectedPage.StatusCode);
        using var mfa = await browser.GetAsync(Manage + "TwoFactorAuthentication");
        Assert.Equal(Manage + "StepUp/mfa-management", Redirect(mfa));
        using var replay = await VerifyPasskeyAsync("credentials");
        Assert.Contains("passkey could not be verified", await replay.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task CredentialGrantStopsWorkingAfterSecurityStampChanges()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var verification = await VerifyAsync(browser, "credentials");
        Assert.Equal(Manage + "Passkeys", Redirect(verification));
        using var allowed = await browser.GetAsync(Manage + "Passkeys");
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);

        await using var scope = app.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        Assert.True((await users.UpdateSecurityStampAsync((await users.FindByEmailAsync(Email))!)).Succeeded);
        using var denied = await browser.GetAsync(Manage + "Passkeys");
        Assert.Equal(Manage + "StepUp/credentials", Redirect(denied));
    }

    [Fact]
    public async Task PasswordChangeGrantIsConsumedEvenWhenIdentityRejectsTheAttempt()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var verification = await VerifyAsync(browser, "password-change");
        var operation = Redirect(verification);
        Assert.StartsWith(Manage + "ChangePassword?operation=", operation);
        using var postWithoutGrant = await PostAsync(browser, Manage + "ChangePassword", ("_handler", "change-password"));
        Assert.Equal(HttpStatusCode.Forbidden, postWithoutGrant.StatusCode);

        async Task<HttpResponseMessage> SubmitAsync() => await PostAsync(browser, operation,
            ("_handler", "change-password"), ("Input.OldPassword", Password),
            ("Input.NewPassword", "lowercaseonly"), ("Input.ConfirmPassword", "lowercaseonly"));

        var submissions = await Task.WhenAll(SubmitAsync(), SubmitAsync());
        try
        {
            Assert.Single(submissions, response => response.StatusCode == HttpStatusCode.Redirect &&
                Redirect(response) == Manage + "StepUp/password-change");
            Assert.Single(submissions, response => response.StatusCode == HttpStatusCode.Forbidden);
        }
        finally
        {
            foreach (var response in submissions) response.Dispose();
        }
        using var consumed = await SubmitAsync();
        Assert.Equal(HttpStatusCode.Forbidden, consumed.StatusCode);
    }

    [Fact]
    public async Task SuccessfulPasswordChangeReplacesTheSignInCredential()
    {
        const string newPassword = "Changed-sample-password-56!";
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var verification = await VerifyAsync(browser, "password-change");
        var operation = Redirect(verification);
        using var changed = await PostAsync(browser, operation,
            ("_handler", "change-password"), ("Input.OldPassword", Password),
            ("Input.NewPassword", newPassword), ("Input.ConfirmPassword", newPassword));
        Assert.Equal(Manage.TrimEnd('/'), Redirect(changed));
        using var profile = await browser.GetAsync(Manage.TrimEnd('/'));
        Assert.Equal(HttpStatusCode.OK, profile.StatusCode);
        Assert.Contains("Your password has been changed", await profile.Content.ReadAsStringAsync());

        using var freshBrowser = app.CreateBrowser();
        using var oldSignIn = await LoginAsync(freshBrowser);
        Assert.Equal(HttpStatusCode.OK, oldSignIn.StatusCode);
        Assert.Contains("Invalid login attempt", await oldSignIn.Content.ReadAsStringAsync());
        using var newSignIn = await LoginAsync(freshBrowser, newPassword);
        Assert.Equal("/", Redirect(newSignIn));
    }

    [Fact]
    public async Task BrowserEnrollsPasskeyAndUsesItForCredentialStepUp()
    {
        using var app = new SampleApp();
        app.UseKestrel(0);
        using var client = app.CreateDefaultClient();
        await app.SeedUserAsync();

        using var playwright = await Playwright.CreateAsync();
        await using var browser = await playwright.Chromium.LaunchAsync();
        await using var context = await browser.NewContextAsync();
        var page = await context.NewPageAsync();
        var cdp = await context.NewCDPSessionAsync(page);
        await cdp.SendAsync("WebAuthn.enable");
        await cdp.SendAsync("WebAuthn.addVirtualAuthenticator", new Dictionary<string, object>
        {
            ["options"] = new
            {
                protocol = "ctap2",
                transport = "internal",
                hasResidentKey = true,
                hasUserVerification = true,
                isUserVerified = true,
                automaticPresenceSimulation = true
            }
        });

        var origin = new UriBuilder(client.BaseAddress!) { Host = "localhost" }.Uri;
        await page.GotoAsync(new Uri(origin, "/Account/Login").AbsoluteUri);
        await page.GetByLabel("Email").FillAsync(Email);
        await page.GetByLabel("Password", new() { Exact = true }).FillAsync(Password);
        await page.GetByRole(AriaRole.Button, new() { Name = "Log in", Exact = true }).ClickAsync();
        await Assertions.Expect(page).ToHaveURLAsync(origin.AbsoluteUri);

        async Task OpenPasskeysAsync() => await page.GotoAsync(new Uri(origin, Manage + "Passkeys").AbsoluteUri);

        await OpenPasskeysAsync();
        await Assertions.Expect(page).ToHaveURLAsync(new Uri(origin, Manage + "StepUp/credentials").AbsoluteUri);
        await page.GetByLabel("Current password").FillAsync(Password);
        await page.GetByRole(AriaRole.Button, new() { Name = "Verify", Exact = true }).ClickAsync();
        await Assertions.Expect(page).ToHaveURLAsync(new Uri(origin, Manage + "Passkeys").AbsoluteUri);
        await page.WaitForFunctionAsync("() => customElements.get('passkey-submit') !== undefined");
        await page.GetByRole(AriaRole.Button, new() { Name = "Add a new passkey" }).ClickAsync();
        var passkey = page.GetByRole(AriaRole.Button, new() { Name = "Delete", Exact = true });
        // Virtual authenticators may have no recognized default name.
        await Assertions.Expect(passkey.Or(page.GetByRole(AriaRole.Heading, new() { Name = "Enter a name for your passkey" })))
            .ToBeVisibleAsync();
        await OpenPasskeysAsync();
        await Assertions.Expect(passkey).ToHaveCountAsync(1);

        app.Clock.Advance(TimeSpan.FromMinutes(5));
        await OpenPasskeysAsync();
        await Assertions.Expect(page).ToHaveURLAsync(new Uri(origin, Manage + "StepUp/credentials").AbsoluteUri);
        await page.WaitForFunctionAsync("() => customElements.get('passkey-submit') !== undefined");
        await page.GetByRole(AriaRole.Button, new() { Name = "Verify with a passkey" }).ClickAsync();
        await Assertions.Expect(page).ToHaveURLAsync(new Uri(origin, Manage + "Passkeys").AbsoluteUri);
        await Assertions.Expect(passkey).ToHaveCountAsync(1);
    }

    [Fact]
    public async Task RecoverySignInOnlyAuthorizesReplacementAndRevokesOldFactors()
    {
        using var app = new SampleApp();
        using var browser = app.CreateBrowser();
        var oldFactors = (await app.SeedUserAsync(useMfa: true))!;
        using var login = await LoginAsync(browser);
        Assert.Contains("/Account/LoginWith2fa", Redirect(login));
        using var signIn = await PostAsync(browser, "/Account/LoginWithRecoveryCode",
            ("_handler", "login-with-recovery-code"), ("Input.RecoveryCode", oldFactors.RecoveryCodes[0]));
        Assert.Equal(Manage + "ReplaceAuthenticator", Redirect(signIn));
        using var replace = await browser.GetAsync(Manage + "ReplaceAuthenticator");
        Assert.Equal(HttpStatusCode.OK, replace.StatusCode);
        var html = await replace.Content.ReadAsStringAsync();
        Assert.Contains("new-authenticator-code", html);
        using var email = await browser.GetAsync(Manage + "Email");
        Assert.StartsWith(Manage + "StepUp/credentials", Redirect(email));
        using var disable = await browser.GetAsync(Manage + "Disable2fa");
        Assert.Equal(Manage + "StepUp/mfa-management", Redirect(disable));

        var key = Regex.Match(html, @"<kbd>([A-Z2-7]+)</kbd>", RegexOptions.IgnoreCase).Groups[1].Value;
        var token = Regex.Match(html, "name=\"Input.SetupToken\" value=\"([^\"]+)\"").Groups[1].Value;
        Assert.NotEmpty(key);
        Assert.NotEmpty(token);
        var code = SampleApp.GetAuthenticatorCode(key);
        using var rejected = await PostAsync(browser, Manage + "ReplaceAuthenticator",
            ("_handler", "replace-authenticator"), ("Input.SetupToken", token), ("Input.Code", "invalid"));
        Assert.Contains("authenticator code is incorrect", await rejected.Content.ReadAsStringAsync());
        using var replaced = await PostAsync(browser, Manage + "ReplaceAuthenticator",
            ("_handler", "replace-authenticator"), ("Input.SetupToken", token), ("Input.Code", code));
        Assert.Equal(HttpStatusCode.OK, replaced.StatusCode);
        Assert.Contains("Your new authenticator is enabled", await replaced.Content.ReadAsStringAsync());
        using var denied = await browser.GetAsync(Manage + "ReplaceAuthenticator");
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);

        using var activityPrompt = await browser.GetAsync(Manage + "StepUp/recent-sign-ins");
        var activityHtml = await activityPrompt.Content.ReadAsStringAsync();
        Assert.Contains("id=\"step-up-code\"", activityHtml);
        Assert.DoesNotContain("id=\"step-up-password\"", activityHtml);
        var passwordLink = GetRenderedLink(browser, activityHtml, "Use password instead");
        Assert.Equal(Manage + "StepUp/recent-sign-ins?method=password", passwordLink.PathAndQuery);

        using var invalidCode = await PostAsync(browser, Manage + "StepUp/recent-sign-ins",
            ("_handler", "step-up"), ("Input.Code", "invalid"), ("Input.Password", Password));
        Assert.Equal(HttpStatusCode.OK, invalidCode.StatusCode);
        Assert.Contains("The authenticator code is incorrect.", await invalidCode.Content.ReadAsStringAsync());

        using var passwordPrompt = await browser.GetAsync(passwordLink);
        var passwordHtml = await passwordPrompt.Content.ReadAsStringAsync();
        Assert.Contains("id=\"step-up-password\"", passwordHtml);
        Assert.DoesNotContain("id=\"step-up-code\"", passwordHtml);
        var authenticatorLink = GetRenderedLink(browser, passwordHtml, "Use authenticator code instead");
        Assert.Equal(Manage + "StepUp/recent-sign-ins?method=authenticator", authenticatorLink.PathAndQuery);
        using var authenticatorPrompt = await browser.GetAsync(authenticatorLink);
        Assert.Contains("id=\"step-up-code\"", await authenticatorPrompt.Content.ReadAsStringAsync());
        using var passwordVerification = await VerifyAsync(browser, "recent-sign-ins?method=password");
        Assert.Equal(Manage + "RecentSignIns", Redirect(passwordVerification));

        foreach (var purpose in new[] { "mfa-management", "password-change", "credentials" })
        {
            using var response = await VerifyAsync(browser, purpose + "?method=password");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var prompt = await response.Content.ReadAsStringAsync();
            Assert.Contains("id=\"step-up-password\"", prompt);
            Assert.Contains("id=\"step-up-code\"", prompt);
            Assert.DoesNotContain("Use password instead", prompt);
        }

        using var activity = await PostAsync(browser, Manage + "StepUp/recent-sign-ins",
            ("_handler", "step-up"), ("Input.Code", SampleApp.GetAuthenticatorCode(key)));
        Assert.Equal(Manage + "RecentSignIns", Redirect(activity));

        await using var scope = app.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = (await users.FindByEmailAsync(Email))!;
        Assert.Equal(key, await users.GetAuthenticatorKeyAsync(user));
        Assert.NotEqual(oldFactors.AuthenticatorKey, key);
        Assert.Equal(10, await users.CountRecoveryCodesAsync(user));

        // Use the unredeemed old code to distinguish rotation from single-use redemption.
        using var freshBrowser = app.CreateBrowser();
        using var passwordSignIn = await LoginAsync(freshBrowser);
        var twoFactor = Redirect(passwordSignIn);
        Assert.Contains("/Account/LoginWith2fa", twoFactor);
        using var oldRecovery = await PostAsync(freshBrowser, "/Account/LoginWithRecoveryCode",
            ("_handler", "login-with-recovery-code"), ("Input.RecoveryCode", oldFactors.RecoveryCodes[1]));
        Assert.Equal(HttpStatusCode.OK, oldRecovery.StatusCode);
        Assert.Contains("Invalid recovery code entered", await oldRecovery.Content.ReadAsStringAsync());
        using var newAuthenticator = await PostAsync(freshBrowser, twoFactor,
            ("_handler", "login-with-2fa"), ("Input.TwoFactorCode", SampleApp.GetAuthenticatorCode(key)));
        Assert.Equal("/", Redirect(newAuthenticator));
    }

    private static Uri GetRenderedLink(HttpClient browser, string html, string text)
    {
        var link = Regex.Match(html, $"""<a href="([^"]+)">\s*{Regex.Escape(text)}\s*</a>""");
        Assert.True(link.Success, $"Expected a link labeled '{text}'.");
        // The app's <base> element makes the browser resolve links against the app root.
        return new Uri(browser.BaseAddress!, WebUtility.HtmlDecode(link.Groups[1].Value));
    }

    private static async Task<HttpClient> SignInAsync(SampleApp app)
    {
        var browser = app.CreateBrowser();
        await app.SeedUserAsync();
        using var login = await LoginAsync(browser);
        Assert.Equal("/", Redirect(login));
        return browser;
    }

    private static Task<HttpResponseMessage> LoginAsync(HttpClient browser, string password = Password) =>
        PostAsync(browser, "/Account/Login", ("_handler", "login"),
            ("Input.Email", Email), ("Input.Password", password));

    private static Task<HttpResponseMessage> VerifyAsync(HttpClient browser, string purpose) =>
        PostAsync(browser, Manage + "StepUp/" + purpose, ("_handler", "step-up"), ("Input.Password", Password));

    private static async Task<HttpResponseMessage> PostAsync(HttpClient browser, string path,
        params (string Name, string Value)[] fields)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new FormUrlEncodedContent(fields.Select(field => KeyValuePair.Create(field.Name, field.Value)))
        };
        request.Headers.Add("Origin", browser.BaseAddress!.GetLeftPart(UriPartial.Authority));
        request.Headers.Add("Sec-Fetch-Site", "same-origin");
        return await browser.SendAsync(request);
    }

    private static string Redirect(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!;
        return location.IsAbsoluteUri ? location.PathAndQuery : location.OriginalString;
    }

    private sealed class SampleApp : WebApplicationFactory<Program>
    {
        private readonly string connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Guid.NewGuid().ToString("N"),
            Mode = SqliteOpenMode.Memory,
            Cache = SqliteCacheMode.Shared,
            Pooling = false
        }.ToString();
        private SqliteConnection? anchor;

        internal ManualClock Clock { get; } = new();

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(
                new Dictionary<string, string?> { ["ConnectionStrings:DefaultConnection"] = connectionString }));
            builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(Clock));
        }

        internal HttpClient CreateBrowser() => CreateClient(new()
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false
        });

        internal async Task<SeededFactors?> SeedUserAsync(bool useMfa = false)
        {
            anchor = new SqliteConnection(connectionString);
            await anchor.OpenAsync();
            await using var scope = Services.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<ApplicationDbContext>().Database.MigrateAsync();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = new ApplicationUser { UserName = Email, Email = Email, EmailConfirmed = true };
            var created = await users.CreateAsync(user, Password);
            Assert.True(created.Succeeded, string.Join("; ", created.Errors.Select(error => error.Description)));
            if (!useMfa) return null;
            Assert.True((await users.ResetAuthenticatorKeyAsync(user)).Succeeded);
            Assert.True((await users.SetTwoFactorEnabledAsync(user, true)).Succeeded);
            return new SeededFactors((await users.GetAuthenticatorKeyAsync(user))!,
                (await users.GenerateNewTwoFactorRecoveryCodesAsync(user, 2))!.ToArray());
        }

            internal sealed record SeededFactors(string AuthenticatorKey, string[] RecoveryCodes);

        internal static string GetAuthenticatorCode(string key)
        {
            var secret = Base32Decode(key);
            var counter = new byte[8];
            System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
            var hash = System.Security.Cryptography.HMACSHA1.HashData(secret, counter);
            var number = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(hash.AsSpan(hash[^1] & 15));
            return ((number & 0x7fffffff) % 1_000_000).ToString("D6");
        }

        private static byte[] Base32Decode(string input)
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            var bytes = new List<byte>();
            int buffer = 0, bits = 0;
            foreach (var character in input.ToUpperInvariant())
            {
                buffer = (buffer << 5) | alphabet.IndexOf(character);
                bits += 5;
                if (bits >= 8)
                {
                    bits -= 8;
                    bytes.Add((byte)(buffer >> bits));
                }
            }
            return bytes.ToArray();
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (disposing) anchor?.Dispose();
        }
    }

    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => now;
        internal void Advance(TimeSpan interval) => now += interval;
    }
}
