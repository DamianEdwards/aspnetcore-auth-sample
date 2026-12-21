using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AspNetCoreAuthSample.Data;
using Microsoft.AspNetCore.Authentication.BearerToken;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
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
        Assert.Equal(Manage + "StepUp/account-security", Redirect(gated));
        using var verification = await VerifyAsync(browser, "account-security");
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
    public async Task AccountSecurityGrantCoversAccountPagesButNotPasswordChangesAndExpires()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        foreach (var (page, query) in new[]
        {
            ("TwoFactorAuthentication", ""),
            ("GenerateRecoveryCodes", ""),
            ("RecentSignIns", "?destination=recent-sign-ins"),
            ("Passkeys", "?destination=passkeys"),
            ("RenamePasskey/example", "?destination=passkeys"),
            ("Email", "?destination=email"),
            ("ExternalLogins", "?destination=external"),
            ("SetPassword", "?destination=set-password")
        })
        {
            using var response = await browser.GetAsync(Manage + page);
            Assert.Equal(Manage + "StepUp/account-security" + query, Redirect(response));
        }

        using var creation = await PostAsync(browser, "/Account/PasskeyCreationOptions");
        Assert.Equal(HttpStatusCode.Forbidden, creation.StatusCode);

        // One verification opens every account security page, and returns to the one that asked for it.
        using var verification = await VerifyAsync(browser, "account-security?destination=email");
        Assert.Equal(Manage + "Email", Redirect(verification));
        foreach (var page in new[] { "Email", "Passkeys", "RecentSignIns", "TwoFactorAuthentication" })
        {
            using var allowed = await browser.GetAsync(Manage + page);
            Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        }
        using var password = await browser.GetAsync(Manage + "ChangePassword");
        Assert.Equal(Manage + "StepUp/password-change", Redirect(password));

        app.Clock.Advance(TimeSpan.FromMinutes(5));
        using var expired = await browser.GetAsync(Manage + "Email");
        Assert.StartsWith(Manage + "StepUp/account-security", Redirect(expired));
    }

    [Fact]
    public async Task FreshUserVerifiedPasskeyAloneAuthorizesAccountSecurityAndPasswordChanges()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var passkey = await TestPasskey.AddAsync(app);

        async Task<(string ChallengeId, string Assertion)> AssertPasskeyAsync(byte signCount)
        {
            using var response = await PostAsync(browser, Manage + "CredentialPasskeyOptions");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            var options = document.RootElement.GetProperty("options");
            Assert.Equal("required", options.GetProperty("userVerification").GetString());
            return (document.RootElement.GetProperty("id").GetString()!,
                passkey.CreateAssertion(options.GetProperty("challenge").GetString()!, signCount));
        }
        async Task<HttpResponseMessage> VerifyPasskeyAsync(string purpose, (string ChallengeId, string Assertion) passkey) =>
            await PostAsync(browser, Manage + "StepUp/" + purpose, ("_handler", "step-up"),
                ("Input.Passkey.ChallengeId", passkey.ChallengeId), ("Input.Passkey.CredentialJson", passkey.Assertion));

        var first = await AssertPasskeyAsync(1);
        using var result = await VerifyPasskeyAsync("account-security?destination=passkeys", first);
        Assert.Equal(Manage + "Passkeys", Redirect(result));
        foreach (var page in new[] { "Passkeys", "TwoFactorAuthentication", "RecentSignIns" })
        {
            using var protectedPage = await browser.GetAsync(Manage + page);
            Assert.Equal(HttpStatusCode.OK, protectedPage.StatusCode);
        }
        using var replay = await VerifyPasskeyAsync("account-security", first);
        Assert.Contains("passkey could not be verified", await replay.Content.ReadAsStringAsync());

        using var passwordChange = await VerifyPasskeyAsync("password-change", await AssertPasskeyAsync(2));
        Assert.StartsWith(Manage + "ChangePassword?operation=", Redirect(passwordChange));
    }

    [Fact]
    public async Task AccountSecurityGrantStopsWorkingAfterSecurityStampChanges()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var verification = await VerifyAsync(browser, "account-security?destination=passkeys");
        Assert.Equal(Manage + "Passkeys", Redirect(verification));
        using var allowed = await browser.GetAsync(Manage + "Passkeys");
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);

        await using var scope = app.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        Assert.True((await users.UpdateSecurityStampAsync((await users.FindByEmailAsync(Email))!)).Succeeded);
        using var denied = await browser.GetAsync(Manage + "Passkeys");
        Assert.Equal(Manage + "StepUp/account-security?destination=passkeys", Redirect(denied));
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
    public async Task BrowserEnrollsPasskeyAndUsesItForAccountSecurityStepUp()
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
        app.Clock.Advance(TimeSpan.FromMinutes(5));

        async Task OpenPasskeysAsync() => await page.GotoAsync(new Uri(origin, Manage + "Passkeys").AbsoluteUri);

        await OpenPasskeysAsync();
        await Assertions.Expect(page).ToHaveURLAsync(new Uri(origin, Manage + "StepUp/account-security?destination=passkeys").AbsoluteUri);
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
        await Assertions.Expect(page).ToHaveURLAsync(new Uri(origin, Manage + "StepUp/account-security?destination=passkeys").AbsoluteUri);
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
        Assert.StartsWith(Manage + "StepUp/account-security", Redirect(email));
        using var disable = await browser.GetAsync(Manage + "Disable2fa");
        Assert.Equal(Manage + "StepUp/account-security", Redirect(disable));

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

        // With MFA on, password-based step-up needs the password and an authenticator code; neither alone works.
        using var prompt = await browser.GetAsync(Manage + "StepUp/account-security?destination=recent-sign-ins");
        var promptHtml = await prompt.Content.ReadAsStringAsync();
        Assert.Contains("id=\"step-up-password\"", promptHtml);
        Assert.Contains("id=\"step-up-code\"", promptHtml);
        Assert.DoesNotContain("instead", promptHtml);
        foreach (var purpose in new[] { "account-security", "password-change" })
        {
            using var passwordOnly = await VerifyAsync(browser, purpose);
            Assert.Contains("The password or authenticator code is incorrect.", await passwordOnly.Content.ReadAsStringAsync());
            using var codeOnly = await PostAsync(browser, Manage + "StepUp/" + purpose,
                ("_handler", "step-up"), ("Input.Code", SampleApp.GetAuthenticatorCode(key)));
            Assert.Contains("The password or authenticator code is incorrect.", await codeOnly.Content.ReadAsStringAsync());
        }

        using var activity = await PostAsync(browser, Manage + "StepUp/account-security?destination=recent-sign-ins",
            ("_handler", "step-up"), ("Input.Password", Password), ("Input.Code", SampleApp.GetAuthenticatorCode(key)));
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

    [Fact]
    public async Task ConsoleHistoryRequiresBearerAndOnlyReturnsTheSignedInUsersHistory()
    {
        const string history = "/api/auth/login-history";
        const string status = "/api/auth/status";
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var client = app.CreateBrowser();
        foreach (var path in new[] { status, history, "/api/hello" })
        {
            using var anonymous = await client.GetAsync(path);
            Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
            using var cookieOnly = await browser.GetAsync(path);
            Assert.Equal(HttpStatusCode.Unauthorized, cookieOnly.StatusCode);
        }

        await using var scope = app.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        const string otherEmail = "other@example.test";
        Assert.True((await users.CreateAsync(new ApplicationUser
        {
            UserName = otherEmail, Email = otherEmail, EmailConfirmed = true
        }, Password)).Succeeded);

        async Task<AccessTokenResponse> LoginAsync(string email)
        {
            using var response = await client.PostAsJsonAsync("/api/identity/login", new { email, Password });
            response.EnsureSuccessStatusCode();
            Assert.True(response.Headers.CacheControl?.NoStore);
            var token = (await response.Content.ReadFromJsonAsync<AccessTokenResponse>())!;
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token.AccessToken);
            return token;
        }

        await LoginAsync(otherEmail);
        using var otherHistory = await client.GetAsync(history);
        Assert.Equal(HttpStatusCode.Unauthorized, otherHistory.StatusCode);

        // Identity API bearer tokens can't carry a step-up, so they can't read sign-in history, but they can call APIs
        // that only require a signed-in user.
        var token = await LoginAsync(Email);
        await AssertStepUpRequiredAsync(client, token.AccessToken);
        Assert.Equal(Email, (await SendApiAsync(client, token.AccessToken, HttpMethod.Get, "/api/hello"))
            .GetProperty("userName").GetString());
        using var status200 = await client.GetAsync(status);
        Assert.True(status200.Headers.CacheControl?.NoStore);

        app.Clock.Advance(TimeSpan.FromSeconds(token.ExpiresIn));
        using var expired = await client.GetAsync(status);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        using var refresh = await client.PostAsJsonAsync("/api/identity/refresh", new { token.RefreshToken });
        refresh.EnsureSuccessStatusCode();
        var renewed = (await refresh.Content.ReadFromJsonAsync<AccessTokenResponse>())!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", renewed.AccessToken);
        using var active = await client.GetAsync(status);
        Assert.Equal(HttpStatusCode.NoContent, active.StatusCode);

        using var gated = await browser.GetAsync(Manage + "RecentSignIns");
        Assert.Equal(Manage + "StepUp/account-security?destination=recent-sign-ins", Redirect(gated));
    }

    [Fact]
    public async Task SignInHistoryRecordsFailedAttemptsWithMethodAndClient()
    {
        const string wrongPassword = "Wrong-password-42!";
        using var app = new SampleApp();
        var factors = (await app.SeedUserAsync(useMfa: true))!;
        using var browser = app.CreateBrowser();
        using var api = CreateApiClient(app);

        using var badPassword = await LoginAsync(browser, wrongPassword);
        using var passwordStep = await LoginAsync(browser);
        var twoFactor = Redirect(passwordStep);
        var code = SampleApp.GetAuthenticatorCode(factors.AuthenticatorKey);
        using var badCode = await PostAsync(browser, twoFactor, ("_handler", "login-with-2fa"),
            ("Input.TwoFactorCode", ((int.Parse(code) + 1) % 1_000_000).ToString("D6")));
        using var signedIn = await PostAsync(browser, twoFactor, ("_handler", "login-with-2fa"),
            ("Input.TwoFactorCode", code));
        Assert.Equal("/", Redirect(signedIn));
        using var apiFailure = await api.PostAsJsonAsync("/api/identity/login", new { Email, Password = wrongPassword });
        Assert.Equal(HttpStatusCode.Unauthorized, apiFailure.StatusCode);
        var device = await OidcAsync(api, "/connect/device", HttpStatusCode.OK, ("client_id", ClientId));
        using var denied = await PostAsync(browser, "/connect/verify/decision",
            ("user_code", device.GetProperty("user_code").GetString()!), ("decision", "deny"));

        await using (var scope = app.Services.CreateAsyncScope())
        {
            var events = await scope.ServiceProvider.GetRequiredService<ApplicationDbContext>().SignInEvents
                .OrderBy(e => e.Id).Select(e => new { e.Outcome, e.Method, e.Client }).ToListAsync();
            Assert.Equal(
            [
                new { Outcome = SignInOutcome.WrongPassword, Method = SignInMethod.Password, Client = "Web app" },
                new { Outcome = SignInOutcome.WrongAuthenticatorCode, Method = SignInMethod.PasswordAndAuthenticator, Client = "Web app" },
                new { Outcome = SignInOutcome.Succeeded, Method = SignInMethod.PasswordAndAuthenticator, Client = "Web app" },
                new { Outcome = SignInOutcome.WrongPassword, Method = SignInMethod.Password, Client = "Identity API (bearer token)" },
                new { Outcome = SignInOutcome.Denied, Method = SignInMethod.DeviceFlow, Client = "ASP.NET Core auth sample CLI" }
            ], events);
        }

        // Step-up verification isn't a sign-in, so viewing the page doesn't add an entry.
        using var verified = await PostAsync(browser, Manage + "StepUp/account-security?destination=recent-sign-ins",
            ("_handler", "step-up"), ("Input.Password", Password), ("Input.Code", code));
        Assert.Equal(Manage + "RecentSignIns", Redirect(verified));
        using var page = await browser.GetAsync(Manage + "RecentSignIns");
        var html = await page.Content.ReadAsStringAsync();
        foreach (var text in new[] { "Wrong password", "Wrong authenticator code", "Password and authenticator code",
            "Identity API (bearer token)", "Denied by user", "Device code flow", "ASP.NET Core auth sample CLI" })
        {
            Assert.Contains(text, html);
        }
        Assert.Equal(5, Regex.Matches(html, "<time ").Count);
    }

    [Fact]
    public async Task SignInHistoryKeepsTheLatest50AttemptsFromThePast30Days()
    {
        using var app = new SampleApp();
        await app.SeedUserAsync();
        using var browser = app.CreateBrowser();
        async Task<int> CountAsync()
        {
            await using var scope = app.Services.CreateAsyncScope();
            return await scope.ServiceProvider.GetRequiredService<ApplicationDbContext>().SignInEvents.CountAsync();
        }

        for (var attempt = 0; attempt < 52; attempt++)
        {
            using var failed = await LoginAsync(browser, "Wrong-password-42!");
        }
        Assert.Equal(50, await CountAsync());

        app.Clock.Advance(TimeSpan.FromDays(30));
        using var signedIn = await LoginAsync(browser);
        Assert.Equal(1, await CountAsync());
    }

    [Fact]
    public async Task ConsoleLoginRequiresConfiguredMfaAndDoesNotExposeWebAccountOperations()
    {
        const string login = "/api/identity/login";
        using var app = new SampleApp();
        var factors = (await app.SeedUserAsync(useMfa: true))!;
        using var client = app.CreateClient(new()
        {
            BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false, HandleCookies = false
        });

        using var passwordOnly = await client.PostAsJsonAsync(login, new { Email, Password });
        Assert.Equal(HttpStatusCode.Unauthorized, passwordOnly.StatusCode);
        using var problem = JsonDocument.Parse(await passwordOnly.Content.ReadAsStringAsync());
        Assert.Equal("RequiresTwoFactor", problem.RootElement.GetProperty("detail").GetString());

        foreach (var query in new[] { "?useCookies=true", "?useSessionCookies=true" })
        {
            using var cookieLogin = await client.PostAsJsonAsync(login + query, new { Email, Password });
            Assert.Equal(HttpStatusCode.BadRequest, cookieLogin.StatusCode);
        }
        using var recovery = await client.PostAsJsonAsync(login,
            new { Email, Password, TwoFactorRecoveryCode = factors.RecoveryCodes[0] });
        Assert.Equal(HttpStatusCode.BadRequest, recovery.StatusCode);

        using var withCookie = new HttpRequestMessage(HttpMethod.Post, login)
        {
            Content = JsonContent.Create(new { Email, Password })
        };
        withCookie.Headers.Add("Cookie", "sample=remembered-browser");
        using var cookieRejected = await client.SendAsync(withCookie);
        Assert.Equal(HttpStatusCode.BadRequest, cookieRejected.StatusCode);

        using var mfa = await client.PostAsJsonAsync(login,
            new { Email, Password, TwoFactorCode = SampleApp.GetAuthenticatorCode(factors.AuthenticatorKey) });
        mfa.EnsureSuccessStatusCode();
        var token = (await mfa.Content.ReadFromJsonAsync<AccessTokenResponse>())!;
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token.AccessToken);
        using var blocked = await client.PostAsJsonAsync("/api/identity/manage/2fa", new { Enable = false });
        Assert.Equal(HttpStatusCode.Unauthorized, blocked.StatusCode);
        using var registration = await client.PostAsJsonAsync("/api/identity/register",
            new { Email = "new@example.test", Password });
        Assert.Equal(HttpStatusCode.NotFound, registration.StatusCode);
    }

    [Fact]
    public async Task DeviceFlowRequiresSignedInApprovalAndIssuesRevocableApiTokens()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var client = CreateApiClient(app);
        var device = await OidcAsync(client, "/connect/device", HttpStatusCode.OK,
            ("client_id", ClientId), ("scope", "openid offline_access"));
        var userCode = device.GetProperty("user_code").GetString()!;
        var deviceCode = device.GetProperty("device_code").GetString()!;
        Task<JsonElement> PollAsync(HttpStatusCode status) => OidcAsync(client, "/connect/token", status,
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"), ("device_code", deviceCode),
            ("client_id", ClientId));
        Assert.Equal("authorization_pending", (await PollAsync(HttpStatusCode.BadRequest)).GetProperty("error").GetString());

        var verification = "/connect/verify?user_code=" + Uri.EscapeDataString(userCode);
        using var anonymous = app.CreateBrowser();
        using var signInRequired = await anonymous.GetAsync(verification);
        Assert.StartsWith("/Account/Login", Redirect(signInRequired));
        using var page = await browser.GetAsync(verification);
        Assert.Contains("ASP.NET Core auth sample CLI", await page.Content.ReadAsStringAsync());
        Assert.Equal("DENY", page.Headers.GetValues("X-Frame-Options").Single());
        using var crossSite = new HttpRequestMessage(HttpMethod.Post, "/connect/verify/decision")
        {
            Content = new FormUrlEncodedContent([KeyValuePair.Create("user_code", userCode),
                KeyValuePair.Create("decision", "approve")])
        };
        crossSite.Headers.Add("Origin", "https://attacker.example");
        crossSite.Headers.Add("Sec-Fetch-Site", "cross-site");
        using var forged = await browser.SendAsync(crossSite);
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal("authorization_pending", (await PollAsync(HttpStatusCode.BadRequest)).GetProperty("error").GetString());

        using var approved = await PostAsync(browser, "/connect/verify/decision", ("user_code", userCode),
            ("decision", "approve"));
        Assert.Equal("/connect/verify?status=approved", Redirect(approved));
        var tokens = await PollAsync(HttpStatusCode.OK);
        await AssertStepUpRequiredAsync(client, tokens.GetProperty("access_token").GetString()!);

        var refreshToken = tokens.GetProperty("refresh_token").GetString()!;
        var refreshed = await OidcAsync(client, "/connect/token", HttpStatusCode.OK,
            ("grant_type", "refresh_token"), ("refresh_token", refreshToken), ("client_id", ClientId));
        await using var scope = app.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        Assert.True((await users.UpdateSecurityStampAsync((await users.FindByEmailAsync(Email))!)).Succeeded);
        var revoked = await OidcAsync(client, "/connect/token", HttpStatusCode.BadRequest, ("grant_type", "refresh_token"),
            ("refresh_token", refreshed.GetProperty("refresh_token").GetString()!), ("client_id", ClientId));
        Assert.Equal("invalid_grant", revoked.GetProperty("error").GetString());
    }

    [Fact]
    public async Task DeniedDeviceRequestCannotBeRedeemed()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var client = CreateApiClient(app);
        var device = await OidcAsync(client, "/connect/device", HttpStatusCode.OK, ("client_id", ClientId));
        var userCode = device.GetProperty("user_code").GetString()!;
        using var denied = await PostAsync(browser, "/connect/verify/decision", ("user_code", userCode),
            ("decision", "deny"));
        Assert.Equal("/connect/verify?status=denied", Redirect(denied));
        var result = await OidcAsync(client, "/connect/token", HttpStatusCode.BadRequest,
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device.GetProperty("device_code").GetString()!), ("client_id", ClientId));
        Assert.Equal("access_denied", result.GetProperty("error").GetString());
    }

    [Fact]
    public async Task AuthorizationCodeFlowRequiresSignInApprovalAndPkce()
    {
        const string redirectUri = "http://127.0.0.1:43123/callback";
        using var app = new SampleApp();
        await app.SeedUserAsync();
        using var passkey = await TestPasskey.AddAsync(app);
        using var browser = app.CreateBrowser();
        using var client = CreateApiClient(app);
        var verifier = Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        Dictionary<string, string> Parameters(string? pkce = "S256", string redirect = redirectUri,
            string? prompt = null) => new Dictionary<string, string?>
        {
            ["client_id"] = ClientId, ["response_type"] = "code", ["redirect_uri"] = redirect,
            ["scope"] = "openid offline_access", ["state"] = "sample-state", ["prompt"] = prompt,
            ["code_challenge"] = pkce is null ? null : challenge, ["code_challenge_method"] = pkce
        }.Where(pair => pair.Value is not null).ToDictionary(pair => pair.Key, pair => pair.Value!);
        string Authorize(Dictionary<string, string> parameters) => QueryHelpers.AddQueryString("/connect/authorize",
            parameters.Select(pair => KeyValuePair.Create(pair.Key, (string?)pair.Value)));
        Task<HttpResponseMessage> DecideAsync(string decision) => PostAsync(browser, "/connect/authorize",
            [.. Parameters().Select(pair => (pair.Key, pair.Value)), ("decision", decision)]);
        Dictionary<string, Microsoft.Extensions.Primitives.StringValues> Callback(HttpResponseMessage response)
        {
            var location = response.Headers.Location!;
            Assert.Equal(redirectUri, location.GetLeftPart(UriPartial.Path));
            var query = QueryHelpers.ParseQuery(location.Query);
            Assert.Equal("sample-state", query["state"]);
            Assert.Equal("https://localhost/", query["iss"]);
            return query;
        }

        using var anonymous = await browser.GetAsync(Authorize(Parameters()));
        var login = Redirect(anonymous);
        Assert.StartsWith("/Account/Login", login);
        Assert.Contains(Uri.EscapeDataString("/connect/authorize?"), login);
        using var signIn = await LoginAsync(browser);

        using var unregistered = await browser.GetAsync(Authorize(Parameters(redirect: "http://example.test/callback")));
        Assert.Equal(HttpStatusCode.BadRequest, unregistered.StatusCode);
        using var withoutPkce = await browser.GetAsync(Authorize(Parameters(pkce: null)));
        Assert.Equal(HttpStatusCode.BadRequest, withoutPkce.StatusCode);
        Assert.Contains("code_challenge", await withoutPkce.Content.ReadAsStringAsync());

        // A signed-in user still has to approve each request, so tokens are never issued silently.
        using var silent = await browser.GetAsync(Authorize(Parameters(prompt: "none")));
        Assert.Equal("consent_required", Callback(silent)["error"]);
        using var authorize = await browser.GetAsync(Authorize(Parameters()));
        var consentUrl = Redirect(authorize);
        Assert.StartsWith("/connect/consent?", consentUrl);
        using var consent = await browser.GetAsync(consentUrl);
        Assert.Equal(HttpStatusCode.OK, consent.StatusCode);
        Assert.Equal("DENY", consent.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("frame-ancestors 'none'", consent.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Contains("ASP.NET Core auth sample CLI", await consent.Content.ReadAsStringAsync());

        using var crossSite = new HttpRequestMessage(HttpMethod.Post, "/connect/authorize")
        {
            Content = new FormUrlEncodedContent(Parameters().Append(KeyValuePair.Create("decision", "approve")))
        };
        crossSite.Headers.Add("Origin", "https://attacker.example");
        crossSite.Headers.Add("Sec-Fetch-Site", "cross-site");
        using var forged = await browser.SendAsync(crossSite);
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        using var denied = await DecideAsync("deny");
        Assert.Equal("access_denied", Callback(denied)["error"]);

        async Task<string> GetCodeAsync()
        {
            using var approved = await DecideAsync("approve");
            return Callback(approved)["code"]!;
        }
        Task<JsonElement> RedeemAsync(string code, string codeVerifier, HttpStatusCode status) =>
            OidcAsync(client, "/connect/token", status, ("grant_type", "authorization_code"), ("code", code),
                ("redirect_uri", redirectUri), ("client_id", ClientId), ("code_verifier", codeVerifier));

        var wrongVerifier = await RedeemAsync(await GetCodeAsync(), Base64UrlEncode(RandomNumberGenerator.GetBytes(32)),
            HttpStatusCode.BadRequest);
        Assert.Equal("invalid_grant", wrongVerifier.GetProperty("error").GetString());
        var code = await GetCodeAsync();
        var tokens = await RedeemAsync(code, verifier, HttpStatusCode.OK);
        await AssertStepUpRequiredAsync(client, tokens.GetProperty("access_token").GetString()!);
        var replay = await RedeemAsync(code, verifier, HttpStatusCode.BadRequest);
        Assert.Equal("invalid_grant", replay.GetProperty("error").GetString());
    }

    [Fact]
    public async Task OidcTokensStopWorkingAfterLockoutOrRevocation()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var client = CreateApiClient(app);
        var device = await OidcAsync(client, "/connect/device", HttpStatusCode.OK,
            ("client_id", ClientId), ("scope", "openid offline_access"));
        using var approved = await PostAsync(browser, "/connect/verify/decision",
            ("user_code", device.GetProperty("user_code").GetString()!), ("decision", "approve"));
        var tokens = await OidcAsync(client, "/connect/token", HttpStatusCode.OK,
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device.GetProperty("device_code").GetString()!), ("client_id", ClientId));
        var accessToken = tokens.GetProperty("access_token").GetString()!;
        var refreshToken = tokens.GetProperty("refresh_token").GetString()!;
        async Task<HttpStatusCode> RevokeAsync(string token, string hint)
        {
            using var response = await client.PostAsync("/connect/revoke", new FormUrlEncodedContent(
            [
                KeyValuePair.Create("token", token), KeyValuePair.Create("token_type_hint", hint),
                KeyValuePair.Create("client_id", ClientId)
            ]));
            return response.StatusCode;
        }
        async Task<HttpStatusCode> StatusAsync()
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/api/auth/status");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
            using var response = await client.SendAsync(request);
            return response.StatusCode;
        }

        Assert.Equal(HttpStatusCode.NoContent, await StatusAsync());
        Task<JsonElement> RefreshAsync(HttpStatusCode status) => OidcAsync(client, "/connect/token", status,
            ("grant_type", "refresh_token"), ("refresh_token", refreshToken), ("client_id", ClientId));
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = (await users.FindByEmailAsync(Email))!;
            Assert.True((await users.SetLockoutEndDateAsync(user, DateTimeOffset.UtcNow.AddHours(1))).Succeeded);
            Assert.Equal("invalid_grant", (await RefreshAsync(HttpStatusCode.BadRequest)).GetProperty("error").GetString());
            Assert.True((await users.SetLockoutEndDateAsync(user, null)).Succeeded);
        }

        Assert.Equal(HttpStatusCode.OK, await RevokeAsync(refreshToken, "refresh_token"));
        Assert.Equal("invalid_grant", (await RefreshAsync(HttpStatusCode.BadRequest)).GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.OK, await RevokeAsync(accessToken, "access_token"));
        Assert.Equal(HttpStatusCode.Unauthorized, await StatusAsync());
        // Revoking again succeeds, so a repeated logout doesn't fail (RFC 7009).
        Assert.Equal(HttpStatusCode.OK, await RevokeAsync(refreshToken, "refresh_token"));
    }

    [Fact]
    public async Task OidcClientsStepUpThroughTheWebPageToReadSignInHistory()
    {
        const string redirectUri = "http://127.0.0.1:43123/callback";
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var client = CreateApiClient(app);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            Assert.True((await users.CreateAsync(new ApplicationUser
            {
                UserName = "other@example.test", Email = "other@example.test", EmailConfirmed = true
            }, Password)).Succeeded);
        }
        using var otherLogin = await client.PostAsJsonAsync("/api/identity/login",
            new { Email = "other@example.test", Password });
        otherLogin.EnsureSuccessStatusCode();

        // Browser flow: acr_values sends the user to the web step-up page, which also approves the sign-in.
        var verifier = Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var parameters = new Dictionary<string, string>
        {
            ["client_id"] = ClientId, ["response_type"] = "code", ["redirect_uri"] = redirectUri,
            ["scope"] = "openid offline_access", ["state"] = "sample-state", ["code_challenge_method"] = "S256",
            ["code_challenge"] = Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            ["acr_values"] = AccountSecurityAcr, ["max_age"] = "300"
        };
        using var authorize = await browser.GetAsync(QueryHelpers.AddQueryString("/connect/authorize",
            parameters.Select(pair => KeyValuePair.Create(pair.Key, (string?)pair.Value))));
        var stepUp = Redirect(authorize);
        Assert.StartsWith(Manage + "StepUp/account-security?request=", stepUp);
        using var stepUpPage = await browser.GetAsync(stepUp);
        var stepUpHtml = await stepUpPage.Content.ReadAsStringAsync();
        Assert.Contains("Verify and approve sign-in", stepUpHtml);
        Assert.Contains("ASP.NET Core auth sample CLI", stepUpHtml);
        Assert.Contains("view your recent sign-in activity", stepUpHtml);
        Assert.Equal("DENY", stepUpPage.Headers.GetValues("X-Frame-Options").Single());
        using var verified = await VerifyAsync(browser, stepUp[(Manage + "StepUp/").Length..]);
        var resumed = Redirect(verified);
        Assert.StartsWith("/connect/authorize?", resumed);
        // No separate approval page: the authorization request completes with a code.
        using var approved = await browser.GetAsync(resumed);
        Assert.Equal(HttpStatusCode.Redirect, approved.StatusCode);
        Assert.Equal(redirectUri, approved.Headers.Location!.GetLeftPart(UriPartial.Path));
        var code = QueryHelpers.ParseQuery(approved.Headers.Location!.Query)["code"].ToString();
        // The approval is single-use; a replay gets the normal approval page.
        using var replayed = await browser.GetAsync(resumed);
        var consentPage = Redirect(replayed);
        Assert.StartsWith("/connect/consent?", consentPage);
        Assert.DoesNotContain("approval=", consentPage);
        var browserTokens = await OidcAsync(client, "/connect/token", HttpStatusCode.OK,
            ("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirectUri),
            ("client_id", ClientId), ("code_verifier", verifier));
        var browserToken = browserTokens.GetProperty("access_token").GetString()!;
        await AssertHistoryAsync(client, browserToken, "BrowserFlow");
        Assert.DoesNotContain(await GetHistoryAsync(client, browserToken),
            entry => entry.GetProperty("client").GetString() == "Identity API (bearer token)");

        // Refreshing doesn't extend a step-up, but the token still works for APIs that need only a signed-in user.
        var refreshed = await OidcAsync(client, "/connect/token", HttpStatusCode.OK, ("grant_type", "refresh_token"),
            ("refresh_token", browserTokens.GetProperty("refresh_token").GetString()!), ("client_id", ClientId));
        await AssertStepUpRequiredAsync(client, refreshed.GetProperty("access_token").GetString()!);
        Assert.Equal(Email, (await SendApiAsync(client, refreshed.GetProperty("access_token").GetString()!,
            HttpMethod.Get, "/api/hello")).GetProperty("userName").GetString());

        // Device flow: once the verification expires, approval requires stepping up again.
        app.Clock.Advance(TimeSpan.FromMinutes(5));
        await AssertStepUpRequiredAsync(client, browserToken);
        var device = await OidcAsync(client, "/connect/device", HttpStatusCode.OK, ("client_id", ClientId),
            ("scope", "openid offline_access"), ("acr_values", AccountSecurityAcr), ("max_age", "300"));
        var userCode = device.GetProperty("user_code").GetString()!;
        var verification = "/connect/verify?user_code=" + Uri.EscapeDataString(userCode);
        using var page = await browser.GetAsync(verification);
        stepUp = Redirect(page);
        Assert.StartsWith(Manage + "StepUp/account-security?request=", stepUp);
        using var deviceStepUpPage = await browser.GetAsync(stepUp);
        Assert.Contains(userCode, await deviceStepUpPage.Content.ReadAsStringAsync());
        using var deviceVerified = await VerifyAsync(browser, stepUp[(Manage + "StepUp/").Length..]);
        var deviceResumed = Redirect(deviceVerified);
        Assert.StartsWith("/connect/verify/decision?user_code=", deviceResumed);
        using var deviceApproved = await browser.GetAsync(deviceResumed);
        Assert.Equal("/connect/verify?status=approved", Redirect(deviceApproved));
        var deviceTokens = await OidcAsync(client, "/connect/token", HttpStatusCode.OK,
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device.GetProperty("device_code").GetString()!), ("client_id", ClientId));
        var deviceToken = deviceTokens.GetProperty("access_token").GetString()!;
        await AssertHistoryAsync(client, deviceToken, "DeviceFlow");

        // A password or MFA change (a new security stamp) cancels the step-up, as it does for web grants.
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            Assert.True((await users.UpdateSecurityStampAsync((await users.FindByEmailAsync(Email))!)).Succeeded);
        }
        await AssertStepUpRequiredAsync(client, deviceToken);
    }

    [Fact]
    public async Task OidcClientsStepUpForFreshnessBasedAccountManagement()
    {
        using var app = new SampleApp();
        var factors = (await app.SeedUserAsync(useMfa: true))!;
        using var browser = app.CreateBrowser();
        using var client = CreateApiClient(app);
        using var passwordStep = await LoginAsync(browser);
        using var signedIn = await PostAsync(browser, Redirect(passwordStep), ("_handler", "login-with-2fa"),
            ("Input.TwoFactorCode", SampleApp.GetAuthenticatorCode(factors.AuthenticatorKey)));
        Assert.Equal("/", Redirect(signedIn));
        app.Clock.Advance(TimeSpan.FromMinutes(5));

        async Task<string> StepUpWithDeviceAsync(string acr, string segment, string expectedAccess,
            params (string Name, string Value)[] factorFields)
        {
            var device = await OidcAsync(client, "/connect/device", HttpStatusCode.OK, ("client_id", ClientId),
                ("scope", "openid offline_access"), ("acr_values", acr), ("max_age", "300"));
            var userCode = device.GetProperty("user_code").GetString()!;
            var verification = "/connect/verify?user_code=" + Uri.EscapeDataString(userCode);
            using var page = await browser.GetAsync(verification);
            var stepUp = Redirect(page);
            Assert.StartsWith($"{Manage}StepUp/{segment}?request=", stepUp);
            using var stepUpPage = await browser.GetAsync(stepUp);
            Assert.Contains(expectedAccess, await stepUpPage.Content.ReadAsStringAsync());
            using var verified = await PostAsync(browser, stepUp, [("_handler", "step-up"), .. factorFields]);
            using var approved = await browser.GetAsync(Redirect(verified));
            Assert.Equal("/connect/verify?status=approved", Redirect(approved));
            return (await OidcAsync(client, "/connect/token", HttpStatusCode.OK,
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", device.GetProperty("device_code").GetString()!), ("client_id", ClientId)))
                .GetProperty("access_token").GetString()!;
        }

        // One verification (the password plus, with MFA on, an authenticator code, as on the web page) covers every
        // account security endpoint.
        var token = await StepUpWithDeviceAsync(AccountSecurityAcr, "account-security", "generate new recovery codes",
            ("Input.Password", Password), ("Input.Code", SampleApp.GetAuthenticatorCode(factors.AuthenticatorKey)));
        var status = await SendApiAsync(client, token, HttpMethod.Get, "/api/account/mfa");
        Assert.True(status.GetProperty("twoFactorEnabled").GetBoolean());
        Assert.Equal(2, status.GetProperty("recoveryCodesLeft").GetInt32());

        // Freshness: the same verification authorizes further calls until it expires.
        var codes = (await SendApiAsync(client, token, HttpMethod.Post, "/api/account/mfa/recovery-codes"))
            .GetProperty("codes").EnumerateArray().Select(code => code.GetString()).ToArray();
        Assert.Equal(10, codes.Length);
        Assert.DoesNotContain(factors.RecoveryCodes[0], codes);
        Assert.Equal(10, (await SendApiAsync(client, token, HttpMethod.Get, "/api/account/mfa"))
            .GetProperty("recoveryCodesLeft").GetInt32());
        var credentials = await SendApiAsync(client, token, HttpMethod.Get, "/api/account/credentials");
        Assert.True(credentials.GetProperty("hasPassword").GetBoolean());
        Assert.Empty(credentials.GetProperty("passkeys").EnumerateArray());
        Assert.Empty(credentials.GetProperty("externalLogins").EnumerateArray());
        Assert.NotEmpty(await GetHistoryAsync(client, token));

        app.Clock.Advance(TimeSpan.FromMinutes(5));
        await AssertStepUpRequiredAsync(client, token, "/api/account/mfa");
        await AssertStepUpRequiredAsync(client, token, "/api/account/credentials");
        await AssertStepUpRequiredAsync(client, token);
    }

    [Fact]
    public async Task CombinedStepUpApprovalsAreBoundToTheirSessionUserAndRequest()
    {
        const string redirectUri = "http://127.0.0.1:43123/callback";
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var client = CreateApiClient(app);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            Assert.True((await users.CreateAsync(new ApplicationUser
            {
                UserName = "other@example.test", Email = "other@example.test", EmailConfirmed = true
            }, Password)).Succeeded);
        }
        using var otherUser = app.CreateBrowser();
        using var otherUserLogin = await PostAsync(otherUser, "/Account/Login", ("_handler", "login"),
            ("Input.Email", "other@example.test"), ("Input.Password", Password));
        Assert.Equal("/", Redirect(otherUserLogin));
        using var otherSession = app.CreateBrowser();
        using var otherSessionLogin = await LoginAsync(otherSession);
        Assert.Equal("/", Redirect(otherSessionLogin));
        app.Clock.Advance(TimeSpan.FromMinutes(5));
        const string invalidRequest = "This sign-in request is invalid or has expired";

        static string AuthorizeUrl(string state) => QueryHelpers.AddQueryString("/connect/authorize",
            new Dictionary<string, string?>
            {
                ["client_id"] = ClientId, ["response_type"] = "code", ["redirect_uri"] = redirectUri,
                ["scope"] = "openid", ["state"] = state, ["code_challenge_method"] = "S256",
                ["code_challenge"] = Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(state))),
                ["acr_values"] = AccountSecurityAcr
            });

        // Only the session that started the sign-in can see or decide it, and only for the requested purpose.
        using var authorize = await browser.GetAsync(AuthorizeUrl("first"));
        var stepUp = Redirect(authorize);
        foreach (var intruder in new[] { otherUser, otherSession })
        {
            using var intruderPage = await intruder.GetAsync(stepUp);
            var intruderHtml = await intruderPage.Content.ReadAsStringAsync();
            Assert.Contains(invalidRequest, intruderHtml);
            Assert.DoesNotContain("ASP.NET Core auth sample CLI", intruderHtml);
            using var intruderDeny = await PostAsync(intruder, stepUp, ("_handler", "deny-sign-in"));
            Assert.NotEqual(HttpStatusCode.Redirect, intruderDeny.StatusCode);
        }
        using var wrongPurpose = await browser.GetAsync(stepUp.Replace("account-security", "password-change"));
        Assert.Contains(invalidRequest, await wrongPurpose.Content.ReadAsStringAsync());

        // Denying from the combined page denies the sign-in. A denial can't be decided again or replayed, and doesn't
        // count as verification.
        using var denied = await PostAsync(browser, stepUp, ("_handler", "deny-sign-in"));
        var deniedResume = Redirect(denied);
        using var deniedResult = await browser.GetAsync(deniedResume);
        Assert.Equal("access_denied", QueryHelpers.ParseQuery(deniedResult.Headers.Location!.Query)["error"]);
        using var decidedAgain = await browser.GetAsync(stepUp);
        Assert.Contains(invalidRequest, await decidedAgain.Content.ReadAsStringAsync());
        using var deniedReplay = await browser.GetAsync(deniedResume);
        Assert.StartsWith(Manage + "StepUp/account-security?request=", Redirect(deniedReplay));

        // Device flow: the decision endpoint acts on GET only with a decision from the combined page.
        var device = await OidcAsync(client, "/connect/device", HttpStatusCode.OK, ("client_id", ClientId),
            ("scope", "openid"), ("acr_values", AccountSecurityAcr));
        var userCode = Uri.EscapeDataString(device.GetProperty("user_code").GetString()!);
        using var unapproved = await browser.GetAsync("/connect/verify/decision?user_code=" + userCode);
        Assert.Equal("/connect/verify?user_code=" + userCode, Redirect(unapproved));
        using var devicePage = await browser.GetAsync("/connect/verify?user_code=" + userCode);
        var deviceStepUp = Redirect(devicePage);
        Assert.StartsWith(Manage + "StepUp/account-security?request=", deviceStepUp);
        using var deviceDenied = await PostAsync(browser, deviceStepUp, ("_handler", "deny-sign-in"));
        using var deviceDeniedResult = await browser.GetAsync(Redirect(deviceDenied));
        Assert.Equal("/connect/verify?status=denied", Redirect(deviceDeniedResult));
        Assert.Equal("access_denied", (await OidcAsync(client, "/connect/token", HttpStatusCode.BadRequest,
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device.GetProperty("device_code").GetString()!), ("client_id", ClientId)))
            .GetProperty("error").GetString());

        // An approval completes only the request it was made for, in the session that made it.
        using var second = await browser.GetAsync(AuthorizeUrl("second"));
        using var verified = await VerifyAsync(browser, Redirect(second)[(Manage + "StepUp/").Length..]);
        var resumed = Redirect(verified);
        using var tampered = await browser.GetAsync(resumed.Replace("state=second", "state=tampered"));
        Assert.StartsWith("/connect/consent?", Redirect(tampered));
        using var fromOtherSession = await otherSession.GetAsync(resumed);
        Assert.StartsWith(Manage + "StepUp/account-security?request=", Redirect(fromOtherSession));
        using var approved = await browser.GetAsync(resumed);
        Assert.Equal(redirectUri, approved.Headers.Location!.GetLeftPart(UriPartial.Path));
        Assert.Equal("second", QueryHelpers.ParseQuery(approved.Headers.Location!.Query)["state"]);
    }

    [Fact]
    public async Task PasskeySignInCountsAsAccountSecurityVerificationForFiveMinutes()
    {
        using var app = new SampleApp();
        await app.SeedUserAsync();
        using var passkey = await TestPasskey.AddAsync(app);
        using var browser = app.CreateBrowser();
        using var login = await PasskeySignInAsync(browser, passkey);
        Assert.Equal("/", Redirect(login));

        foreach (var page in new[] { "TwoFactorAuthentication", "EnableAuthenticator", "Passkeys", "RecentSignIns" })
        {
            using var allowed = await browser.GetAsync(Manage + page);
            Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        }
        using var password = await browser.GetAsync(Manage + "ChangePassword");
        Assert.Equal(Manage + "StepUp/password-change", Redirect(password));

        app.Clock.Advance(TimeSpan.FromMinutes(5));
        using var expired = await browser.GetAsync(Manage + "Passkeys");
        Assert.Equal(Manage + "StepUp/account-security?destination=passkeys", Redirect(expired));
    }

    [Fact]
    public async Task PasswordSignInsDoNotCountAsAccountSecurityVerification()
    {
        using var app = new SampleApp();
        await app.SeedUserAsync();
        using var passwordOnly = app.CreateBrowser();
        using var passwordLogin = await LoginAsync(passwordOnly);
        Assert.Equal("/", Redirect(passwordLogin));
        using var passwordGated = await passwordOnly.GetAsync(Manage + "Passkeys");
        Assert.Equal(Manage + "StepUp/account-security?destination=passkeys", Redirect(passwordGated));

        // A phishing proxy can relay an authenticator code as easily as a password, so MFA sign-ins don't count either.
        using var mfaApp = new SampleApp();
        var factors = (await mfaApp.SeedUserAsync(useMfa: true))!;
        using var mfa = mfaApp.CreateBrowser();
        using var passwordStep = await LoginAsync(mfa);
        using var signedIn = await PostAsync(mfa, Redirect(passwordStep), ("_handler", "login-with-2fa"),
            ("Input.TwoFactorCode", SampleApp.GetAuthenticatorCode(factors.AuthenticatorKey)));
        Assert.Equal("/", Redirect(signedIn));
        using var mfaGated = await mfa.GetAsync(Manage + "TwoFactorAuthentication");
        Assert.Equal(Manage + "StepUp/account-security", Redirect(mfaGated));
    }

    [Fact]
    public async Task VerifyingWithoutMfaKeepsTheGrantWhenAuthenticatorSetupCreatesTheKey()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var verified = await VerifyAsync(browser, "account-security");
        using var setup = await browser.GetAsync(Manage + "EnableAuthenticator");
        Assert.Equal(HttpStatusCode.OK, setup.StatusCode);
        // Creating the setup key mustn't change the security stamp, which would cancel the grant.
        using var stillAllowed = await browser.GetAsync(Manage + "Passkeys");
        Assert.Equal(HttpStatusCode.OK, stillAllowed.StatusCode);
    }
    [Fact]
    public async Task ClientStepUpNeedsOnlyOneSignInWhenTheBrowserIsSignedOut()
    {
        const string redirectUri = "http://127.0.0.1:43123/callback";
        using var app = new SampleApp();
        await app.SeedUserAsync();
        using var passkey = await TestPasskey.AddAsync(app);
        using var browser = app.CreateBrowser();
        using var client = CreateApiClient(app);
        var verifier = Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var parameters = new Dictionary<string, string>
        {
            ["client_id"] = ClientId, ["response_type"] = "code", ["redirect_uri"] = redirectUri,
            ["scope"] = "openid", ["state"] = "sample-state", ["code_challenge_method"] = "S256",
            ["code_challenge"] = Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            ["acr_values"] = AccountSecurityAcr, ["max_age"] = "300"
        };
        using var authorize = await browser.GetAsync(QueryHelpers.AddQueryString("/connect/authorize",
            parameters.Select(pair => KeyValuePair.Create(pair.Key, (string?)pair.Value))));
        var loginPage = Redirect(authorize);
        Assert.StartsWith("/Account/Login", loginPage);
        using var signIn = await PasskeySignInAsync(browser, passkey, loginPage);
        using var resumed = await browser.GetAsync(Redirect(signIn));

        // The passkey sign-in satisfies the step-up, so the user only approves the app; there's no second verification.
        var consentPage = Redirect(resumed);
        Assert.StartsWith("/connect/consent?", consentPage);
        using var consent = await browser.GetAsync(consentPage);
        Assert.Contains("view your recent sign-in activity", await consent.Content.ReadAsStringAsync());
        using var approved = await PostAsync(browser, "/connect/authorize",
            [.. parameters.Select(pair => (pair.Key, pair.Value)), ("decision", "approve")]);
        var code = QueryHelpers.ParseQuery(approved.Headers.Location!.Query)["code"].ToString();
        var tokens = await OidcAsync(client, "/connect/token", HttpStatusCode.OK,
            ("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirectUri),
            ("client_id", ClientId), ("code_verifier", verifier));
        Assert.NotEmpty(await GetHistoryAsync(client, tokens.GetProperty("access_token").GetString()!));
    }

    [Fact]
    public async Task PersonalDataDownloadRequiresVerificationAndOmitsTheAuthenticatorKey()
    {
        using var app = new SampleApp();
        await app.SeedUserAsync();
        string authenticatorKey;
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = (await users.FindByEmailAsync(Email))!;
            Assert.True((await users.ResetAuthenticatorKeyAsync(user)).Succeeded);
            authenticatorKey = (await users.GetAuthenticatorKeyAsync(user))!;
        }
        using var browser = app.CreateBrowser();
        using var login = await LoginAsync(browser);
        Assert.Equal("/", Redirect(login));
        app.Clock.Advance(TimeSpan.FromMinutes(5));

        using var page = await browser.GetAsync(Manage + "PersonalData");
        Assert.Contains("Verify to download", await page.Content.ReadAsStringAsync());
        using var blocked = await PostAsync(browser, Manage + "DownloadPersonalData");
        Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);

        using var verified = await PostAsync(browser, Manage + "StepUp/account-security?destination=personal-data",
            ("_handler", "step-up"), ("Input.Password", Password));
        Assert.Equal(Manage + "PersonalData", Redirect(verified));
        using var download = await PostAsync(browser, Manage + "DownloadPersonalData");
        Assert.Equal(HttpStatusCode.OK, download.StatusCode);
        Assert.True(download.Headers.CacheControl?.NoStore);
        var json = await download.Content.ReadAsStringAsync();
        Assert.Contains(Email, json);
        Assert.DoesNotContain(authenticatorKey, json);
        Assert.DoesNotContain("Authenticator", json);
    }

    [Fact]
    public async Task AccountDeletionRequiresItsOwnOneTimeVerification()
    {
        using var app = new SampleApp();
        using var browser = await SignInAsync(app);
        using var gated = await browser.GetAsync(Manage + "DeletePersonalData");
        Assert.Equal(Manage + "StepUp/account-deletion", Redirect(gated));

        // The account security grant doesn't cover deleting the account.
        using var accountSecurity = await VerifyAsync(browser, "account-security");
        using var stillGated = await browser.GetAsync(Manage + "DeletePersonalData");
        Assert.Equal(Manage + "StepUp/account-deletion", Redirect(stillGated));
        using var withoutGrant = await PostAsync(browser, Manage + "DeletePersonalData", ("_handler", "delete-user"));
        Assert.Equal(HttpStatusCode.Forbidden, withoutGrant.StatusCode);

        using var verification = await VerifyAsync(browser, "account-deletion");
        var operation = Redirect(verification);
        Assert.StartsWith(Manage + "DeletePersonalData?operation=", operation);
        using var deleted = await PostAsync(browser, operation, ("_handler", "delete-user"));
        Assert.Equal(HttpStatusCode.Redirect, deleted.StatusCode);
        await using var scope = app.Services.CreateAsyncScope();
        Assert.Null(await scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>().FindByEmailAsync(Email));
    }

    [Fact]
    public async Task WebSignInCountsFailedPasswordsTowardLockout()
    {
        using var app = new SampleApp();
        await app.SeedUserAsync();
        using var browser = app.CreateBrowser();
        for (var attempt = 0; attempt < 5; attempt++)
        {
            using var failed = await LoginAsync(browser, "Wrong-password-42!");
        }
        using var locked = await LoginAsync(browser);
        Assert.Equal("/Account/Lockout", Redirect(locked));
    }

    [Fact]
    public async Task AuthorizationRequestsMustUseS256Pkce()
    {
        using var app = new SampleApp();
        using var browser = app.CreateBrowser();
        using var discovery = await browser.GetAsync("/.well-known/openid-configuration");
        using var document = JsonDocument.Parse(await discovery.Content.ReadAsStringAsync());
        Assert.Equal(["S256"], document.RootElement.GetProperty("code_challenge_methods_supported")
            .EnumerateArray().Select(method => method.GetString()));

        using var plain = await browser.GetAsync(QueryHelpers.AddQueryString("/connect/authorize",
            new Dictionary<string, string?>
            {
                ["client_id"] = ClientId, ["response_type"] = "code", ["redirect_uri"] = "http://127.0.0.1:43123/callback",
                ["scope"] = "openid", ["state"] = "sample-state", ["code_challenge_method"] = "plain",
                ["code_challenge"] = Base64UrlEncode(RandomNumberGenerator.GetBytes(32))
            }));
        Assert.Equal(HttpStatusCode.BadRequest, plain.StatusCode);
        Assert.Contains("code_challenge_method", await plain.Content.ReadAsStringAsync());
    }

    private const string ClientId = "auth-sample-cli";

    [Fact]
    public async Task EmailConfirmationContinuesAPendingAuthorizationRequest()
    {
        const string redirectUri = "http://127.0.0.1:43123/callback";
        using var app = new SampleApp();
        await app.SeedUserAsync(emailConfirmed: false);
        using var browser = app.CreateBrowser();
        var verifier = Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        var authorize = "/connect/authorize?" + string.Join('&', new Dictionary<string, string>
        {
            ["client_id"] = ClientId, ["response_type"] = "code", ["redirect_uri"] = redirectUri,
            ["scope"] = "openid offline_access", ["state"] = "sample-state", ["code_challenge_method"] = "S256",
            ["code_challenge"] = Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
        }.Select(pair => $"{pair.Key}={Uri.EscapeDataString(pair.Value)}"));

        async Task<string> ConfirmAsync(string returnUrl)
        {
            await using var scope = app.Services.CreateAsyncScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = (await users.FindByEmailAsync(Email))!;
            var code = Base64UrlEncode(Encoding.UTF8.GetBytes(await users.GenerateEmailConfirmationTokenAsync(user)));
            using var response = await browser.GetAsync(QueryHelpers.AddQueryString("/Account/ConfirmEmail",
                new Dictionary<string, string?> { ["userId"] = user.Id, ["code"] = code, ["returnUrl"] = returnUrl }));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var html = await response.Content.ReadAsStringAsync();
            Assert.Contains("Thank you for confirming your email.", html);
            return html;
        }

        Assert.DoesNotContain("Continue to sign in", await ConfirmAsync("//attacker.example/callback"));
        var link = GetRenderedLink(browser, await ConfirmAsync(authorize), "Continue to sign in");
        Assert.Equal("/Account/Login", link.AbsolutePath);

        using var signIn = await PostAsync(browser, link.PathAndQuery, ("_handler", "login"),
            ("Input.Email", Email), ("Input.Password", Password));
        var resumed = Redirect(signIn);
        Assert.StartsWith("/connect/authorize?", resumed);
        using var approval = await browser.GetAsync(resumed);
        Assert.StartsWith("/connect/consent?", Redirect(approval));
    }

    private static HttpClient CreateApiClient(SampleApp app) => app.CreateClient(new()
    {
        BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false, HandleCookies = false
    });

    private static async Task<JsonElement> OidcAsync(HttpClient client, string path, HttpStatusCode expected,
        params (string Name, string Value)[] fields)
    {
        using var response = await client.PostAsync(path,
            new FormUrlEncodedContent(fields.Select(field => KeyValuePair.Create(field.Name, field.Value))));
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(expected == response.StatusCode, $"Expected {expected} but got {response.StatusCode}: {body}");
        Assert.True(response.Headers.CacheControl?.NoStore);
        using var document = JsonDocument.Parse(body);
        return document.RootElement.Clone();
    }

    private static async Task AssertHistoryAsync(HttpClient client, string accessToken, string method)
    {
        var latest = (await GetHistoryAsync(client, accessToken))[0];
        Assert.Equal("Succeeded", latest.GetProperty("outcome").GetString());
        Assert.Equal(method, latest.GetProperty("method").GetString());
        Assert.Equal("ASP.NET Core auth sample CLI", latest.GetProperty("client").GetString());
    }

    private static async Task<JsonElement[]> GetHistoryAsync(HttpClient client, string accessToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/auth/login-history");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement[]>())!;
    }

    // The RFC 9470 challenge a client sees when its token lacks a fresh step-up for the endpoint's policy.
    private static async Task AssertStepUpRequiredAsync(HttpClient client, string accessToken,
        string path = "/api/auth/login-history", string acr = AccountSecurityAcr, HttpMethod? method = null)
    {
        using var request = new HttpRequestMessage(method ?? HttpMethod.Get, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Equal("Bearer", challenge.Scheme);
        Assert.Contains("error=\"insufficient_user_authentication\"", challenge.Parameter);
        Assert.Contains($"acr_values=\"{acr}\"", challenge.Parameter);
        Assert.Contains("max_age=300", challenge.Parameter);
    }

    private static async Task<JsonElement> SendApiAsync(HttpClient client, string accessToken, HttpMethod method,
        string path)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var response = await client.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{method} {path}: {response.StatusCode} {body}");
        Assert.True(response.Headers.CacheControl?.NoStore);
        using var document = JsonDocument.Parse(body);
        return document.RootElement.Clone();
    }

    private const string AccountSecurityAcr = "urn:aspnetcore-auth-sample:step-up:account-security";

    private static string Base64UrlEncode(byte[] bytes) => WebEncoders.Base64UrlEncode(bytes);

    private static Uri GetRenderedLink(HttpClient browser, string html, string text)
    {
        var link = Regex.Match(html, $"""<a href="([^"]+)">\s*{Regex.Escape(text)}\s*</a>""");
        Assert.True(link.Success, $"Expected a link labeled '{text}'.");
        // The app's <base> element makes the browser resolve links against the app root.
        return new Uri(browser.BaseAddress!, WebUtility.HtmlDecode(link.Groups[1].Value));
    }

    // Signs in, then lets the sign-in's own five-minute account security verification expire, so the test starts
    // from a session that must step up.
    private static async Task<HttpClient> SignInAsync(SampleApp app)
    {
        var browser = app.CreateBrowser();
        await app.SeedUserAsync();
        using var login = await LoginAsync(browser);
        Assert.Equal("/", Redirect(login));
        app.Clock.Advance(TimeSpan.FromMinutes(5));
        return browser;
    }

    private static async Task<HttpResponseMessage> PasskeySignInAsync(HttpClient browser, TestPasskey passkey,
        string loginPage = "/Account/Login")
    {
        using var options = await PostAsync(browser, "/Account/PasskeyRequestOptions?username=" + Uri.EscapeDataString(Email));
        Assert.Equal(HttpStatusCode.OK, options.StatusCode);
        using var document = JsonDocument.Parse(await options.Content.ReadAsStringAsync());
        Assert.Equal("required", document.RootElement.GetProperty("userVerification").GetString());
        return await PostAsync(browser, loginPage, ("_handler", "login"),
            ("Input.Passkey.CredentialJson", passkey.CreateAssertion(document.RootElement.GetProperty("challenge").GetString()!)));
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

    // A software passkey registered for the seeded user that produces user-verified assertions.
    private sealed class TestPasskey : IDisposable
    {
        private readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly byte[] credentialId = RandomNumberGenerator.GetBytes(32);
        private byte signCount;

        public static async Task<TestPasskey> AddAsync(SampleApp app)
        {
            var passkey = new TestPasskey();
            var point = passkey.key.ExportParameters(false).Q;
            // COSE EC2/ES256/P-256 public key.
            byte[] publicKey = [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20, .. point.X!,
                0x22, 0x58, 0x20, .. point.Y!];
            await using var scope = app.Services.CreateAsyncScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = (await users.FindByEmailAsync(Email))!;
            var stored = await users.AddOrUpdatePasskeyAsync(user, new UserPasskeyInfo(passkey.credentialId, publicKey,
                DateTimeOffset.UtcNow, 0, null, true, false, false, [], []));
            Assert.True(stored.Succeeded);
            return passkey;
        }

        // Signs the challenge with user present and user verified flags and an increasing signature count.
        public string CreateAssertion(string challenge, byte? count = null)
        {
            signCount = count ?? (byte)(signCount + 1);
            var clientData = JsonSerializer.SerializeToUtf8Bytes(new
            {
                type = "webauthn.get", challenge, origin = "https://localhost"
            });
            byte[] authData = [.. SHA256.HashData(Encoding.UTF8.GetBytes("localhost")), 5, 0, 0, 0, signCount];
            var signature = key.SignData([.. authData, .. SHA256.HashData(clientData)], HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);
            var encodedId = WebEncoders.Base64UrlEncode(credentialId);
            return JsonSerializer.Serialize(new
            {
                id = encodedId, rawId = encodedId, type = "public-key", clientExtensionResults = new { },
                response = new
                {
                    clientDataJSON = WebEncoders.Base64UrlEncode(clientData),
                    authenticatorData = WebEncoders.Base64UrlEncode(authData),
                    signature = WebEncoders.Base64UrlEncode(signature)
                }
            });
        }

        public void Dispose() => key.Dispose();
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
            builder.ConfigureServices(services =>
            {
                services.Insert(0, ServiceDescriptor.Singleton<IHostedService>(provider =>
                    new MigrateDatabase(this, provider)));
                services.AddSingleton<TimeProvider>(Clock);
                services.Configure<BearerTokenOptions>(IdentityConstants.BearerScheme, options => options.TimeProvider = Clock);
            });
        }

        internal HttpClient CreateBrowser() => CreateClient(new()
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false
        });

        // Runs before the app's hosted services so the console client registration finds a migrated database.
        private sealed class MigrateDatabase(SampleApp app, IServiceProvider services) : IHostedService
        {
            public async Task StartAsync(CancellationToken cancellationToken)
            {
                app.anchor = new SqliteConnection(app.connectionString);
                await app.anchor.OpenAsync(cancellationToken);
                await using var scope = services.CreateAsyncScope();
                await scope.ServiceProvider.GetRequiredService<ApplicationDbContext>().Database
                    .MigrateAsync(cancellationToken);
            }

            public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        }

        internal async Task<SeededFactors?> SeedUserAsync(bool useMfa = false, bool emailConfirmed = true)
        {
            await using var scope = Services.CreateAsyncScope();
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = new ApplicationUser { UserName = Email, Email = Email, EmailConfirmed = emailConfirmed };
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
