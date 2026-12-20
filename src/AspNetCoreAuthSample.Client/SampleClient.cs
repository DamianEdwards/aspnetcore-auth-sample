using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AspNetCoreAuthSample.Client.Flows;
using Spectre.Console;

namespace AspNetCoreAuthSample.Client;

internal static class LoginFlows
{
    internal const string Browser = "browser";
    internal const string Device = "device";
    internal const string Password = "password";
}

// Runs commands: picks a login flow, stores the session, and calls the API, refreshing tokens once if needed.
internal sealed partial class SampleClient(Uri server, SessionStore sessions, HttpClient http)
{
    internal static async Task<int> RunAsync(Func<SampleClient, Task> command)
    {
        var value = Environment.GetEnvironmentVariable("AUTH_SAMPLE_URL") ?? "https://localhost:7183";
        if (!Uri.TryCreate(value, UriKind.Absolute, out var server) || server.Scheme != Uri.UriSchemeHttps ||
            server.AbsolutePath != "/" || server.Query.Length != 0 || server.Fragment.Length != 0 ||
            server.UserInfo.Length != 0)
        {
            return Fail("AUTH_SAMPLE_URL must be an HTTPS origin without a path, query, or credentials.");
        }

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrEmpty(profile))
        {
            return Fail("The current user's local application data directory is unavailable.");
        }

        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        {
            BaseAddress = server
        };
        var sessions = new SessionStore(Path.Combine(profile, "AspNetCoreAuthSample", "client-session.json"));
        try
        {
            await command(new SampleClient(server, sessions, http));
            return 0;
        }
        catch (ClientException error)
        {
            return Fail(error.Message);
        }
        catch (OperationCanceledException error) when (error.InnerException is TimeoutException)
        {
            return Fail($"The request to {server.Authority} timed out.");
        }
        catch (OperationCanceledException)
        {
            return Fail("Canceled.");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return Fail($"Could not access the terminal or local session: {error.Message}");
        }
        catch (JsonException)
        {
            return Fail("Invalid session or unexpected server response. Run client login to replace the saved session.");
        }
        catch (NotSupportedException)
        {
            return Fail("The server returned an unexpected response format.");
        }
        catch (HttpRequestException error)
        {
            return Fail(error.Message);
        }
    }

    internal async Task LoginAsync(string? flow, CancellationToken cancellationToken)
    {
        flow ??= ConsoleUi.ChooseFlow();
        var tokens = flow switch
        {
            LoginFlows.Browser => await BrowserFlow.LoginAsync(http, server, cancellationToken),
            LoginFlows.Device => await DeviceCodeFlow.LoginAsync(http, cancellationToken),
            _ => await PasswordFlow.LoginAsync(http, server, cancellationToken)
        };
        await sessions.SaveAsync(new Session(server, flow, tokens.AccessToken, tokens.RefreshToken, tokens.ExpiresAt));
        ConsoleUi.Success($"Signed in to {server.Authority} using the {Describe(flow)}.");
    }

    internal async Task LogoutAsync(CancellationToken cancellationToken)
    {
        if (!sessions.Exists)
        {
            ConsoleUi.Line("Not signed in.");
            return;
        }

        Session session;
        try
        {
            session = await sessions.LoadAsync(server, cancellationToken);
        }
        catch (Exception error) when (error is ClientException or JsonException)
        {
            sessions.Delete();
            ConsoleUi.Notice($"Deleted a saved session that couldn't be used with {server.Authority}. " +
                "Its tokens weren't revoked.");
            return;
        }

        if (session.Flow == LoginFlows.Password)
        {
            sessions.Delete();
            ConsoleUi.Success($"Signed out of {server.Authority} on this device.");
            ConsoleUi.Notice("ASP.NET Core Identity bearer tokens can't be revoked. A copy of the access token stays " +
                $"valid until {session.ExpiresAt.ToLocalTime():g}, and a copy of the refresh token works until it " +
                "expires unless you change your password.");
            return;
        }

        // Revoke before deleting so a failed logout leaves the session in place to retry.
        try
        {
            await OpenIdConnect.RevokeAsync(http, session.RefreshToken, "refresh_token", cancellationToken);
            await OpenIdConnect.RevokeAsync(http, session.AccessToken, "access_token", cancellationToken);
        }
        catch (ClientException error)
        {
            throw new ClientException($"{error.Message} The local session was kept; run client logout to try again.");
        }
        sessions.Delete();
        ConsoleUi.Success($"Signed out of {server.Authority}. The server revoked this session's tokens.");
    }

    internal async Task ShowStatusAsync(CancellationToken cancellationToken)
    {
        var (response, session) = await SendAuthenticatedAsync(HttpMethod.Get, "/api/auth/status", cancellationToken);
        using (response)
        {
            EnsureStatus(response, HttpStatusCode.NoContent);
        }
        ConsoleUi.Success($"Signed in to {server.Authority} using the {Describe(session.Flow)}.");
    }

    // Calls an API that only requires a signed-in user, like the web app's Auth Required page: any session works,
    // including the password flow, and no step-up is needed.
    internal async Task SayHelloAsync(CancellationToken cancellationToken)
    {
        var (response, _) = await SendAuthenticatedAsync(HttpMethod.Get, "/api/hello", cancellationToken);
        using (response)
        {
            EnsureStatus(response, HttpStatusCode.OK);
            var hello = await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.Hello, cancellationToken)
                ?? throw new JsonException("Missing greeting.");
            ConsoleUi.Success($"You are authenticated. Hello {hello.UserName}!");
        }
    }

    internal async Task ShowLoginHistoryAsync(CancellationToken cancellationToken)
    {
        var (response, _) = await SendAuthenticatedAsync(HttpMethod.Get, "/api/auth/login-history", cancellationToken);
        using (response)
        {
            EnsureStatus(response, HttpStatusCode.OK);
            var entries = await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.LoginHistoryEntryArray,
                cancellationToken) ?? throw new JsonException("Missing login history.");
            if (entries.Length == 0)
            {
                ConsoleUi.Line("No recent sign-ins recorded.");
                return;
            }

            // Text cells never parse markup, so server-supplied values such as the client name are safe.
            var table = new Table().Border(TableBorder.Rounded)
                .AddColumns("Time (UTC)", "Result", "Method", "Client");
            foreach (var entry in entries)
            {
                table.AddRow(
                    new Text(entry.Time.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)),
                    new Text(DescribeOutcome(entry.Outcome), entry.Outcome switch
                    {
                        "Succeeded" => Color.Green,
                        "Denied" => Color.Yellow,
                        _ => Color.Red
                    }),
                    new Text(DescribeMethod(entry.Method)),
                    new Text(entry.Client));
            }
            ConsoleUi.Write(table);
        }
    }

    // The API returns stable identifiers; unknown values from a newer server are shown as-is.
    private static string DescribeOutcome(string outcome) => outcome switch
    {
        "Succeeded" => "Succeeded",
        "WrongPassword" => "Wrong password",
        "WrongAuthenticatorCode" => "Wrong authenticator code",
        "WrongRecoveryCode" => "Wrong recovery code",
        "LockedOut" => "Locked out",
        "NotAllowed" => "Not allowed",
        "Denied" => "Denied by user",
        _ => outcome
    };

    private static string DescribeMethod(string method) => method switch
    {
        "Password" => "Password",
        "PasswordAndAuthenticator" => "Password and authenticator code",
        "RecoveryCode" => "Password and recovery code",
        "Passkey" => "Passkey",
        "ExternalLogin" => "External login",
        "BrowserFlow" => "Browser flow",
        "DeviceFlow" => "Device code flow",
        _ => method
    };

    internal sealed record Hello(string UserName);

    internal sealed record LoginHistoryEntry(DateTimeOffset Time, string Outcome, string Method, string Client);

    // Refreshes an expired or rejected access token, and steps up when the API asks for a more recent verification
    // (RFC 9470). Each happens at most once per command.
    private async Task<(HttpResponseMessage Response, Session Session)> SendAuthenticatedAsync(HttpMethod method, string path,
        CancellationToken cancellationToken)
    {
        var session = await sessions.LoadAsync(server, cancellationToken);
        var refreshed = false;
        var steppedUp = false;
        if (session.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            session = await RefreshAsync(session, cancellationToken);
            refreshed = true;
        }

        while (true)
        {
            var response = await SendAsync(method, path, session.AccessToken, cancellationToken);
            if (response.StatusCode != HttpStatusCode.Unauthorized)
            {
                return (response, session);
            }

            var challenge = StepUpChallenge.From(response);
            response.Dispose();
            if (challenge is not null && !steppedUp)
            {
                session = await StepUpAsync(session, challenge, cancellationToken);
                steppedUp = true;
            }
            else if (challenge is null && !refreshed)
            {
                session = await RefreshAsync(session, cancellationToken);
                refreshed = true;
            }
            else
            {
                throw new ClientException(challenge is null
                    ? "The server rejected the session. Run client login."
                    : "The server still requires you to verify your identity. Try again.");
            }
        }
    }

    private async Task<Session> RefreshAsync(Session session, CancellationToken cancellationToken)
    {
        // Each flow refreshes through the endpoint that issued its tokens.
        var tokens = session.Flow == LoginFlows.Password
            ? await PasswordFlow.RefreshAsync(http, session.RefreshToken, cancellationToken)
            : await OpenIdConnect.RefreshAsync(http, session.RefreshToken, cancellationToken);
        var renewed = session with
        {
            AccessToken = tokens.AccessToken, RefreshToken = tokens.RefreshToken, ExpiresAt = tokens.ExpiresAt
        };
        await sessions.SaveAsync(renewed);
        return renewed;
    }

    // Signs in again through the session's flow, asking the server for the verification the API requires. The
    // new tokens replace the session; their step-up claims expire on their own, and refreshing drops them.
    private async Task<Session> StepUpAsync(Session session, StepUpChallenge challenge,
        CancellationToken cancellationToken)
    {
        if (session.Flow == LoginFlows.Password)
        {
            throw new ClientException("This command requires step-up authentication, which ASP.NET Core Identity " +
                "API tokens don't support. Sign in with client login --flow browser or --flow device.");
        }

        ConsoleUi.Notice("This command requires you to verify your identity again.");
        var tokens = session.Flow == LoginFlows.Browser
            ? await BrowserFlow.LoginAsync(http, server, cancellationToken, challenge)
            : await DeviceCodeFlow.LoginAsync(http, cancellationToken, challenge);
        var steppedUp = session with
        {
            AccessToken = tokens.AccessToken, RefreshToken = tokens.RefreshToken, ExpiresAt = tokens.ExpiresAt
        };
        await sessions.SaveAsync(steppedUp);

        // Revoke the replaced tokens rather than leave a second session active. If this fails, they still expire.
        try
        {
            await OpenIdConnect.RevokeAsync(http, session.RefreshToken, "refresh_token", cancellationToken);
            await OpenIdConnect.RevokeAsync(http, session.AccessToken, "access_token", cancellationToken);
        }
        catch (Exception error) when (error is ClientException or HttpRequestException)
        {
        }
        return steppedUp;
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string accessToken,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        return await http.SendAsync(request, cancellationToken);
    }

    private static void EnsureStatus(HttpResponseMessage response, HttpStatusCode expected)
    {
        if (response.StatusCode != expected)
        {
            throw new ClientException($"Request failed (HTTP {(int)response.StatusCode}).");
        }
    }

    private static string Describe(string flow) => flow switch
    {
        LoginFlows.Browser => "browser flow (authorization code with PKCE)",
        LoginFlows.Device => "device code flow",
        _ => "password flow (ASP.NET Core Identity API)"
    };

    private static int Fail(string message)
    {
        ConsoleUi.Error(message);
        return 1;
    }
}

internal sealed class ClientException(string message) : Exception(message);
