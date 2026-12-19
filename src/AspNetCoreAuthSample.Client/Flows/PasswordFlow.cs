using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Serialization;

namespace AspNetCoreAuthSample.Client.Flows;

// ASP.NET Core Identity's built-in login and refresh endpoints (MapIdentityApi).
internal static class PasswordFlow
{
    internal static async Task<Tokens> LoginAsync(HttpClient http, Uri server, CancellationToken cancellationToken)
    {
        if (Console.IsInputRedirected)
        {
            throw new ClientException("Password sign-in requires an interactive terminal so the password isn't echoed.");
        }

        Console.Write($"Email for {server.Authority}: ");
        var email = Console.ReadLine()?.Trim();
        if (string.IsNullOrEmpty(email))
        {
            throw new ClientException("Email is required.");
        }

        var password = ConsolePrompts.ReadSecret("Password: ");
        using var login = await http.PostAsJsonAsync("/api/identity/login", new LoginRequest(email, password),
            ApiJsonContext.Default.LoginRequest, cancellationToken);
        if (login.StatusCode == HttpStatusCode.Unauthorized &&
            (await login.Content.ReadFromJsonAsync(ApiJsonContext.Default.LoginProblem, cancellationToken))?.Detail ==
            "RequiresTwoFactor")
        {
            var twoFactorCode = ConsolePrompts.ReadSecret("Authenticator code: ").Replace(" ", "").Replace("-", "");
            using var mfa = await http.PostAsJsonAsync("/api/identity/login",
                new LoginRequest(email, password, twoFactorCode), ApiJsonContext.Default.LoginRequest, cancellationToken);
            return await TokenResponses.ReadIdentityAsync(mfa, "Sign-in", cancellationToken);
        }

        return await TokenResponses.ReadIdentityAsync(login, "Sign-in", cancellationToken);
    }

    internal static async Task<Tokens> RefreshAsync(HttpClient http, string refreshToken,
        CancellationToken cancellationToken)
    {
        using var response = await http.PostAsJsonAsync("/api/identity/refresh", new RefreshRequest(refreshToken),
            ApiJsonContext.Default.RefreshRequest, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            throw new ClientException("The session is no longer valid. Run client login.");
        }
        return await TokenResponses.ReadIdentityAsync(response, "Token refresh", cancellationToken);
    }

    // Omits twoFactorCode until the server asks for it, matching the original request body.
    internal sealed record LoginRequest(string Email, string Password,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? TwoFactorCode = null);
    internal sealed record RefreshRequest(string RefreshToken);
    internal sealed record LoginProblem(string? Detail);
}
