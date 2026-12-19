using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace AspNetCoreAuthSample.Client;

// Account management commands. Each endpoint requires a freshness-based step-up, which SendAuthenticatedAsync
// performs when the API asks for it. One verification covers further calls to the same policy for five minutes.
internal sealed partial class SampleClient
{
    internal async Task ShowMfaStatusAsync(CancellationToken cancellationToken)
    {
        var (response, _) = await SendAuthenticatedAsync(HttpMethod.Get, "/api/account/mfa", cancellationToken);
        using (response)
        {
            EnsureStatus(response, HttpStatusCode.OK);
            var status = await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.MfaStatus, cancellationToken)
                ?? throw new JsonException("Missing MFA status.");
            Console.WriteLine($"Two-factor authentication: {(status.TwoFactorEnabled ? "on (authenticator app)" : "off")}");
            if (status.TwoFactorEnabled)
            {
                Console.WriteLine($"Recovery codes left: {status.RecoveryCodesLeft}");
                if (status.RecoveryCodesLeft <= 3)
                {
                    Console.WriteLine("Run client mfa reset-recovery-codes to get a new set.");
                }
            }
            else
            {
                Console.WriteLine("Set up an authenticator app in the web app to turn on two-factor authentication.");
            }
        }
    }

    internal async Task ResetRecoveryCodesAsync(bool confirmed, CancellationToken cancellationToken)
    {
        // Fail on a missing session before asking for confirmation.
        await sessions.LoadAsync(server, cancellationToken);
        if (!confirmed && !ConsolePrompts.Confirm(
            "Generate new recovery codes? Your current recovery codes will stop working."))
        {
            Console.WriteLine("Recovery codes weren't changed.");
            return;
        }

        var (response, _) = await SendAuthenticatedAsync(HttpMethod.Post, "/api/account/mfa/recovery-codes",
            cancellationToken);
        using (response)
        {
            if (response.StatusCode == HttpStatusCode.Conflict)
            {
                throw new ClientException("Two-factor authentication isn't on. Set up an authenticator app in the web app first.");
            }
            EnsureStatus(response, HttpStatusCode.OK);
            var codes = await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.RecoveryCodes, cancellationToken)
                ?? throw new JsonException("Missing recovery codes.");
            Console.WriteLine("Your new recovery codes. Put them somewhere safe; each works once, and they won't be shown again:");
            foreach (var code in codes.Codes)
            {
                Console.WriteLine("  " + code);
            }
        }
    }

    internal async Task ShowCredentialsAsync(CancellationToken cancellationToken)
    {
        var (response, _) = await SendAuthenticatedAsync(HttpMethod.Get, "/api/account/credentials", cancellationToken);
        using (response)
        {
            EnsureStatus(response, HttpStatusCode.OK);
            var credentials = await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.Credentials,
                cancellationToken) ?? throw new JsonException("Missing credentials.");
            Console.WriteLine($"Password: {(credentials.HasPassword ? "set" : "not set")}");
            Console.WriteLine();
            if (credentials.Passkeys.Length == 0)
            {
                Console.WriteLine("Passkeys: none");
            }
            else
            {
                WriteTable([
                    ["Passkey", "Created (UTC)"],
                    .. credentials.Passkeys.Select(passkey => new[]
                    {
                        passkey.Name, passkey.CreatedAt.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
                    })
                ]);
            }
            Console.WriteLine();
            Console.WriteLine(credentials.ExternalLogins.Length == 0
                ? "External logins: none"
                : "External logins: " + string.Join(", ", credentials.ExternalLogins));
        }
    }

    internal sealed record MfaStatus(bool TwoFactorEnabled, int RecoveryCodesLeft);

    internal sealed record RecoveryCodes(string[] Codes);

    internal sealed record Passkey(string Name, DateTimeOffset CreatedAt);

    internal sealed record Credentials(bool HasPassword, Passkey[] Passkeys, string[] ExternalLogins);
}
