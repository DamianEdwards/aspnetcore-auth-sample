using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Spectre.Console;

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
            ConsoleUi.Field("Two-factor authentication", status.TwoFactorEnabled ? "on (authenticator app)" : "off");
            if (status.TwoFactorEnabled)
            {
                ConsoleUi.Field("Recovery codes left", status.RecoveryCodesLeft.ToString(CultureInfo.InvariantCulture));
                if (status.RecoveryCodesLeft <= 3)
                {
                    ConsoleUi.Notice("Run client mfa reset-recovery-codes to get a new set.");
                }
            }
            else
            {
                ConsoleUi.Hint("Set up an authenticator app in the web app to turn on two-factor authentication.");
            }
        }
    }

    internal async Task ResetRecoveryCodesAsync(bool confirmed, CancellationToken cancellationToken)
    {
        // Fail on a missing session before asking for confirmation.
        await sessions.LoadAsync(server, cancellationToken);
        if (!confirmed && !ConsoleUi.Confirm(
            "Generate new recovery codes? Your current recovery codes will stop working."))
        {
            ConsoleUi.Line("Recovery codes weren't changed.");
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
            ConsoleUi.Success("Your new recovery codes:");
            // Plain lines, so the codes are easy to copy.
            foreach (var code in codes.Codes)
            {
                ConsoleUi.Line("  " + code);
            }
            ConsoleUi.Notice("Put them somewhere safe. Each works once, and they won't be shown again.");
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
            ConsoleUi.Field("Password", credentials.HasPassword ? "set" : "not set");
            if (credentials.Passkeys.Length == 0)
            {
                ConsoleUi.Field("Passkeys", "none");
            }
            else
            {
                // Text cells never parse markup, so passkey names are shown exactly as stored.
                var table = new Table().Border(TableBorder.Rounded).AddColumns("Passkey", "Created (UTC)");
                foreach (var passkey in credentials.Passkeys)
                {
                    table.AddRow(new Text(passkey.Name),
                        new Text(passkey.CreatedAt.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)));
                }
                ConsoleUi.Write(table);
            }
            ConsoleUi.Field("External logins",
                credentials.ExternalLogins.Length == 0 ? "none" : string.Join(", ", credentials.ExternalLogins));
        }
    }

    internal sealed record MfaStatus(bool TwoFactorEnabled, int RecoveryCodesLeft);

    internal sealed record RecoveryCodes(string[] Codes);

    internal sealed record Passkey(string Name, DateTimeOffset CreatedAt);

    internal sealed record Credentials(bool HasPassword, Passkey[] Passkeys, string[] ExternalLogins);
}
