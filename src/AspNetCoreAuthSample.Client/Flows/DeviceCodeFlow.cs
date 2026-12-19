using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AspNetCoreAuthSample.Client.Flows;

// OAuth 2.0 device authorization grant (RFC 8628).
internal static class DeviceCodeFlow
{
    internal static async Task<Tokens> LoginAsync(HttpClient http, CancellationToken cancellationToken,
        StepUpChallenge? stepUp = null)
    {
        using var response = await OpenIdConnect.PostFormAsync(http, "/connect/device", cancellationToken,
            [("client_id", OpenIdConnect.ClientId), ("scope", OpenIdConnect.Scopes), .. stepUp?.RequestParameters ?? []]);
        if (!response.IsSuccessStatusCode)
        {
            throw await TokenResponses.OAuthFailureAsync(response, "Device authorization", cancellationToken);
        }

        var device = await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.DeviceAuthorization, cancellationToken);
        if (device is null || string.IsNullOrEmpty(device.DeviceCode) || string.IsNullOrEmpty(device.UserCode) ||
            device.VerificationUri is null)
        {
            throw new JsonException("Missing device authorization response.");
        }

        Console.WriteLine($"To {(stepUp is null ? "sign in" : "verify your identity")}, open {device.VerificationUri.AbsoluteUri} on any device and enter this code: {device.UserCode}");
        if (device.VerificationUriComplete is { } complete)
        {
            Console.WriteLine($"Or open this link, which includes the code: {complete.AbsoluteUri}");
        }
        Console.WriteLine("Check that the code shown in your browser matches this one before you approve it.");
        Console.WriteLine("Waiting for approval. Press Ctrl+C to cancel.");

        var interval = TimeSpan.FromSeconds(Math.Max(device.Interval, 5));
        var deadline = DateTimeOffset.UtcNow.AddSeconds(device.ExpiresIn);
        while (DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(interval, cancellationToken);
            using var token = await OpenIdConnect.PostFormAsync(http, "/connect/token", cancellationToken,
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"), ("device_code", device.DeviceCode),
                ("client_id", OpenIdConnect.ClientId));
            if (token.IsSuccessStatusCode)
            {
                return await TokenResponses.ReadOidcAsync(token, cancellationToken);
            }

            var error = await TokenResponses.ReadOAuthErrorAsync(token, cancellationToken);
            switch (error)
            {
                case "authorization_pending":
                    continue;
                case "slow_down":
                    interval += TimeSpan.FromSeconds(5);
                    continue;
                case "access_denied":
                    throw new ClientException("The sign-in request was denied.");
                case "expired_token":
                    throw new ClientException("The code expired. Run client login again.");
                default:
                    throw new ClientException($"Sign-in failed: {error ?? $"HTTP {(int)token.StatusCode}"}.");
            }
        }

        throw new ClientException("The code expired. Run client login again.");
    }

    internal sealed record DeviceAuthorization(
        [property: JsonPropertyName("device_code")] string? DeviceCode,
        [property: JsonPropertyName("user_code")] string? UserCode,
        [property: JsonPropertyName("verification_uri")] Uri? VerificationUri,
        [property: JsonPropertyName("verification_uri_complete")] Uri? VerificationUriComplete,
        [property: JsonPropertyName("expires_in")] long ExpiresIn,
        [property: JsonPropertyName("interval")] int Interval);
}
