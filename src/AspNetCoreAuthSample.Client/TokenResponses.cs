using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AspNetCoreAuthSample.Client;

internal sealed record Tokens(string AccessToken, string RefreshToken, DateTimeOffset ExpiresAt);

// Parses token responses: camelCase JSON from the Identity API and snake_case JSON from OAuth endpoints.
internal static class TokenResponses
{
    internal static async Task<Tokens> ReadIdentityAsync(HttpResponseMessage response, string operation,
        CancellationToken cancellationToken)
    {
        if (!response.IsSuccessStatusCode)
        {
            throw new ClientException($"{operation} failed (HTTP {(int)response.StatusCode}).");
        }

        var token = await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.IdentityToken, cancellationToken);
        return Validate(token?.TokenType, token?.AccessToken, token?.RefreshToken, token?.ExpiresIn ?? 0);
    }

    internal static async Task<Tokens> ReadOidcAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (!response.IsSuccessStatusCode)
        {
            throw await OAuthFailureAsync(response, "Sign-in", cancellationToken);
        }

        var token = await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.OidcToken, cancellationToken);
        return Validate(token?.TokenType, token?.AccessToken, token?.RefreshToken, token?.ExpiresIn ?? 0);
    }

    internal static async Task<string?> ReadOAuthErrorAsync(HttpResponseMessage response,
        CancellationToken cancellationToken) =>
        (await response.Content.ReadFromJsonAsync(ApiJsonContext.Default.OAuthError, cancellationToken))?.Error;

    internal static async Task<ClientException> OAuthFailureAsync(HttpResponseMessage response, string operation,
        CancellationToken cancellationToken)
    {
        var error = response.Content.Headers.ContentType?.MediaType == "application/json"
            ? await ReadOAuthErrorAsync(response, cancellationToken)
            : null;
        return new ClientException($"{operation} failed: {error ?? $"HTTP {(int)response.StatusCode}"}.");
    }

    private static Tokens Validate(string? tokenType, string? accessToken, string? refreshToken, long expiresIn)
    {
        if (!string.Equals(tokenType, "Bearer", StringComparison.OrdinalIgnoreCase) || expiresIn <= 0 ||
            string.IsNullOrWhiteSpace(accessToken) || string.IsNullOrWhiteSpace(refreshToken))
        {
            throw new JsonException("Missing bearer token response.");
        }

        return new Tokens(accessToken, refreshToken, DateTimeOffset.UtcNow.AddSeconds(expiresIn));
    }

    internal sealed record IdentityToken(string? TokenType, string? AccessToken, string? RefreshToken, long ExpiresIn);
    internal sealed record OidcToken(
        [property: JsonPropertyName("token_type")] string? TokenType,
        [property: JsonPropertyName("access_token")] string? AccessToken,
        [property: JsonPropertyName("refresh_token")] string? RefreshToken,
        [property: JsonPropertyName("expires_in")] long ExpiresIn);
    internal sealed record OAuthError([property: JsonPropertyName("error")] string? Error);
}
