using System.Net;

namespace AspNetCoreAuthSample.Client.Flows;

// Settings and requests shared by the OpenID Connect flows.
internal static class OpenIdConnect
{
    internal const string ClientId = "auth-sample-cli";
    internal const string Scopes = "openid offline_access";

    internal static Task<HttpResponseMessage> PostFormAsync(HttpClient http, string path,
        CancellationToken cancellationToken, params (string Name, string Value)[] fields) =>
        http.PostAsync(path, new FormUrlEncodedContent(fields.Select(field => KeyValuePair.Create(field.Name, field.Value))),
            cancellationToken);

    internal static async Task<Tokens> RefreshAsync(HttpClient http, string refreshToken,
        CancellationToken cancellationToken)
    {
        using var response = await PostFormAsync(http, "/connect/token", cancellationToken,
            ("grant_type", "refresh_token"), ("refresh_token", refreshToken), ("client_id", ClientId));
        if (response.StatusCode == HttpStatusCode.BadRequest &&
            await TokenResponses.ReadOAuthErrorAsync(response, cancellationToken) == "invalid_grant")
        {
            throw new ClientException("The session is no longer valid. Run client login.");
        }
        return await TokenResponses.ReadOidcAsync(response, cancellationToken);
    }

    // Token revocation (RFC 7009). The server answers 200 even for tokens that are already invalid.
    internal static async Task RevokeAsync(HttpClient http, string token, string tokenTypeHint,
        CancellationToken cancellationToken)
    {
        using var response = await PostFormAsync(http, "/connect/revoke", cancellationToken,
            ("token", token), ("token_type_hint", tokenTypeHint), ("client_id", ClientId));
        if (!response.IsSuccessStatusCode)
        {
            throw await TokenResponses.OAuthFailureAsync(response, "Revoking the session", cancellationToken);
        }
    }
}
