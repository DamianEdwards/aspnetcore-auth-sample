using System.Buffers.Text;
using System.Collections.Specialized;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace AspNetCoreAuthSample.Client.Flows;

// OAuth 2.0 authorization code flow with PKCE for native apps (RFC 7636, RFC 8252).
internal static class BrowserFlow
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(5);

    internal static async Task<Tokens> LoginAsync(HttpClient http, Uri server, CancellationToken cancellationToken,
        StepUpChallenge? stepUp = null)
    {
        using var listener = new LoopbackCallbackListener();
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var state = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        var authorizeUri = new Uri(server, "connect/authorize?" + string.Join('&', new[]
        {
            ("client_id", OpenIdConnect.ClientId), ("response_type", "code"), ("redirect_uri", listener.RedirectUri),
            ("scope", OpenIdConnect.Scopes), ("state", state), ("code_challenge_method", "S256"),
            ("code_challenge", Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))))
        }.Concat(stepUp?.RequestParameters ?? []).Select(pair => $"{pair.Item1}={Uri.EscapeDataString(pair.Item2)}")));

        Console.WriteLine(stepUp is null
            ? "Opening your browser to sign in. If it doesn't open, visit:"
            : "Opening your browser to verify your identity. If it doesn't open, visit:");
        Console.WriteLine(authorizeUri.AbsoluteUri);
        try
        {
            Process.Start(new ProcessStartInfo(authorizeUri.AbsoluteUri) { UseShellExecute = true })?.Dispose();
        }
        catch (Exception failure) when (failure is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
        }
        Console.WriteLine("Waiting for the browser sign-in. Press Ctrl+C to cancel.");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        NameValueCollection callback;
        try
        {
            callback = await listener.WaitForCallbackAsync(state, timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ClientException("Timed out waiting for the browser sign-in.");
        }

        // The listener only returns the response carrying this request's state. Also require the issuer, which
        // this server always sends, so a response from another authorization server is rejected (RFC 9207).
        if (callback["iss"] != server.AbsoluteUri)
        {
            throw new ClientException("The sign-in response came from an unexpected server.");
        }
        if (callback["error"] is { } callbackError)
        {
            throw new ClientException(callbackError == "access_denied"
                ? "The sign-in request was denied."
                : $"Sign-in failed: {callbackError}.");
        }
        if (callback["code"] is not { Length: > 0 } code)
        {
            throw new ClientException("The sign-in response didn't include an authorization code.");
        }

        using var token = await OpenIdConnect.PostFormAsync(http, "/connect/token", cancellationToken,
            ("grant_type", "authorization_code"), ("code", code), ("redirect_uri", listener.RedirectUri),
            ("client_id", OpenIdConnect.ClientId), ("code_verifier", verifier));
        return await TokenResponses.ReadOidcAsync(token, cancellationToken);
    }
}
