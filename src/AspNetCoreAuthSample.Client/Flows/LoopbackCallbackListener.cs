using System.Collections.Specialized;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Web;

namespace AspNetCoreAuthSample.Client.Flows;

// A minimal HTTP listener for one OAuth redirect. Native apps receive the authorization response on a
// loopback port that is open only for this sign-in (RFC 8252). The OS picks a free port.
internal sealed class LoopbackCallbackListener : IDisposable
{
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);

    internal LoopbackCallbackListener()
    {
        listener.Start();
        RedirectUri = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/callback";
    }

    internal string RedirectUri { get; }

    // Returns the query parameters of the callback that carries this sign-in's state. Any other request to the
    // port (another local process, or a web page probing loopback ports) gets an error response and is ignored,
    // so it can't end the sign-in. Each connection must send its request promptly.
    internal async Task<NameValueCollection> WaitForCallbackAsync(string state, CancellationToken cancellationToken)
    {
        while (true)
        {
            using var connection = await listener.AcceptTcpClientAsync(cancellationToken);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(RequestTimeout);
            try
            {
                if (await HandleAsync(connection, state, timeout.Token) is { } callback)
                {
                    return callback;
                }
            }
            catch (Exception error) when (error is IOException ||
                error is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
            }
        }
    }

    private static async Task<NameValueCollection?> HandleAsync(TcpClient connection, string state,
        CancellationToken cancellationToken)
    {
        await using var stream = connection.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
        var requestLine = await reader.ReadLineAsync(cancellationToken);
        while (!string.IsNullOrEmpty(await reader.ReadLineAsync(cancellationToken)))
        {
        }

        var target = requestLine?.Split(' ') is ["GET", var path, _] ? path : null;
        var query = target?.StartsWith("/callback?", StringComparison.Ordinal) == true
            ? HttpUtility.ParseQueryString(target[target.IndexOf('?')..])
            : null;
        var (status, message) = query is null ? ("404 Not Found", "Not found.")
            : query["state"] != state ? ("400 Bad Request", "This response doesn't match the sign-in in progress.")
            : ("200 OK", "You can close this window and return to the terminal.");
        var body = Encoding.UTF8.GetBytes($"<!DOCTYPE html><title>Sign-in</title><p>{message}</p>");
        var header = $"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n" +
            $"Content-Length: {body.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(header), cancellationToken);
        await stream.WriteAsync(body, cancellationToken);
        return status == "200 OK" ? query : null;
    }

    public void Dispose() => listener.Dispose();
}
