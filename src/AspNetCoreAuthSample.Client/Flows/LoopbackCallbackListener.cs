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
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);

    internal LoopbackCallbackListener()
    {
        listener.Start();
        RedirectUri = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/callback";
    }

    internal string RedirectUri { get; }

    // Returns the callback's query parameters. Requests to other paths get a 404 and are ignored.
    internal async Task<NameValueCollection> WaitForCallbackAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            using var connection = await listener.AcceptTcpClientAsync(cancellationToken);
            await using var stream = connection.GetStream();
            using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            var requestLine = await reader.ReadLineAsync(cancellationToken);
            while (!string.IsNullOrEmpty(await reader.ReadLineAsync(cancellationToken)))
            {
            }

            var target = requestLine?.Split(' ') is ["GET", var path, _] ? path : null;
            var found = target?.StartsWith("/callback?", StringComparison.Ordinal) == true;
            var body = found
                ? "<!DOCTYPE html><title>Sign-in complete</title><p>You can close this window and return to the terminal.</p>"
                : "<!DOCTYPE html><title>Not found</title><p>Not found.</p>";
            var bytes = Encoding.UTF8.GetBytes(body);
            var header = $"HTTP/1.1 {(found ? "200 OK" : "404 Not Found")}\r\nContent-Type: text/html; charset=utf-8\r\n" +
                $"Content-Length: {bytes.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(header), cancellationToken);
            await stream.WriteAsync(bytes, cancellationToken);
            if (found)
            {
                return HttpUtility.ParseQueryString(target![target!.IndexOf('?')..]);
            }
        }
    }

    public void Dispose() => listener.Dispose();
}
