using System.Text.Json;

namespace AspNetCoreAuthSample.Client;

internal sealed record Session(Uri Server, string Flow, string AccessToken, string RefreshToken, DateTimeOffset ExpiresAt);

// Stores one session as JSON under the user's local application data directory.
internal sealed class SessionStore(string path)
{
    internal bool Exists => File.Exists(path);

    internal void Delete() => File.Delete(path);

    internal async Task<Session> LoadAsync(Uri server, CancellationToken cancellationToken)
    {
        Session? session;
        try
        {
            await using var saved = File.OpenRead(path);
            session = await JsonSerializer.DeserializeAsync(saved, SessionJsonContext.Default.Session, cancellationToken);
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            throw new ClientException("Not signed in. Run client login.");
        }

        if (session is null || session.Server != server ||
            session.Flow is not (LoginFlows.Browser or LoginFlows.Device or LoginFlows.Password) ||
            string.IsNullOrWhiteSpace(session.AccessToken) || string.IsNullOrWhiteSpace(session.RefreshToken))
        {
            throw new ClientException("No usable session for this server. Run client login.");
        }
        return session;
    }

    // Writes to a new user-only temporary file, then replaces the session file.
    internal async Task SaveAsync(Session session)
    {
        var directory = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(directory);
        var tempPath = Path.Combine(directory, $"{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        try
        {
            await using (var file = File.Open(tempPath, options))
            {
                await JsonSerializer.SerializeAsync(file, session, SessionJsonContext.Default.Session);
            }

            File.Move(tempPath, path, overwrite: true);
        }
        finally
        {
            File.Delete(tempPath);
        }
    }
}
