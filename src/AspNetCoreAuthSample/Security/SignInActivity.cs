using Microsoft.Extensions.Caching.Memory;

namespace AspNetCoreAuthSample.Security;

internal sealed class SignInActivity(IMemoryCache cache, TimeProvider clock)
{
    private const int MaxEntries = 10;
    private static readonly TimeSpan Retention = TimeSpan.FromDays(7);
    private readonly Lock gate = new();

    internal void Record(string userId)
    {
        lock (gate)
        {
            var now = clock.GetUtcNow();
            var entries = GetRecent(userId, now).Prepend(now).Take(MaxEntries).ToArray();
            cache.Set((typeof(SignInActivity), userId), entries, Retention);
        }
    }

    internal IReadOnlyList<DateTimeOffset> GetRecent(string userId) =>
        GetRecent(userId, clock.GetUtcNow()).ToArray();

    private IEnumerable<DateTimeOffset> GetRecent(string userId, DateTimeOffset now) =>
        cache.TryGetValue((typeof(SignInActivity), userId), out DateTimeOffset[]? entries) && entries is not null
            ? entries.Where(entry => now - entry < Retention)
            : [];
}
