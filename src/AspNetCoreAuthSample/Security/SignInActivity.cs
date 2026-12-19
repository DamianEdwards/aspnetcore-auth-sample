using AspNetCoreAuthSample.Data;
using Microsoft.EntityFrameworkCore;

namespace AspNetCoreAuthSample.Security;

internal sealed record SignInActivityEntry(DateTimeOffset Time, SignInOutcome Outcome, SignInMethod Method, string Client);

// Records sign-in attempts for known accounts, keeping each user's 50 most recent from the past 30 days.
internal sealed class SignInActivity(ApplicationDbContext db, TimeProvider clock)
{
    internal const string WebClient = "Web app";
    internal const string IdentityApiClient = "Identity API (bearer token)";
    internal const int MaxEntries = 50;
    internal static readonly TimeSpan Retention = TimeSpan.FromDays(30);

    internal async Task RecordAsync(string userId, SignInOutcome outcome, SignInMethod method, string client)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        db.SignInEvents.Add(new SignInEvent
        {
            UserId = userId, OccurredAt = now, Outcome = outcome, Method = method, Client = client
        });
        await db.SaveChangesAsync();

        var keep = db.SignInEvents.Where(e => e.UserId == userId && e.OccurredAt > now - Retention)
            .OrderByDescending(e => e.OccurredAt).ThenByDescending(e => e.Id).Take(MaxEntries).Select(e => e.Id);
        await db.SignInEvents.Where(e => e.UserId == userId && !keep.Contains(e.Id)).ExecuteDeleteAsync();
    }

    internal async Task<IReadOnlyList<SignInActivityEntry>> GetRecentAsync(string userId)
    {
        var cutoff = clock.GetUtcNow().UtcDateTime - Retention;
        var events = await db.SignInEvents.AsNoTracking()
            .Where(e => e.UserId == userId && e.OccurredAt > cutoff)
            .OrderByDescending(e => e.OccurredAt).ThenByDescending(e => e.Id).Take(MaxEntries)
            .ToListAsync();
        return events.ConvertAll(e => new SignInActivityEntry(
            new DateTimeOffset(DateTime.SpecifyKind(e.OccurredAt, DateTimeKind.Utc)), e.Outcome, e.Method, e.Client));
    }

    internal static string Describe(SignInOutcome outcome) => outcome switch
    {
        SignInOutcome.Succeeded => "Succeeded",
        SignInOutcome.WrongPassword => "Wrong password",
        SignInOutcome.WrongAuthenticatorCode => "Wrong authenticator code",
        SignInOutcome.WrongRecoveryCode => "Wrong recovery code",
        SignInOutcome.LockedOut => "Locked out",
        SignInOutcome.NotAllowed => "Not allowed",
        SignInOutcome.Denied => "Denied by user",
        _ => outcome.ToString()
    };

    internal static string Describe(SignInMethod method) => method switch
    {
        SignInMethod.Password => "Password",
        SignInMethod.PasswordAndAuthenticator => "Password and authenticator code",
        SignInMethod.RecoveryCode => "Password and recovery code",
        SignInMethod.Passkey => "Passkey",
        SignInMethod.ExternalLogin => "External login",
        SignInMethod.BrowserFlow => "Browser flow (authorization code)",
        SignInMethod.DeviceFlow => "Device code flow",
        _ => method.ToString()
    };
}
