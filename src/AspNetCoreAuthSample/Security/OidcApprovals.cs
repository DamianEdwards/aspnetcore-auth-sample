using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Primitives;

namespace AspNetCoreAuthSample.Security;

// Lets the step-up page also approve or deny the app sign-in that asked for step-up, so the user verifies and
// approves in one step instead of verifying and then seeing a separate approval page.
//
// The authorization or device approval endpoint records the pending sign-in (which app, what it asks for, and
// where to resume) and sends the user to the step-up page with only a random ID. The step-up page shows those
// details from the server-side record, never from the URL, and records the user's decision. The endpoint then
// claims that decision once. A decision counts only for the same browser session, user, and request it was made
// for, and expires with the step-up grant, so it can't be forged, replayed, or used for a different request.
internal sealed class OidcApprovals(IMemoryCache cache, TimeProvider clock)
{
    internal const string RequestParameter = "request";
    internal const string ApprovalParameter = "approval";

    internal sealed record PendingSignIn(string ClientName, StepUpPurpose Purpose, string? UserCode);

    internal enum Decision
    {
        Approved,
        Denied
    }

    private const int Pending = 0, Approved = 1, Denied = 2, Claimed = 3;

    // Starts a combined verify-and-approve step and returns the step-up page URL for it.
    internal async Task<string> BeginAsync(HttpContext context, string userId, PendingSignIn signIn, string target,
        string resumeUrl)
    {
        var sessionId = await GetSessionIdAsync(context)
            ?? throw new InvalidOperationException("The application ticket has no step-up session ID.");
        var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        cache.Set(Key(id), new Entry(sessionId, userId, signIn, target, context.Request.PathBase + resumeUrl,
            clock.GetUtcNow() + StepUpGrants.Lifetime), StepUpGrants.Lifetime);
        return AccountStepUpChallenge.BuildUrl(context, signIn.Purpose, id);
    }

    // The pending sign-in to show on the step-up page, if it belongs to this session and user and is undecided.
    internal PendingSignIn? Find(string? id, string sessionId, string userId) =>
        TryGet(id, sessionId, userId) is { } entry && Volatile.Read(ref entry.State) == Pending ? entry.SignIn : null;

    // Records the user's decision once and returns the URL that resumes the sign-in, or null if the pending
    // sign-in is gone or already decided.
    internal string? Decide(string? id, string sessionId, string userId, Decision decision)
    {
        if (TryGet(id, sessionId, userId) is not { } entry ||
            Interlocked.CompareExchange(ref entry.State, decision == Decision.Approved ? Approved : Denied, Pending)
                != Pending)
        {
            return null;
        }
        return entry.ResumeUrl + (entry.ResumeUrl.Contains('?') ? '&' : '?') + ApprovalParameter + "=" + id;
    }

    // Claims a recorded decision for this exact request. Each decision can be claimed once.
    internal async Task<Decision?> ClaimAsync(HttpContext context, string? id, string userId, string target)
    {
        if (await GetSessionIdAsync(context) is not { } sessionId ||
            TryGet(id, sessionId, userId) is not { } entry || entry.Target != target)
        {
            return null;
        }

        var state = Volatile.Read(ref entry.State);
        if (state is not (Approved or Denied) || Interlocked.CompareExchange(ref entry.State, Claimed, state) != state)
        {
            return null;
        }
        cache.Remove(Key(id!));
        return state == Approved ? Decision.Approved : Decision.Denied;
    }

    // An authorization request is identified by all its parameters except this sample's own.
    internal static string AuthorizationTarget(IEnumerable<KeyValuePair<string, StringValues>> parameters) =>
        "authorize?" + string.Join('&', parameters
            .Where(parameter => parameter.Key is not (ApprovalParameter or "decision"))
            .OrderBy(parameter => parameter.Key, StringComparer.Ordinal)
            .SelectMany(parameter => parameter.Value.Select(value =>
                Uri.EscapeDataString(parameter.Key) + "=" + Uri.EscapeDataString(value ?? ""))));

    internal static string DeviceTarget(string userCode) => "device:" + userCode;

    internal static async Task<string?> GetSessionIdAsync(HttpContext context) =>
        StepUpGrants.GetSessionId(await context.AuthenticateAsync(IdentityConstants.ApplicationScheme));

    private Entry? TryGet(string? id, string sessionId, string userId) =>
        id is { Length: > 0 } && cache.TryGetValue(Key(id), out Entry? entry) && entry is not null &&
        entry.SessionId == sessionId && entry.UserId == userId && clock.GetUtcNow() < entry.ExpiresAt
            ? entry
            : null;

    private static (Type, string) Key(string id) => (typeof(OidcApprovals), id);

    private sealed class Entry(string sessionId, string userId, PendingSignIn signIn, string target, string resumeUrl,
        DateTimeOffset expiresAt)
    {
        internal int State = Pending;
        internal string SessionId { get; } = sessionId;
        internal string UserId { get; } = userId;
        internal PendingSignIn SignIn { get; } = signIn;
        internal string Target { get; } = target;
        internal string ResumeUrl { get; } = resumeUrl;
        internal DateTimeOffset ExpiresAt { get; } = expiresAt;
    }
}
