using System.Text.Json;
using AspNetCoreAuthSample.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Caching.Memory;

namespace AspNetCoreAuthSample.Security;

internal sealed class CredentialPasskeyVerification(
    IPasskeyHandler<ApplicationUser> passkeys, UserManager<ApplicationUser> users, IMemoryCache cache,
    ILogger<CredentialPasskeyVerification> logger)
{
    private static readonly TimeSpan ChallengeLifetime = TimeSpan.FromMinutes(2);

    internal async Task<object> BeginAsync(HttpContext context, ApplicationUser user, string sessionId)
    {
        var request = await passkeys.MakeRequestOptionsAsync(user, context);
        var state = request.AssertionState ?? throw new InvalidOperationException("Identity did not return passkey assertion state.");
        var id = Guid.NewGuid();
        cache.Set((typeof(CredentialPasskeyVerification), sessionId, id),
            new Challenge(user.Id, state), ChallengeLifetime);
        return new { id, options = JsonSerializer.Deserialize<JsonElement>(request.RequestOptionsJson) };
    }

    internal async Task<bool> VerifyAsync(HttpContext context, ApplicationUser user, string sessionId,
        Guid id, string credentialJson)
    {
        if (!cache.TryGetValue((typeof(CredentialPasskeyVerification), sessionId, id), out Challenge? challenge) ||
            challenge is null || challenge.UserId != user.Id || challenge.TakeState() is not { } state)
        {
            return false;
        }

        var result = await passkeys.PerformAssertionAsync(new()
        {
            HttpContext = context,
            AssertionState = state,
            CredentialJson = credentialJson
        });
        if (!result.Succeeded || result.User.Id != user.Id)
        {
            logger.LogDebug("Credential-management passkey assertion was rejected: {Reason}", result.Failure?.Message);
            return false;
        }

        var saved = await users.AddOrUpdatePasskeyAsync(result.User, result.Passkey);
        if (!saved.Succeeded)
        {
            logger.LogWarning("Unable to save the verified passkey state: {ErrorCodes}.",
                string.Join(", ", saved.Errors.Select(error => error.Code)));
        }
        return saved.Succeeded;
    }

    private sealed class Challenge(string userId, string state)
    {
        private string? assertionState = state;
        internal string UserId { get; } = userId;
        internal string? TakeState() => Interlocked.Exchange(ref assertionState, null);
    }
}
