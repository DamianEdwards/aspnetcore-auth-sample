using AspNetCoreAuthSample.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Caching.Memory;

namespace AspNetCoreAuthSample.Security;

internal static class StepUpAuthentication
{
    internal const string AccountSecurity = "FreshAccountSecurity";
    internal const string PasswordChange = "OperationBoundPasswordChange";
    internal const string AccountDeletion = "OperationBoundAccountDeletion";
    internal const string SessionIdKey = "step-up-session-id";
    internal static readonly object NewSessionId = new();

    internal static void AddStepUpAuthentication(this IServiceCollection services)
    {
        services.AddMemoryCache();
        services.AddSingleton(TimeProvider.System);
        services.AddScoped<StepUpGrants>();
        services.AddScoped<CredentialPasskeyVerification>();
        services.Configure<IdentityPasskeyOptions>(options => options.UserVerificationRequirement = "required");
        services.AddScoped<SignInActivity>();
        services.AddScoped<IAuthorizationHandler, StepUpAuthorizationHandler>();
        services.AddSingleton<IAuthorizationMiddlewareResultHandler, StepUpAuthorizationResultHandler>();
        services.AddAuthorizationBuilder()
            .AddPolicy(AccountSecurity, policy => policy.RequireAuthenticatedUser()
                .AddRequirements(new StepUpRequirement(StepUpPurpose.AccountSecurity)))
            .AddPolicy(PasswordChange, policy => policy.RequireAuthenticatedUser()
                .AddRequirements(new StepUpRequirement(StepUpPurpose.PasswordChange)))
            .AddPolicy(AccountDeletion, policy => policy.RequireAuthenticatedUser()
                .AddRequirements(new StepUpRequirement(StepUpPurpose.AccountDeletion)));

        services.ConfigureApplicationCookie(options =>
        {
            options.Events.OnSigningIn = context =>
            {
                // RefreshSignInAsync preserves ticket properties; a new login gets a new ID.
                var sessionId = Guid.NewGuid().ToString("N");
                if (context.Properties.Items.TryAdd(SessionIdKey, sessionId))
                {
                    context.HttpContext.Items[NewSessionId] = sessionId;
                }
                return Task.CompletedTask;
            };
        });
    }
}

internal enum StepUpPurpose
{
    // Freshness-based: sign-in activity, two-factor settings, and sign-in credentials for five minutes.
    AccountSecurity,
    // Operation-bound: one password change.
    PasswordChange,
    AuthenticatorRecovery,
    // Operation-bound: one account deletion.
    AccountDeletion
}

internal static class StepUpPurposeExtensions
{
    // Operation-bound grants authorize one attempt, identified by the operation ID in the page URL.
    internal static bool IsOperationBound(this StepUpPurpose purpose) =>
        purpose is StepUpPurpose.PasswordChange or StepUpPurpose.AccountDeletion;
}

internal sealed class StepUpGrants(
    IMemoryCache cache,
    TimeProvider clock,
    SignInManager<ApplicationUser> signInManager,
    UserManager<ApplicationUser> userManager)
{
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    internal async Task<Guid?> IssueAsync(HttpContext context, ApplicationUser verifiedUser, StepUpPurpose purpose)
    {
        var ticket = await context.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (GetSessionId(ticket) is not { } sessionId)
        {
            throw new InvalidOperationException("The application ticket has no step-up session ID.");
        }

        return await IssueAsync(sessionId, verifiedUser, purpose);
    }

    internal Task<Guid?> IssueRecoveryAsync(HttpContext context, ApplicationUser verifiedUser) =>
        context.Items[StepUpAuthentication.NewSessionId] is string sessionId
            ? IssueAsync(sessionId, verifiedUser, StepUpPurpose.AuthenticatorRecovery)
            : throw new InvalidOperationException("Recovery sign-in did not create a new session.");

    // A user-verified passkey sign-in is itself a fresh verification, so the new session gets the account security
    // grant without verifying again (see AuditingSignInManager).
    internal Task IssueFreshSignInAsync(HttpContext context, ApplicationUser verifiedUser) =>
        context.Items[StepUpAuthentication.NewSessionId] is string sessionId
            ? IssueAsync(sessionId, verifiedUser, StepUpPurpose.AccountSecurity)
            : throw new InvalidOperationException("Sign-in did not create a new session.");

    private async Task<Guid?> IssueAsync(string sessionId, ApplicationUser verifiedUser, StepUpPurpose purpose)
    {
        Guid? operationId = purpose.IsOperationBound() ? Guid.NewGuid() : null;
        var now = clock.GetUtcNow();
        var grant = new Grant(
            verifiedUser.Id,
            await userManager.GetSecurityStampAsync(verifiedUser),
            await userManager.GetTwoFactorEnabledAsync(verifiedUser),
            now,
            now + Lifetime);
        cache.Set((sessionId, purpose, operationId), grant, Lifetime);
        return operationId;
    }

    internal async Task<bool> IsAuthorizedAsync(HttpContext context, StepUpPurpose purpose, bool consume = false)
    {
        Guid? operationId = null;
        if (purpose.IsOperationBound())
        {
            if (!Guid.TryParseExact(context.Request.Query["operation"].ToString(), "N", out var parsed))
            {
                return false;
            }
            operationId = parsed;
        }

        return await GetValidGrantAsync(context, purpose, operationId) is { } grant &&
            (consume ? grant.TryConsume() : !grant.IsConsumed);
    }

    // When the current browser session last verified for this purpose, if that verification still counts. Lets
    // the authorization server tell a client how recently the user stepped up.
    internal async Task<DateTimeOffset?> GetVerificationTimeAsync(HttpContext context, StepUpPurpose purpose) =>
        purpose.IsOperationBound()
            ? throw new ArgumentException("Operation-bound grants are claimed by their operation.", nameof(purpose))
            : (await GetValidGrantAsync(context, purpose, operationId: null))?.IssuedAt;

    private async Task<Grant?> GetValidGrantAsync(HttpContext context, StepUpPurpose purpose, Guid? operationId)
    {
        var ticket = await context.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (GetSessionId(ticket) is not { } sessionId ||
            !cache.TryGetValue((sessionId, purpose, operationId), out Grant? grant) || grant is null)
        {
            return null;
        }

        var user = await signInManager.ValidateSecurityStampAsync(ticket.Principal);
        if (user is null || user.Id != grant.UserId ||
            await userManager.GetSecurityStampAsync(user) != grant.SecurityStamp ||
            await userManager.GetTwoFactorEnabledAsync(user) != grant.TwoFactorEnabled ||
            (userManager.SupportsUserLockout && await userManager.IsLockedOutAsync(user)) ||
            clock.GetUtcNow() >= grant.ExpiresAt)
        {
            return null;
        }

        return grant;
    }

    internal static string? GetSessionId(AuthenticateResult ticket) =>
        ticket.Properties?.GetString(StepUpAuthentication.SessionIdKey);

    private sealed record Grant(string UserId, string SecurityStamp, bool TwoFactorEnabled, DateTimeOffset IssuedAt,
        DateTimeOffset ExpiresAt)
    {
        private int consumed;
        internal bool IsConsumed => Volatile.Read(ref consumed) != 0;
        internal bool TryConsume() => Interlocked.Exchange(ref consumed, 1) == 0;
    }
}

internal sealed record StepUpRequirement(StepUpPurpose Purpose) : IAuthorizationRequirement;

internal sealed record StaticSsrAuthorizationResource(HttpContext HttpContext);

internal sealed class StepUpAuthorizationHandler(StepUpGrants grants)
    : AuthorizationHandler<StepUpRequirement>
{
    private static readonly object AuthorizedPurposeKey = new();

    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context, StepUpRequirement requirement)
    {
        if (context.Resource is StaticSsrAuthorizationResource ssr)
        {
            // Static SSR reuses the endpoint decision; the mutation still claims its grant atomically.
            if (ssr.HttpContext.Items[AuthorizedPurposeKey] is StepUpPurpose purpose && purpose == requirement.Purpose)
            {
                context.Succeed(requirement);
            }
            return;
        }
        if (context.Resource is not HttpContext resource)
        {
            return;
        }

        resource.Response.Headers.CacheControl = "no-store";
        // Don't leak these URLs (which can carry operation IDs) to other sites. Use same-origin rather than
        // no-referrer: with no-referrer, Chromium sends Origin: null on form POSTs, which fails the WebAuthn origin
        // check. Blazor enhanced navigation keeps the first page's policy, so every protected page must use it.
        resource.Response.Headers["Referrer-Policy"] = "same-origin";
        if (context.User.Identity?.IsAuthenticated == true &&
            await grants.IsAuthorizedAsync(resource, requirement.Purpose))
        {
            resource.Items[AuthorizedPurposeKey] = requirement.Purpose;
            context.Succeed(requirement);
        }
    }
}

internal delegate string StepUpChallengeUrl(HttpContext context, StepUpPurpose purpose);

internal sealed class StepUpAuthorizationResultHandler(StepUpChallengeUrl challengeUrl) : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler fallback = new();

    public Task HandleAsync(RequestDelegate next, HttpContext context, AuthorizationPolicy policy,
        PolicyAuthorizationResult result)
    {
        if (result.Forbidden && result.AuthorizationFailure?.FailedRequirements.ToArray()
            is [StepUpRequirement requirement])
        {
            if (HttpMethods.IsGet(context.Request.Method))
            {
                context.Response.Redirect(challengeUrl(context, requirement.Purpose));
            }
            else
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                context.Response.ContentType = "text/plain";
                return context.Response.WriteAsync("Recent verification is required. Reopen the account management page and try again.");
            }
            return Task.CompletedTask;
        }

        return fallback.HandleAsync(next, context, policy, result);
    }
}
