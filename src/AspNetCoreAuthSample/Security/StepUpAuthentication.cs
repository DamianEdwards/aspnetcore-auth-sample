using AspNetCoreAuthSample.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Caching.Memory;

namespace AspNetCoreAuthSample.Security;

internal static class StepUpAuthentication
{
    internal const string MfaManagement = "FreshMfaManagement";
    internal const string PasswordChange = "OperationBoundPasswordChange";
    internal const string RecentSignIns = "FreshRecentSignIns";
    internal const string Credentials = "FreshCredentialManagement";
    internal const string SessionIdKey = "step-up-session-id";
    internal static readonly object NewSessionId = new();

    internal static void AddStepUpAuthentication(this IServiceCollection services)
    {
        services.AddMemoryCache();
        services.AddSingleton(TimeProvider.System);
        services.AddScoped<StepUpGrants>();
        services.AddScoped<CredentialPasskeyVerification>();
        services.Configure<IdentityPasskeyOptions>(options => options.UserVerificationRequirement = "required");
        services.AddSingleton<SignInActivity>();
        services.AddScoped<IAuthorizationHandler, StepUpAuthorizationHandler>();
        services.AddSingleton<IAuthorizationMiddlewareResultHandler, StepUpAuthorizationResultHandler>();
        services.AddAuthorizationBuilder()
            .AddPolicy(MfaManagement, policy => policy.RequireAuthenticatedUser()
                .AddRequirements(new StepUpRequirement(StepUpPurpose.MfaManagement)))
            .AddPolicy(PasswordChange, policy => policy.RequireAuthenticatedUser()
                .AddRequirements(new StepUpRequirement(StepUpPurpose.PasswordChange)))
            .AddPolicy(RecentSignIns, policy => policy.RequireAuthenticatedUser()
                .AddRequirements(new StepUpRequirement(StepUpPurpose.RecentSignIns)))
            .AddPolicy(Credentials, policy => policy.RequireAuthenticatedUser()
                .AddRequirements(new StepUpRequirement(StepUpPurpose.Credentials)));

        services.ConfigureApplicationCookie(options =>
        {
            options.Events.OnSigningIn = context =>
            {
                // RefreshSignInAsync preserves ticket properties; a new login gets a new ID.
                var sessionId = Guid.NewGuid().ToString("N");
                if (context.Properties.Items.TryAdd(SessionIdKey, sessionId) &&
                    context.Principal is { } principal)
                {
                    context.HttpContext.Items[NewSessionId] = sessionId;
                    var services = context.HttpContext.RequestServices;
                    var userId = services.GetRequiredService<UserManager<ApplicationUser>>().GetUserId(principal);
                    if (userId is not null)
                    {
                        services.GetRequiredService<SignInActivity>().Record(userId);
                    }
                }
                return Task.CompletedTask;
            };
        });
    }
}

internal enum StepUpPurpose
{
    MfaManagement,
    PasswordChange,
    RecentSignIns,
    Credentials,
    AuthenticatorRecovery
}

internal sealed class StepUpGrants(
    IMemoryCache cache,
    TimeProvider clock,
    SignInManager<ApplicationUser> signInManager,
    UserManager<ApplicationUser> userManager)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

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

    private async Task<Guid?> IssueAsync(string sessionId, ApplicationUser verifiedUser, StepUpPurpose purpose)
    {
        Guid? operationId = purpose == StepUpPurpose.PasswordChange ? Guid.NewGuid() : null;
        var grant = new Grant(
            verifiedUser.Id,
            await userManager.GetSecurityStampAsync(verifiedUser),
            await userManager.GetTwoFactorEnabledAsync(verifiedUser),
            clock.GetUtcNow() + Lifetime);
        cache.Set((sessionId, purpose, operationId), grant, Lifetime);
        return operationId;
    }

    internal async Task<bool> IsAuthorizedAsync(HttpContext context, StepUpPurpose purpose, bool consume = false)
    {
        Guid? operationId = null;
        if (purpose == StepUpPurpose.PasswordChange)
        {
            if (!Guid.TryParseExact(context.Request.Query["operation"].ToString(), "N", out var parsed))
            {
                return false;
            }
            operationId = parsed;
        }

        var ticket = await context.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (GetSessionId(ticket) is not { } sessionId ||
            !cache.TryGetValue((sessionId, purpose, operationId), out Grant? grant) || grant is null)
        {
            return false;
        }

        var user = await signInManager.ValidateSecurityStampAsync(ticket.Principal);
        if (user is null || user.Id != grant.UserId ||
            await userManager.GetSecurityStampAsync(user) != grant.SecurityStamp ||
            await userManager.GetTwoFactorEnabledAsync(user) != grant.TwoFactorEnabled ||
            (userManager.SupportsUserLockout && await userManager.IsLockedOutAsync(user)) ||
            clock.GetUtcNow() >= grant.ExpiresAt)
        {
            return false;
        }

        return consume ? grant.TryConsume() : !grant.IsConsumed;
    }

    internal static string? GetSessionId(AuthenticateResult ticket) =>
        ticket.Properties?.GetString(StepUpAuthentication.SessionIdKey);

    private sealed record Grant(string UserId, string SecurityStamp, bool TwoFactorEnabled, DateTimeOffset ExpiresAt)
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
        // WebAuthn validates the Origin on the credential form POST. With
        // no-referrer, Chromium sends Origin: null for that navigation.
        resource.Response.Headers["Referrer-Policy"] =
            requirement.Purpose == StepUpPurpose.Credentials ? "same-origin" : "no-referrer";
        if (context.User.Identity?.IsAuthenticated == true &&
            await grants.IsAuthorizedAsync(resource, requirement.Purpose))
        {
            resource.Items[AuthorizedPurposeKey] = requirement.Purpose;
            context.Succeed(requirement);
        }
    }
}

internal sealed class StepUpAuthorizationResultHandler : IAuthorizationMiddlewareResultHandler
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
                var purpose = requirement.Purpose switch
                {
                    StepUpPurpose.MfaManagement => "mfa-management",
                    StepUpPurpose.PasswordChange => "password-change",
                    StepUpPurpose.RecentSignIns => "recent-sign-ins",
                    StepUpPurpose.Credentials => "credentials",
                    _ => throw new InvalidOperationException("Unknown step-up purpose.")
                };
                var destination = requirement.Purpose == StepUpPurpose.Credentials
                    ? context.Request.Path.Value?.ToUpperInvariant() switch
                    {
                        "/ACCOUNT/MANAGE/EMAIL" => "?destination=email",
                        "/ACCOUNT/MANAGE/EXTERNALLOGINS" => "?destination=external",
                        "/ACCOUNT/MANAGE/SETPASSWORD" => "?destination=set-password",
                        _ => ""
                    }
                    : "";
                context.Response.Redirect($"{context.Request.PathBase}/Account/Manage/StepUp/{purpose}{destination}");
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
