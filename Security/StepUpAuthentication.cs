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
    internal const string SessionIdKey = "step-up-session-id";

    internal static void AddStepUpAuthentication(this IServiceCollection services)
    {
        services.AddMemoryCache();
        services.AddHttpContextAccessor();
        services.AddSingleton(TimeProvider.System);
        services.AddScoped<StepUpGrants>();
        services.AddScoped<IAuthorizationHandler, StepUpAuthorizationHandler>();
        services.AddSingleton<IAuthorizationMiddlewareResultHandler, StepUpAuthorizationResultHandler>();
        services.AddAuthorizationBuilder()
            .AddPolicy(MfaManagement, policy => policy.RequireAuthenticatedUser()
                .AddRequirements(new StepUpRequirement(OperationBound: false)))
            .AddPolicy(PasswordChange, policy => policy.RequireAuthenticatedUser()
                .AddRequirements(new StepUpRequirement(OperationBound: true)));

        services.ConfigureApplicationCookie(options =>
        {
            options.Events.OnSigningIn = context =>
            {
                // RefreshSignInAsync preserves ticket properties; a new login gets a new ID.
                context.Properties.Items.TryAdd(SessionIdKey, Guid.NewGuid().ToString("N"));
                return Task.CompletedTask;
            };
        });
    }
}

internal sealed class StepUpGrants(
    IMemoryCache cache,
    TimeProvider clock,
    SignInManager<ApplicationUser> signInManager,
    UserManager<ApplicationUser> userManager)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    internal async Task<Guid?> IssueAsync(HttpContext context, ApplicationUser verifiedUser, bool operationBound)
    {
        var ticket = await context.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (GetSessionId(ticket) is not { } sessionId)
        {
            throw new InvalidOperationException("The application ticket has no step-up session ID.");
        }

        Guid? operationId = operationBound ? Guid.NewGuid() : null;
        var grant = new Grant(
            verifiedUser.Id,
            await userManager.GetSecurityStampAsync(verifiedUser),
            await userManager.GetTwoFactorEnabledAsync(verifiedUser),
            clock.GetUtcNow() + Lifetime);
        cache.Set((sessionId, operationId), grant, Lifetime);
        return operationId;
    }

    internal async Task<bool> IsAuthorizedAsync(HttpContext context, bool operationBound, bool consume = false)
    {
        Guid? operationId = null;
        if (operationBound)
        {
            if (!Guid.TryParseExact(context.Request.Query["operation"].ToString(), "N", out var parsed))
            {
                return false;
            }
            operationId = parsed;
        }

        var ticket = await context.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (GetSessionId(ticket) is not { } sessionId ||
            !cache.TryGetValue((sessionId, operationId), out Grant? grant) || grant is null)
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

internal sealed record StepUpRequirement(bool OperationBound) : IAuthorizationRequirement;

internal sealed class StepUpAuthorizationHandler(StepUpGrants grants, IHttpContextAccessor httpContextAccessor)
    : AuthorizationHandler<StepUpRequirement>
{
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context, StepUpRequirement requirement)
    {
        // Endpoint middleware supplies HttpContext; the static SSR router checks the same policy again.
        var resource = context.Resource as HttpContext ?? httpContextAccessor.HttpContext;
        if (resource is null)
        {
            return;
        }
        if (context.Resource is HttpContext)
        {
            resource.Response.Headers.CacheControl = "no-store";
            resource.Response.Headers["Referrer-Policy"] = "no-referrer";
        }

        if (context.User.Identity?.IsAuthenticated == true &&
            await grants.IsAuthorizedAsync(resource, requirement.OperationBound))
        {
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
                var purpose = requirement.OperationBound ? "password-change" : "mfa-management";
                context.Response.Redirect($"{context.Request.PathBase}/Account/Manage/StepUp/{purpose}");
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
