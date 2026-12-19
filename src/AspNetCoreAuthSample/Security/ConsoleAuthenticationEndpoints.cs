using System.Security.Claims;
using AspNetCoreAuthSample.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.Data;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Validation.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AspNetCoreAuthSample.Security;

internal static class ConsoleAuthenticationEndpoints
{
    internal static void MapConsoleAuthentication(this WebApplication app)
    {
        var identity = app.MapGroup("/api/identity")
            .WithMetadata(new SkipStatusCodePagesAttribute());
        identity.AddEndpointFilter(async (context, next) =>
        {
            var request = context.HttpContext.Request;
            switch ((context.HttpContext.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText)
            {
                case "/api/identity/login":
                    // Keep cookie sessions, remembered browsers, and recovery-code sign-in in the web flow.
                    if (request.Query.ContainsKey("useCookies") || request.Query.ContainsKey("useSessionCookies") ||
                        request.Headers.ContainsKey("Cookie") ||
                        context.Arguments.OfType<LoginRequest>().Single().TwoFactorRecoveryCode is { Length: > 0 })
                    {
                        return Results.BadRequest();
                    }
                    break;
                case "/api/identity/refresh":
                    break;
                default:
                    return Results.NotFound();
            }

            context.HttpContext.Response.Headers.CacheControl = "no-store";
            return await next(context);
        });
        identity.MapIdentityApi<ApplicationUser>();

        var auth = app.MapGroup("/api/auth")
            .WithMetadata(new SkipStatusCodePagesAttribute())
            .RequireAuthorization(new AuthorizationPolicyBuilder(IdentityConstants.BearerScheme,
                    OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser().Build());
        auth.AddEndpointFilter(async (context, next) =>
        {
            context.HttpContext.Response.Headers.CacheControl = "no-store";
            return await next(context);
        });

        auth.MapGet("/status", () => TypedResults.NoContent());
        // Matches the web page's single-factor step-up; see OidcStepUp.
        auth.MapGet("/login-history", GetLoginHistory).RequireStepUp(StepUpPurpose.RecentSignIns);
    }

    private static async Task<IResult> GetLoginHistory(ClaimsPrincipal principal, UserManager<ApplicationUser> users,
        SignInActivity activity) =>
        (principal.FindFirstValue(Claims.Subject) ?? users.GetUserId(principal)) is { } userId
            ? TypedResults.Ok((await activity.GetRecentAsync(userId)).Select(entry => new LoginHistoryEntry(
                entry.Time, entry.Outcome.ToString(), entry.Method.ToString(), entry.Client)))
            : TypedResults.Forbid(authenticationSchemes:
                [IdentityConstants.BearerScheme, OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme]);

    // Outcome and method are stable identifiers (enum names); clients map them to display text.
    private sealed record LoginHistoryEntry(DateTimeOffset Time, string Outcome, string Method, string Client);
}
