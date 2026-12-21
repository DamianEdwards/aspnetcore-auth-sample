using System.Security.Claims;
using AspNetCoreAuthSample.Components.Account;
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

        // Requires only a signed-in user, like the web app's /auth page: any access token works, with no step-up.
        var api = app.MapGroup("/api")
            .WithMetadata(new SkipStatusCodePagesAttribute())
            .RequireAuthorization(TokenPolicy);
        api.AddEndpointFilter(NoStore);
        api.MapGet("/hello", async (ClaimsPrincipal principal, UserManager<ApplicationUser> users) =>
            await FindUserAsync(principal, users) is { } user
                ? TypedResults.Ok(new Hello((await users.GetUserNameAsync(user))!))
                : Forbid());

        var auth = app.MapGroup("/api/auth")
            .WithMetadata(new SkipStatusCodePagesAttribute())
            .RequireAuthorization(TokenPolicy);
        auth.AddEndpointFilter(NoStore);

        auth.MapGet("/status", () => TypedResults.NoContent());
        // Matches the web page's account security step-up; see OidcStepUp.
        auth.MapGet("/login-history", GetLoginHistory).RequireStepUp(StepUpPurpose.AccountSecurity);

        // Freshness-based step-up, matching the web pages: a verification authorizes any number of calls for five
        // minutes, and using it doesn't extend it.
        var account = app.MapGroup("/api/account")
            .WithMetadata(new SkipStatusCodePagesAttribute())
            .RequireAuthorization(TokenPolicy);
        account.AddEndpointFilter(NoStore);
        account.MapGet("/mfa", GetMfaStatus).RequireStepUp(StepUpPurpose.AccountSecurity);
        account.MapPost("/mfa/recovery-codes", ResetRecoveryCodes).RequireStepUp(StepUpPurpose.AccountSecurity);
        account.MapGet("/credentials", GetCredentials).RequireStepUp(StepUpPurpose.AccountSecurity);
    }

    private static readonly AuthorizationPolicy TokenPolicy = new AuthorizationPolicyBuilder(
            IdentityConstants.BearerScheme, OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)
        .RequireAuthenticatedUser().Build();

    private static async ValueTask<object?> NoStore(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        context.HttpContext.Response.Headers.CacheControl = "no-store";
        return await next(context);
    }

    private static IResult Forbid() => TypedResults.Forbid(authenticationSchemes:
        [IdentityConstants.BearerScheme, OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme]);

    private static async Task<ApplicationUser?> FindUserAsync(ClaimsPrincipal principal, UserManager<ApplicationUser> users) =>
        (principal.FindFirstValue(Claims.Subject) ?? users.GetUserId(principal)) is { } userId
            ? await users.FindByIdAsync(userId)
            : null;

    private static async Task<IResult> GetMfaStatus(ClaimsPrincipal principal, UserManager<ApplicationUser> users) =>
        await FindUserAsync(principal, users) is { } user
            ? TypedResults.Ok(new MfaStatus(
                await users.GetTwoFactorEnabledAsync(user),
                await users.CountRecoveryCodesAsync(user)))
            : Forbid();

    private static async Task<IResult> ResetRecoveryCodes(ClaimsPrincipal principal, UserManager<ApplicationUser> users,
        ILoggerFactory loggers)
    {
        if (await FindUserAsync(principal, users) is not { } user)
        {
            return Forbid();
        }
        if (!await users.GetTwoFactorEnabledAsync(user))
        {
            return TypedResults.Problem(statusCode: StatusCodes.Status409Conflict,
                detail: "Two-factor authentication isn't enabled. Set up an authenticator app in the web app first.");
        }

        var codes = await users.GenerateNewTwoFactorRecoveryCodesAsync(user, 10);
        loggers.CreateLogger(typeof(ConsoleAuthenticationEndpoints)).LogInformation(
            "User with ID '{UserId}' has generated new 2FA recovery codes from an API client.", user.Id);
        return TypedResults.Ok(new RecoveryCodes([.. codes ?? []]));
    }

    private static async Task<IResult> GetCredentials(ClaimsPrincipal principal, UserManager<ApplicationUser> users)
    {
        if (await FindUserAsync(principal, users) is not { } user)
        {
            return Forbid();
        }

        var passkeys = await users.GetPasskeysAsync(user);
        var logins = await users.GetLoginsAsync(user);
        return TypedResults.Ok(new Credentials(
            await users.HasPasswordAsync(user),
            [.. passkeys.Select(passkey => new Passkey(PasskeyAuthenticators.GetDisplayName(passkey), passkey.CreatedAt))],
            [.. logins.Select(login => login.ProviderDisplayName ?? login.LoginProvider)]));
    }

    private static async Task<IResult> GetLoginHistory(ClaimsPrincipal principal, UserManager<ApplicationUser> users,
        SignInActivity activity) =>
        (principal.FindFirstValue(Claims.Subject) ?? users.GetUserId(principal)) is { } userId
            ? TypedResults.Ok((await activity.GetRecentAsync(userId)).Select(entry => new LoginHistoryEntry(
                entry.Time, entry.Outcome.ToString(), entry.Method.ToString(), entry.Client)))
            : Forbid();

    // Outcome and method are stable identifiers (enum names); clients map them to display text.
    private sealed record LoginHistoryEntry(DateTimeOffset Time, string Outcome, string Method, string Client);

    // Two-factor authentication is on only after an authenticator app is set up and verified. (The step-up page
    // creates an unverified setup key, so a stored key alone doesn't mean an app is set up.)
    private sealed record Hello(string UserName);

    private sealed record MfaStatus(bool TwoFactorEnabled, int RecoveryCodesLeft);

    private sealed record RecoveryCodes(string[] Codes);

    private sealed record Passkey(string Name, DateTimeOffset CreatedAt);

    private sealed record Credentials(bool HasPassword, Passkey[] Passkeys, string[] ExternalLogins);
}
