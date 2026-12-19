using System.Globalization;
using System.Security.Claims;
using AspNetCoreAuthSample.Data;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AspNetCoreAuthSample.Security;

// Step-up for API clients (RFC 9470). The API answers with an insufficient_user_authentication challenge naming an
// authentication context class reference (acr) and max_age. The client signs in again with acr_values and max_age;
// the authorization server sends the user through the web app's step-up page and issues tokens whose acr and
// auth_time say how and when the user verified. The API then checks those claims, as the web pages check grants.
internal static class OidcStepUp
{
    internal const string RecentSignInsAcr = "urn:aspnetcore-auth-sample:step-up:recent-sign-ins";
    internal const string MfaManagementAcr = "urn:aspnetcore-auth-sample:step-up:mfa-management";
    internal const string CredentialsAcr = "urn:aspnetcore-auth-sample:step-up:credentials";
    internal const string AcrClaim = "acr";
    internal const string AuthTimeClaim = "auth_time";
    // Private claim (no destination) that carries a device authorization request's acr_values to the approval page.
    private const string RequestedAcrClaim = "auth_sample_requested_acr";

    internal sealed record Verification(StepUpPurpose Purpose, DateTimeOffset VerifiedAt);

    // Clients can request the freshness-based policies, which authorize any number of calls for five minutes.
    // Each acr satisfies only its own policy, as each web grant does. Operation-bound password changes aren't
    // available to clients.
    private static readonly Dictionary<string, StepUpPurpose> Purposes = new(StringComparer.Ordinal)
    {
        [RecentSignInsAcr] = StepUpPurpose.RecentSignIns,
        [MfaManagementAcr] = StepUpPurpose.MfaManagement,
        [CredentialsAcr] = StepUpPurpose.Credentials
    };

    // The first supported value, in the client's order of preference (OpenID Connect Core §3.1.2.1).
    internal static StepUpPurpose? GetPurpose(IEnumerable<string> acrValues) =>
        acrValues.Select(acr => Purposes.TryGetValue(acr, out var purpose) ? purpose : (StepUpPurpose?)null)
            .FirstOrDefault(purpose => purpose is not null);

    private static string GetAcr(StepUpPurpose purpose) =>
        Purposes.FirstOrDefault(pair => pair.Value == purpose).Key ??
        throw new ArgumentOutOfRangeException(nameof(purpose), purpose, "Clients can't request this step-up.");

    // What a stepped-up token lets an app do, for the verification and approval pages. Device codes can be phished,
    // so users should see the elevated access before they verify and approve.
    internal static string DescribeAccess(StepUpPurpose purpose) => purpose switch
    {
        StepUpPurpose.RecentSignIns => "view your recent sign-in activity",
        StepUpPurpose.MfaManagement =>
            "view your two-factor authentication settings and generate new recovery codes, which replace your current ones",
        StepUpPurpose.Credentials => "view your sign-in credentials: password status, passkeys, and external logins",
        _ => throw new ArgumentOutOfRangeException(nameof(purpose), purpose, "Clients can't request this step-up.")
    };

    // OpenIddict handles device authorization requests itself, so copy any requested acr into the device and
    // user codes, where the approval page can read it.
    internal static void CarryDeviceStepUpRequests(OpenIddictServerBuilder options) =>
        options.AddEventHandler<OpenIddictServerEvents.ProcessSignInContext>(builder => builder
            .UseInlineHandler(context =>
            {
                if (context.EndpointType == OpenIddictServerEndpointType.DeviceAuthorization &&
                    context.Request?.GetAcrValues() is { } acrValues && GetPurpose(acrValues) is { } purpose)
                {
                    context.Principal?.SetClaim(RequestedAcrClaim, GetAcr(purpose));
                }
                return default;
            })
            .SetOrder(OpenIddictServerHandlers.PrepareDeviceCodePrincipal.Descriptor.Order - 1)
            .SetType(OpenIddictServerHandlerType.Custom));

    internal static StepUpPurpose? GetRequestedPurpose(ClaimsPrincipal? devicePrincipal) =>
        devicePrincipal?.GetClaim(RequestedAcrClaim) is { } acr ? GetPurpose([acr]) : null;

    internal static void AddClaims(ClaimsIdentity identity, Verification verification)
    {
        identity.SetClaim(AcrClaim, GetAcr(verification.Purpose));
        identity.AddClaim(new Claim(AuthTimeClaim,
            verification.VerifiedAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64));
    }

    // Reads the verification from an authorization or device code. Refreshed tokens don't carry it, so step-up
    // can't be extended by refreshing.
    internal static Verification? Read(ClaimsPrincipal principal) =>
        principal.GetClaim(AcrClaim) is { } acr && GetPurpose([acr]) is { } purpose &&
        long.TryParse(principal.GetClaim(AuthTimeClaim), NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            ? new Verification(purpose, DateTimeOffset.FromUnixTimeSeconds(seconds))
            : null;

    internal static RouteHandlerBuilder RequireStepUp(this RouteHandlerBuilder builder, StepUpPurpose purpose) =>
        builder.AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            if (await IsSatisfiedAsync(http, purpose))
            {
                return await next(context);
            }

            http.Response.Headers.WWWAuthenticate =
                "Bearer error=\"insufficient_user_authentication\", " +
                "error_description=\"Verify your identity again to continue.\", " +
                $"acr_values=\"{GetAcr(purpose)}\", max_age={(int)StepUpGrants.Lifetime.TotalSeconds}";
            return TypedResults.Unauthorized();
        });

    // Mirrors the web grant checks: the right purpose, verified within the grant lifetime, and the account's
    // security stamp (which changes with the password or MFA settings) unchanged since verification.
    private static async Task<bool> IsSatisfiedAsync(HttpContext context, StepUpPurpose purpose)
    {
        var principal = context.User;
        if (Read(principal) is not { } verification || verification.Purpose != purpose)
        {
            return false;
        }

        var age = context.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow() - verification.VerifiedAt;
        if (age < TimeSpan.Zero || age >= StepUpGrants.Lifetime)
        {
            return false;
        }

        var users = context.RequestServices.GetRequiredService<UserManager<ApplicationUser>>();
        var stamp = principal.GetClaim(users.Options.ClaimsIdentity.SecurityStampClaimType);
        return principal.GetClaim(Claims.Subject) is { } userId && await users.FindByIdAsync(userId) is { } user &&
            stamp is not null && stamp == await users.GetSecurityStampAsync(user) &&
            !(users.SupportsUserLockout && await users.IsLockedOutAsync(user));
    }
}
