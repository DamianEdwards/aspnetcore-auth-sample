using Microsoft.AspNetCore.Http.Extensions;

namespace AspNetCoreAuthSample.Security;

[AttributeUsage(AttributeTargets.Class)]
internal sealed class StepUpDestinationAttribute(string destination) : Attribute
{
    internal string Destination { get; } = destination;
}

internal static class AccountStepUpChallenge
{
    internal static string BuildUrl(HttpContext context, StepUpPurpose purpose)
    {
        var destination = context.GetEndpoint()?.Metadata.GetMetadata<StepUpDestinationAttribute>();
        var query = destination is null ? QueryString.Empty : QueryString.Create("destination", destination.Destination);
        return UriHelper.BuildRelative(context.Request.PathBase, GetPath(purpose), query);
    }

    // Sends the user through step-up and then back to a pending OpenID Connect request (see IsOidcReturnUrl).
    internal static string BuildUrl(HttpContext context, StepUpPurpose purpose, string returnUrl) =>
        UriHelper.BuildRelative(context.Request.PathBase, GetPath(purpose), QueryString.Create("returnUrl", returnUrl));

    // Step-up only returns to the client authorization and device approval endpoints, never to arbitrary URLs.
    internal static bool IsOidcReturnUrl(string? url) =>
        url is not null && Uri.IsWellFormedUriString(url, UriKind.Relative) &&
        (url.StartsWith("/connect/authorize?", StringComparison.Ordinal) ||
            url.StartsWith(OidcAuthentication.VerificationPath + "?", StringComparison.Ordinal));

    private static string GetPath(StepUpPurpose purpose) => "/Account/Manage/StepUp/" + purpose switch
    {
        StepUpPurpose.MfaManagement => "mfa-management",
        StepUpPurpose.PasswordChange => "password-change",
        StepUpPurpose.RecentSignIns => "recent-sign-ins",
        StepUpPurpose.Credentials => "credentials",
        _ => throw new InvalidOperationException("Unknown step-up purpose.")
    };
}
