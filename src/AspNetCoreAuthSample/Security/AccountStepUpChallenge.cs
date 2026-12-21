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

    // Sends the user through step-up combined with approving a pending app sign-in (see OidcApprovals).
    internal static string BuildUrl(HttpContext context, StepUpPurpose purpose, string approvalRequestId) =>
        UriHelper.BuildRelative(context.Request.PathBase, GetPath(purpose),
            QueryString.Create(OidcApprovals.RequestParameter, approvalRequestId));

    private static string GetPath(StepUpPurpose purpose) => "/Account/Manage/StepUp/" + purpose switch
    {
        StepUpPurpose.AccountSecurity => "account-security",
        StepUpPurpose.PasswordChange => "password-change",
        StepUpPurpose.AccountDeletion => "account-deletion",
        _ => throw new InvalidOperationException("Unknown step-up purpose.")
    };
}
