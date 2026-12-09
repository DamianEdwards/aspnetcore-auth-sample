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
        var segment = purpose switch
        {
            StepUpPurpose.MfaManagement => "mfa-management",
            StepUpPurpose.PasswordChange => "password-change",
            StepUpPurpose.RecentSignIns => "recent-sign-ins",
            StepUpPurpose.Credentials => "credentials",
            _ => throw new InvalidOperationException("Unknown step-up purpose.")
        };
        var destination = context.GetEndpoint()?.Metadata.GetMetadata<StepUpDestinationAttribute>();
        var query = destination is null ? QueryString.Empty : QueryString.Create("destination", destination.Destination);
        return UriHelper.BuildRelative(context.Request.PathBase, $"/Account/Manage/StepUp/{segment}", query);
    }
}
