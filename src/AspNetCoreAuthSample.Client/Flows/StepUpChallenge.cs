using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace AspNetCoreAuthSample.Client.Flows;

// An RFC 9470 step-up challenge: the API wants a more recent or stronger verification than the access token
// records. The client signs in again with these acr_values and max_age, and the server asks the user to verify.
internal sealed partial record StepUpChallenge(string AcrValues, int? MaxAge)
{
    internal static StepUpChallenge? From(HttpResponseMessage response)
    {
        if (response.StatusCode != HttpStatusCode.Unauthorized)
        {
            return null;
        }

        foreach (var header in response.Headers.WwwAuthenticate)
        {
            if (!header.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) || header.Parameter is null)
            {
                continue;
            }

            var parameters = AuthParameter().Matches(header.Parameter).ToDictionary(
                match => match.Groups["name"].Value, match => match.Groups["value"].Value, StringComparer.OrdinalIgnoreCase);
            if (parameters.GetValueOrDefault("error") == "insufficient_user_authentication" &&
                parameters.GetValueOrDefault("acr_values") is { Length: > 0 } acrValues)
            {
                return new(acrValues, int.TryParse(parameters.GetValueOrDefault("max_age"), NumberStyles.None,
                    CultureInfo.InvariantCulture, out var maxAge) ? maxAge : null);
            }
        }
        return null;
    }

    // Parameters to add to the authorization or device authorization request.
    internal (string Name, string Value)[] RequestParameters => MaxAge is { } maxAge
        ? [("acr_values", AcrValues), ("max_age", maxAge.ToString(CultureInfo.InvariantCulture))]
        : [("acr_values", AcrValues)];

    // name="quoted value" or name=token (RFC 9110 auth-param).
    [GeneratedRegex("""(?<name>[A-Za-z0-9_-]+)=(?:"(?<value>[^"]*)"|(?<value>[^\s,"]+))""")]
    private static partial Regex AuthParameter();
}
