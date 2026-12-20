using System.Text.Json;
using System.Text.Json.Serialization;
using AspNetCoreAuthSample.Client.Flows;

namespace AspNetCoreAuthSample.Client;

// Source-generated JSON metadata, so serialization doesn't rely on reflection (trimming and native AOT friendly).

// Requests to and responses from the server, using the same web defaults as System.Net.Http.Json.
[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(PasswordFlow.LoginRequest))]
[JsonSerializable(typeof(PasswordFlow.RefreshRequest))]
[JsonSerializable(typeof(PasswordFlow.LoginProblem))]
[JsonSerializable(typeof(TokenResponses.IdentityToken))]
[JsonSerializable(typeof(TokenResponses.OidcToken))]
[JsonSerializable(typeof(TokenResponses.OAuthError))]
[JsonSerializable(typeof(DeviceCodeFlow.DeviceAuthorization))]
[JsonSerializable(typeof(SampleClient.Hello))]
[JsonSerializable(typeof(SampleClient.LoginHistoryEntry[]))]
[JsonSerializable(typeof(SampleClient.MfaStatus))]
[JsonSerializable(typeof(SampleClient.RecoveryCodes))]
[JsonSerializable(typeof(SampleClient.Credentials))]
internal sealed partial class ApiJsonContext : JsonSerializerContext;

// The saved session file, using default (PascalCase) options so existing files keep loading.
[JsonSerializable(typeof(Session))]
internal sealed partial class SessionJsonContext : JsonSerializerContext;
