using System.CommandLine;
using System.CommandLine.Help;
using AspNetCoreAuthSample.Client;

var root = new RootCommand("ASP.NET Core authentication sample client. Set AUTH_SAMPLE_URL to override https://localhost:7183.")
{
    Action = new HelpAction()
};

var flow = new Option<string?>("--flow")
{
    Description = "Sign-in flow: browser (authorization code with PKCE), device (device code), or password " +
        "(ASP.NET Core Identity API). Prompts when omitted."
};
flow.AcceptOnlyFromAmong(LoginFlows.Browser, LoginFlows.Device, LoginFlows.Password);

var login = new Command("login", "Sign in to the sample app.") { Options = { flow } };
login.SetAction((result, cancellationToken) =>
    SampleClient.RunAsync(client => client.LoginAsync(result.GetValue(flow), cancellationToken)));
root.Subcommands.Add(login);

var logout = new Command("logout",
    "Sign out: revoke the session's tokens on the server (browser and device flows) and delete the local session.");
logout.SetAction((_, cancellationToken) =>
    SampleClient.RunAsync(client => client.LogoutAsync(cancellationToken)));
root.Subcommands.Add(logout);

var hello = new Command("hello",
    "Call an API that only requires you to be signed in, like the web app's Auth Required page. Works with any " +
    "sign-in flow and never asks you to verify your identity again.");
hello.SetAction((_, cancellationToken) =>
    SampleClient.RunAsync(client => client.SayHelloAsync(cancellationToken)));
root.Subcommands.Add(hello);

var status = new Command("status", "Check whether your session is valid.");
status.SetAction((_, cancellationToken) =>
    SampleClient.RunAsync(client => client.ShowStatusAsync(cancellationToken)));
var history = new Command("login-history",
    "Show recent sign-in attempts to your account: when, the result, the method, and the client. " +
    "Requires you to have verified your identity in the last 5 minutes; the client asks you to if needed.");
history.SetAction((_, cancellationToken) =>
    SampleClient.RunAsync(client => client.ShowLoginHistoryAsync(cancellationToken)));
root.Subcommands.Add(new Command("auth", "Inspect your sign-in session.") { Subcommands = { status, history } });

// Account management. Each command needs a recent identity verification, as the web app's account security pages
// do. One verification covers all of them, and auth login-history, for 5 minutes.
var mfaStatus = new Command("status",
    "Show your two-factor authentication settings and how many recovery codes are left. Requires you to have " +
    "verified your identity in the last 5 minutes; the client asks you to if needed.");
mfaStatus.SetAction((_, cancellationToken) =>
    SampleClient.RunAsync(client => client.ShowMfaStatusAsync(cancellationToken)));
var yes = new Option<bool>("--yes") { Description = "Don't ask for confirmation." };
var resetCodes = new Command("reset-recovery-codes",
    "Replace your recovery codes with a new set. Your current codes stop working. Requires the same verification " +
    "as mfa status.") { Options = { yes } };
resetCodes.SetAction((result, cancellationToken) =>
    SampleClient.RunAsync(client => client.ResetRecoveryCodesAsync(result.GetValue(yes), cancellationToken)));
root.Subcommands.Add(new Command("mfa", "Manage two-factor authentication.") { Subcommands = { mfaStatus, resetCodes } });

var credentialsList = new Command("list",
    "List your sign-in credentials: password, passkeys, and external logins. Requires the same verification as " +
    "mfa status.");
credentialsList.SetAction((_, cancellationToken) =>
    SampleClient.RunAsync(client => client.ShowCredentialsAsync(cancellationToken)));
root.Subcommands.Add(new Command("credentials", "View your sign-in credentials.") { Subcommands = { credentialsList } });

return await root.Parse(args).InvokeAsync();
