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

var status = new Command("status", "Check whether your session is valid.");
status.SetAction((_, cancellationToken) =>
    SampleClient.RunAsync(client => client.ShowStatusAsync(cancellationToken)));
var history = new Command("login-history",
    "Show recent sign-in attempts to your account: when, the result, the method, and the client. " +
    "Requires you to have verified your identity in the last 5 minutes; the client asks you to if needed.");
history.SetAction((_, cancellationToken) =>
    SampleClient.RunAsync(client => client.ShowLoginHistoryAsync(cancellationToken)));
root.Subcommands.Add(new Command("auth", "Inspect your sign-in session.") { Subcommands = { status, history } });

return await root.Parse(args).InvokeAsync();
