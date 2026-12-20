using Spectre.Console;

namespace AspNetCoreAuthSample.Client;

// Terminal input and output, built on Spectre.Console. The sign-in flows call these methods rather than Spectre
// directly, so the authentication code stays readable without knowing the UI library.
//
// Spectre.Console treats text in square brackets as markup. Text from the server or the user (app names, passkey
// names, URLs, error messages) must only reach it through the *Interpolated methods, which escape each value, or
// through Markup.Escape or Text. Otherwise a value such as "[red]" would change the output or throw.
internal static class ConsoleUi
{
    private static readonly IAnsiConsole Errors = AnsiConsole.Create(new AnsiConsoleSettings
    {
        Out = new AnsiConsoleOutput(Console.Error)
    });

    internal static void Line(string text = "") => AnsiConsole.WriteLine(text);

    internal static void Success(string text) => AnsiConsole.MarkupLineInterpolated($"[green]{text}[/]");

    internal static void Notice(string text) => AnsiConsole.MarkupLineInterpolated($"[yellow]{text}[/]");

    internal static void Hint(string text) => AnsiConsole.MarkupLineInterpolated($"[grey]{text}[/]");

    internal static void Error(string text) => Errors.MarkupLineInterpolated($"[red]{text}[/]");

    internal static void Field(string label, string value) =>
        AnsiConsole.MarkupLineInterpolated($"[bold]{label}:[/] {value}");

    internal static void RequireInteractive(string message)
    {
        if (Console.IsInputRedirected)
        {
            throw new ClientException(message);
        }
    }

    internal static string ChooseFlow()
    {
        RequireInteractive("Specify --flow when input is redirected.");
        return AnsiConsole.Prompt(new SelectionPrompt<string>()
            .Title("Choose how to sign in:")
            .AddChoices(LoginFlows.Browser, LoginFlows.Device, LoginFlows.Password)
            .UseConverter(flow => flow switch
            {
                LoginFlows.Browser => "Browser: authorization code flow with PKCE (recommended)",
                LoginFlows.Device => "Device code: approve the sign-in on any device",
                _ => "Password: ASP.NET Core Identity API"
            }));
    }

    internal static string Ask(string prompt) =>
        AnsiConsole.Prompt(new TextPrompt<string>(Markup.Escape(prompt))).Trim();

    // Shows nothing while typing, so the length isn't revealed either.
    internal static string ReadSecret(string prompt) =>
        AnsiConsole.Prompt(new TextPrompt<string>(Markup.Escape(prompt)).Secret(null));

    internal static bool Confirm(string prompt)
    {
        RequireInteractive("Pass --yes to confirm when input is redirected.");
        return AnsiConsole.Prompt(new ConfirmationPrompt(Markup.Escape(prompt)) { DefaultValue = false });
    }

    internal static void ShowBrowserSignIn(bool stepUp, Uri authorizeUri)
    {
        AnsiConsole.MarkupLineInterpolated(
            $"Opening your browser to {(stepUp ? "verify your identity" : "sign in")}. If it doesn't open, visit:");
        Url(authorizeUri);
    }

    // The URLs and code are on their own lines, without borders, so they're easy to copy.
    internal static void ShowDeviceCode(bool stepUp, Uri verificationUri, string userCode, Uri? verificationUriComplete)
    {
        AnsiConsole.MarkupLineInterpolated(
            $"To {(stepUp ? "verify your identity" : "sign in")}, open this page on any device and enter the code:");
        Url(verificationUri);
        AnsiConsole.MarkupLineInterpolated($"  Code: [bold yellow]{userCode}[/]");
        if (verificationUriComplete is not null)
        {
            AnsiConsole.WriteLine("Or open this link, which includes the code:");
            Url(verificationUriComplete);
        }
        Hint("Check that the code shown in your browser matches this one before you approve it.");
    }

    // Written directly rather than through Spectre.Console, which wraps text to the terminal width with hard line
    // breaks; a long URL would be split and no longer work when copied.
    private static void Url(Uri uri) => Console.Out.WriteLine("  " + uri.AbsoluteUri);

    // Shows a spinner while waiting for the user to finish in the browser.
    internal static Task<T> WaitAsync<T>(string status, Func<Task<T>> work) =>
        AnsiConsole.Status().StartAsync(Markup.Escape(status + " Press Ctrl+C to cancel."), _ => work());

    internal static void Write(Table table) => AnsiConsole.Write(table);
}
