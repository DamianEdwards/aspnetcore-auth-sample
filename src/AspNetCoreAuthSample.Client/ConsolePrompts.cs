using System.Text;

namespace AspNetCoreAuthSample.Client;

internal static class ConsolePrompts
{
    internal static string ChooseFlow()
    {
        if (Console.IsInputRedirected)
        {
            throw new ClientException("Specify --flow when input is redirected.");
        }

        Console.WriteLine("Choose how to sign in:");
        Console.WriteLine("  1. Browser: authorization code flow with PKCE (default)");
        Console.WriteLine("  2. Device code: approve the sign-in on any device");
        Console.WriteLine("  3. Password: ASP.NET Core Identity API");
        Console.Write("Choice [1]: ");
        return Console.ReadLine()?.Trim() switch
        {
            "" or "1" => LoginFlows.Browser,
            "2" => LoginFlows.Device,
            "3" => LoginFlows.Password,
            _ => throw new ClientException("Enter 1, 2, or 3.")
        };
    }

    internal static bool Confirm(string prompt)
    {
        if (Console.IsInputRedirected)
        {
            throw new ClientException("Pass --yes to confirm when input is redirected.");
        }

        Console.Write(prompt + " [y/N]: ");
        return Console.ReadLine()?.Trim().ToLowerInvariant() is "y" or "yes";
    }

    internal static string ReadSecret(string prompt)
    {
        Console.Write(prompt);
        var value = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return value.ToString();
            }
            if (key.Key == ConsoleKey.Backspace && value.Length > 0)
            {
                value.Length--;
            }
            else if (!char.IsControl(key.KeyChar))
            {
                value.Append(key.KeyChar);
            }
        }
    }
}
