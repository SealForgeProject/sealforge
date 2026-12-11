using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Web.Auth;

/// <summary>
/// Command-mode handler for "setup-admin", invoked by the host TUI:
///   docker compose exec sealforge-web dotnet SealForge.Web.dll setup-admin
/// The password is read from an interactive terminal only and is never accepted
/// from arguments, environment variables or files.
/// </summary>
public static class FirstAdminCommand
{
    private const int ExitSuccess = 0;
    private const int ExitFailure = 1;

    public static async Task<int> RunAsync(IServiceProvider serviceProvider, ILogger logger)
    {
        if (Console.IsInputRedirected)
        {
            Console.Error.WriteLine(
                "ERROR: setup-admin requires an interactive terminal. Use the SealForge TUI command.");
            return ExitFailure;
        }

        try
        {
            using var scope = serviceProvider.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();

            if (await db.AuthRealms.AllAsync(r => r.ProviderType != Domain.Enums.AuthRealmProviderType.Local))
            {
                Console.Error.WriteLine("ERROR: The Local authentication realm is not initialized.");
                return ExitFailure;
            }

            if (await FirstAdminService.IsSetupCompletedAsync(db) ||
                await FirstAdminService.HasLocalAdminAsync(db))
            {
                Console.Error.WriteLine(
                    "ERROR: This database is already initialized. Use 'recover-admin' for an existing account.");
                return ExitFailure;
            }

            Console.WriteLine("Create the first SealForge administrator.");
            Console.WriteLine("MFA and a recovery code are enrolled on the first browser sign-in.");
            Console.WriteLine();

            var displayName = ReadRequired("Display name: ");
            var username = ReadRequired("Username: ");
            var password = ReadPassword("Password: ");
            var confirmation = ReadPassword("Confirm password: ");
            if (!string.Equals(password, confirmation, StringComparison.Ordinal))
            {
                Console.Error.WriteLine("ERROR: Passwords do not match.");
                return ExitFailure;
            }

            var result = await FirstAdminService.CreateAsync(db, displayName, username, password);
            if (!result.Succeeded)
            {
                Console.Error.WriteLine($"ERROR: {result.ErrorMessage}");
                return ExitFailure;
            }

            logger.LogInformation("First administrator created for '{Username}'.", result.Username);
            Console.WriteLine();
            Console.WriteLine($"Administrator '{result.Username}' created.");
            Console.WriteLine();
            Console.WriteLine("MFA IS NOT ENROLLED YET.");
            Console.WriteLine("Until MFA is enrolled, the account password alone can start MFA enrollment.");
            Console.WriteLine("Enroll MFA now, before someone who learns the password enrolls first.");
            Console.WriteLine("Sign in through the Web UI on a trusted device and network.");
            return ExitSuccess;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "First administrator setup failed: {Message}", ex.Message);
            Console.Error.WriteLine($"ERROR: First administrator setup failed — {ex.Message}");
            return ExitFailure;
        }
    }

    private static string ReadRequired(string prompt)
    {
        while (true)
        {
            Console.Write(prompt);
            var value = Console.ReadLine();
            if (value is null)
                throw new InvalidOperationException("Input ended before setup was complete.");
            value = value.Trim();
            if (!string.IsNullOrEmpty(value))
                return value;
            Console.WriteLine("A value is required.");
        }
    }

    private static string ReadPassword(string prompt)
    {
        Console.Write(prompt);
        var buffer = new System.Text.StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return buffer.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Length > 0)
                    buffer.Length--;
                continue;
            }

            if (!char.IsControl(key.KeyChar))
                buffer.Append(key.KeyChar);
        }
    }
}
