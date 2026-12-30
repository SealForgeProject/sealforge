using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Web.Auth;

/// <summary>
/// Read-only command-mode handler for the "setup-status" CLI argument,
/// invoked by the host TUI to reconcile its install state with the database:
///   docker compose exec -T sealforge-web dotnet /app/SealForge.Web.dll setup-status
/// Prints "setup-status: required" or "setup-status: complete" and exits 0
/// when the check succeeded; an error exits 1.
/// </summary>
public static class SetupStatusCommand
{
    public const string RequiredOutput = "setup-status: required";
    public const string CompleteOutput = "setup-status: complete";
    private const int ExitSuccess = 0;
    private const int ExitFailure = 1;

    /// <summary>
    /// True when setup-admin would refuse because the first administrator
    /// already exists (including a disabled one) or the setup marker is set.
    /// </summary>
    public static async Task<bool> IsCompleteAsync(
        SealForgeDbContext db,
        CancellationToken cancellationToken = default)
    {
        return await FirstAdminService.IsSetupCompletedAsync(db) ||
            await FirstAdminService.HasLocalAdminAsync(db);
    }

    public static async Task<int> RunAsync(
        IServiceProvider serviceProvider,
        ILogger logger,
        TextWriter? output = null,
        TextWriter? error = null,
        CancellationToken cancellationToken = default)
    {
        output ??= Console.Out;
        error ??= Console.Error;
        try
        {
            using var scope = serviceProvider.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();

            if (!await db.AuthRealms.AnyAsync(
                    r => r.ProviderType == AuthRealmProviderType.Local, cancellationToken))
            {
                error.WriteLine("ERROR: The Local authentication realm is not initialized.");
                return ExitFailure;
            }

            var complete = await IsCompleteAsync(db, cancellationToken);
            output.WriteLine(complete ? CompleteOutput : RequiredOutput);
            return ExitSuccess;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Setup status check failed: {Message}", ex.Message);
            error.WriteLine($"ERROR: Setup status check failed — {ex.Message}");
            return ExitFailure;
        }
    }
}
