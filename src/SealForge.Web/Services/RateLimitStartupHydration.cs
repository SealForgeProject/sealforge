using SealForge.Application.Interfaces;

namespace SealForge.Web.Services;

/// <summary>
/// Startup gate for persisted rate-limit blocks. Runs after migrations and
/// before the host serves requests; a failed read throws so the process never
/// starts with empty limiters that would allow previously blocked principals.
/// </summary>
public static class RateLimitStartupHydration
{
    public static async Task RunAsync(
        IRateLimitBlockPersistence persistence,
        ILogger logger,
        CancellationToken cancellationToken = default)
    {
        try
        {
            await persistence.HydrateAsync(cancellationToken);
            logger.LogInformation("Persisted active rate-limit blocks restored");
        }
        catch (Exception ex)
        {
            logger.LogCritical(
                ex,
                "Initial rate-limit block hydration failed — refusing to start with empty limiters.");
            throw;
        }
    }
}
