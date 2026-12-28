using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Localization;

namespace SealForge.Web.HealthChecks;

/// <summary>
/// Verifies that the Web process can connect to PostgreSQL through the
/// configured Npgsql-backed EF Core context, and optionally inspects
/// the PostgreSQL data volume (PgDataPath) for disk usage.
/// </summary>
public sealed class NpgsqlHealthCheck : IHealthCheck
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly DiskSpaceHealthCheckOptions _diskOptions;
    private readonly IDiskSpaceProbe _probe;

    public NpgsqlHealthCheck(
        IServiceScopeFactory scopeFactory,
        IOptions<DiskSpaceHealthCheckOptions> diskOptions,
        IDiskSpaceProbe probe)
    {
        _scopeFactory = scopeFactory;
        _diskOptions = diskOptions.Value;
        _probe = probe;
    }

    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        try
        {
            await using var scope = _scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var canConnect = await db.Database.CanConnectAsync(cancellationToken);

            if (!canConnect)
            {
                return HealthCheckResult.Unhealthy(
                    "PostgreSQL connection could not be established.",
                    data: new Dictionary<string, object>
                    {
                        ["provider"] = "Npgsql",
                        [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.PostgresConnectionFailed
                    });
            }

            // Connection is healthy — optionally inspect pgdata volume
            var data = new Dictionary<string, object>
            {
                ["provider"] = "Npgsql",
                [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.PostgresHealthy
            };

            if (!string.IsNullOrWhiteSpace(_diskOptions.PgDataPath))
            {
                try
                {
                    var snapshot = _probe.GetSnapshot(_diskOptions.PgDataPath);
                    var usedFraction = snapshot.UsedFraction;
                    var usedPercentage = Math.Round(usedFraction * 100d, 2);
                    data["pgdataVolume"] = new Dictionary<string, object>
                    {
                        ["path"] = _diskOptions.PgDataPath,
                        ["totalBytes"] = snapshot.TotalBytes,
                        ["availableBytes"] = snapshot.AvailableBytes,
                        ["usedPercentage"] = usedPercentage
                    };

                    if (usedFraction >= _diskOptions.DegradedUsageThreshold)
                    {
                        data[HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.PostgresDataVolumeHigh;
                        data[HealthTextCatalog.DescriptionArgumentsKey] = new object[]
                        {
                            usedPercentage,
                            Math.Round(_diskOptions.DegradedUsageThreshold * 100d)
                        };
                        return HealthCheckResult.Degraded(
                            $"PostgreSQL data volume usage is at {usedPercentage}% (threshold {_diskOptions.DegradedUsageThreshold * 100:0}%).",
                            data: data);
                    }
                }
                catch (Exception pgEx)
                {
                    // Fail-open: mount missing or permission error — keep connection result
                    data["pgdataError"] = pgEx.GetType().Name;
                }
            }

            return HealthCheckResult.Healthy(
                "PostgreSQL connection is healthy.",
                data: data);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            return HealthCheckResult.Unhealthy(
                "PostgreSQL connection could not be checked.",
                exception: exception,
                data: new Dictionary<string, object>
                {
                    ["provider"] = "Npgsql",
                    ["errorType"] = exception.GetType().Name,
                    [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.PostgresCheckFailed
                });
        }
    }
}
