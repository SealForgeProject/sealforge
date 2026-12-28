using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Localization;

namespace SealForge.Web.HealthChecks;

/// <summary>
/// Uses the persisted signing-job lease as the worker heartbeat. A processing
/// job with no active lease means that the worker stopped renewing its lease.
/// An idle queue is healthy because there is no work that requires a worker lease.
/// </summary>
public sealed class WorkerLivenessHealthCheck : IHealthCheck
{
    private readonly IServiceScopeFactory _scopeFactory;

    public WorkerLivenessHealthCheck(IServiceScopeFactory scopeFactory)
    {
        _scopeFactory = scopeFactory;
    }

    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        try
        {
            await using var scope = _scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var leasedJobs = await db.SigningJobs
                .AsNoTracking()
                .Where(job =>
                    job.Status == SigningJobStatus.Processing ||
                    (job.Status == SigningJobStatus.Queued && job.LeasedBy != null))
                .Select(job => new WorkerLeaseObservation(
                    job.LeasedBy,
                    job.LeasedAt,
                    job.LeaseExpiresAt))
                .ToListAsync(cancellationToken);

            var now = DateTimeOffset.UtcNow;
            var staleLeases = leasedJobs
                .Where(lease =>
                    string.IsNullOrWhiteSpace(lease.WorkerId) ||
                    !lease.LeaseExpiresAt.HasValue ||
                    lease.LeaseExpiresAt.Value <= now)
                .ToList();
            var activeLeases = leasedJobs.Count - staleLeases.Count;
            var lastLeaseAt = leasedJobs
                .Where(lease => lease.LeasedAt.HasValue)
                .Select(lease => lease.LeasedAt)
                .MaxOrDefault();

            var data = new Dictionary<string, object>
            {
                ["activeLeases"] = activeLeases,
                ["staleLeases"] = staleLeases.Count,
                ["lastHeartbeat"] = lastLeaseAt?.ToString("O") ?? string.Empty,
                [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.WorkerIdle
            };

            if (staleLeases.Count > 0)
            {
                data[HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.WorkerLeasesExpired;
                return HealthCheckResult.Degraded(
                    "One or more worker leases have expired; worker may be unresponsive.",
                    data: data);
            }

            if (activeLeases > 0)
            {
                data[HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.WorkerActiveLeases;
                return HealthCheckResult.Healthy(
                    "Worker is running with active leases.",
                    data: data);
            }

            return HealthCheckResult.Healthy(
                "Worker queue is empty or worker is idle.",
                data: data);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            return HealthCheckResult.Degraded(
                "Worker liveness information could not be read.",
                exception: exception,
                data: new Dictionary<string, object>
                {
                    ["errorType"] = exception.GetType().Name,
                    [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.WorkerLivenessUnavailable
                });
        }
    }

    private sealed record WorkerLeaseObservation(
        string? WorkerId,
        DateTimeOffset? LeasedAt,
        DateTimeOffset? LeaseExpiresAt);
}

internal static class EnumerableDateTimeOffsetExtensions
{
    public static DateTimeOffset? MaxOrDefault(this IEnumerable<DateTimeOffset?> values)
    {
        DateTimeOffset? result = null;
        foreach (var value in values)
        {
            if (value.HasValue && (!result.HasValue || value.Value > result.Value))
                result = value;
        }

        return result;
    }
}
