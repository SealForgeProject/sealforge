using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace SealForge.Web.Services;

/// <summary>
/// Point-in-time snapshot of the system health, captured by
/// <see cref="HealthSnapshotService"/> every 30 seconds.
/// </summary>
public sealed record HealthSnapshot(
    HealthReport Report,
    DateTimeOffset CheckedAtUtc
);

/// <summary>
/// Background service that periodically runs health checks and caches the
/// latest <see cref="HealthSnapshot"/>. The /health endpoint and the admin
/// Health page read from this cache instead of running live checks on every
/// request.
/// </summary>
public sealed class HealthSnapshotService : BackgroundService
{
    private readonly HealthCheckService _healthCheckService;
    private readonly ILogger<HealthSnapshotService> _logger;
    private HealthSnapshot? _current;
    private readonly Lock _lock = new();

    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);

    public HealthSnapshotService(
        HealthCheckService healthCheckService,
        ILogger<HealthSnapshotService> logger)
    {
        _healthCheckService = healthCheckService;
        _logger = logger;
    }

    /// <summary>
    /// Returns the latest cached snapshot, or <c>null</c> if the first tick
    /// has not yet completed (practically impossible at runtime because the
    /// first tick runs immediately on startup).
    /// </summary>
    public event Action<HealthSnapshot>? SnapshotChanged;

    public HealthSnapshot? GetCurrent()
    {
        lock (_lock)
        {
            return _current;
        }
    }

    /// <summary>
    /// Runs a health check immediately, updates the cache, and returns the
    /// fresh snapshot. Safe to call concurrently — the lock ensures the cache
    /// write is consistent.
    /// </summary>
    public async Task<HealthSnapshot> RefreshNowAsync(CancellationToken cancellationToken)
    {
        var report = await _healthCheckService.CheckHealthAsync(cancellationToken);
        var snapshot = new HealthSnapshot(report, DateTimeOffset.UtcNow);

        lock (_lock)
        {
            _current = snapshot;
        }

        try
        {
            SnapshotChanged?.Invoke(snapshot);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "A health snapshot subscriber failed");
        }

        return snapshot;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // First tick runs immediately so the cache is populated right after
        // startup — no 30-second cold window.
        try
        {
            var snapshot = await RefreshNowAsync(stoppingToken);
            _logger.LogInformation(
                "Health snapshot service started — initial status: {Status}",
                snapshot.Report.Status);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Initial health snapshot failed");
        }

        using var timer = new PeriodicTimer(Interval);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await timer.WaitForNextTickAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }

            try
            {
                await RefreshNowAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Health snapshot tick failed");
            }
        }
    }
}
