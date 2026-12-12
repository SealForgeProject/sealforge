namespace SealForge.Web.Services;

/// <summary>Release check configuration; enabled by default.</summary>
public sealed class ReleaseUpdateOptions
{
    public bool Enabled { get; init; } = true;
    public TimeSpan Interval { get; init; } = TimeSpan.FromHours(12);
    public TimeSpan InitialDelay { get; init; } = TimeSpan.FromSeconds(20);
}

/// <summary>
/// Refreshes the cached release status after startup and then periodically.
/// The check is advisory and never blocks startup or requests.
/// </summary>
public sealed class ReleaseUpdateMonitor : BackgroundService
{
    private readonly ReleaseUpdateOptions _options;
    private readonly IReleaseUpdateService _releaseUpdates;
    private readonly TimeProvider _timeProvider;

    public ReleaseUpdateMonitor(
        ReleaseUpdateOptions options,
        IReleaseUpdateService releaseUpdates,
        TimeProvider timeProvider)
    {
        _options = options;
        _releaseUpdates = releaseUpdates;
        _timeProvider = timeProvider;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            return;
        }

        try
        {
            await Task.Delay(_options.InitialDelay, _timeProvider, stoppingToken);
            while (!stoppingToken.IsCancellationRequested)
            {
                await _releaseUpdates.RefreshAsync(stoppingToken);
                await Task.Delay(_options.Interval, _timeProvider, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }
    }
}
