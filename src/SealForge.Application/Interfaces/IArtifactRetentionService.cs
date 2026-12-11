namespace SealForge.Application.Interfaces;

/// <summary>
/// Service responsible for periodic cleanup of expired artifacts
/// and default retention policy enforcement.
/// </summary>
public interface IArtifactRetentionService
{
    /// <summary>
    /// Run a single retention sweep. Cleans up:
    /// - Output artifacts for Failed, Cancelled, BlockedByTokenState jobs (immediate)
    /// - Input artifacts for Failed and Cancelled jobs (TTL-based, 24h)
    /// - Output artifacts for Expired jobs
    /// - Output artifacts for ReadyForDownload jobs past ArtifactExpiresAt
    /// Also marks jobs as Expired when their artifact TTL has passed.
    /// Debug retention toggle (runtime_config 'artifacts.debug_retention') may
    /// suppress cleanup when enabled; defaults to disabled.
    /// </summary>
    Task RunRetentionSweepAsync(CancellationToken cancellationToken = default);
}
