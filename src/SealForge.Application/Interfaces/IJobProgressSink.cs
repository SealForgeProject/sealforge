namespace SealForge.Application.Interfaces;

/// <summary>
/// Appends non-secret progress events for a running job. Implementations must
/// not throw into the signing pipeline when progress persistence fails.
/// </summary>
public interface IJobProgressSink
{
    Task RecordAsync(
        Guid jobId,
        string eventType,
        string? details = null,
        CancellationToken cancellationToken = default);
}
