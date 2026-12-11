namespace SealForge.Application.Interfaces;

/// <summary>
/// Publishes interactive-login rate-limit events to the audit sink.
/// </summary>
public interface ILoginRateLimitAuditPublisher
{
    Task PublishAsync(
        LoginRateLimitTriggered auditEvent,
        CancellationToken cancellationToken = default);

    Task PublishAsync(
        LoginRateLimitUnlocked auditEvent,
        CancellationToken cancellationToken = default);
}
