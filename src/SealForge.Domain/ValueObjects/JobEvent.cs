using SealForge.Domain.Security;

namespace SealForge.Domain.ValueObjects;

/// <summary>
/// Represents a single event in the signing job lifecycle.
/// Signed and Verified are event types, not user-facing statuses.
/// Details are sanitized at construction to prevent sensitive data
/// from being persisted in audit/log metadata.
/// </summary>
public class JobEvent
{
    public Guid Id { get; private set; }
    public Guid SigningJobId { get; private set; }
    public string EventType { get; private set; } = null!;
    public string? Details { get; private set; }
    public DateTimeOffset OccurredAt { get; private set; }

    private JobEvent() { } // EF Core

    public JobEvent(Guid signingJobId, string eventType, string? details = null)
    {
        // Let EF generate the key when an event is discovered through the
        // aggregate navigation. A non-default client key makes EF classify
        // the new dependent as Modified instead of Added.
        SigningJobId = signingJobId;
        EventType = eventType;
        Details = SensitiveDataSanitizer.SanitizeNullable(details);
        OccurredAt = DateTimeOffset.UtcNow;
    }
}
