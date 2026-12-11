using SealForge.Domain.Enums;

namespace SealForge.Domain.Entities;

public sealed class NotificationEntry
{
    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public Guid? JobId { get; private set; }
    public SigningJobStatus? JobStatus { get; private set; }
    public string? HealthCode { get; private set; }
    public string Message { get; private set; } = null!;
    public DateTimeOffset Timestamp { get; private set; }
    public DateTimeOffset? ReadAt { get; private set; }
    public DateTimeOffset? ResolvedAt { get; private set; }

    /// <summary>
    /// Set when the user dismisses the entry. The row is kept so the unique
    /// (user, job, status) guard still prevents the same notice from being
    /// produced again; a new job status or a re-raised health warning creates a
    /// new row and is therefore visible again.
    /// </summary>
    public DateTimeOffset? DismissedAt { get; private set; }

    private NotificationEntry() { }

    private NotificationEntry(Guid userId, string message, DateTimeOffset timestamp)
    {
        Id = Guid.NewGuid();
        UserId = userId;
        Message = message;
        Timestamp = timestamp;
    }

    public static NotificationEntry ForSigning(Guid userId, SigningJob job, string message) =>
        new(userId, message, job.CompletedAt ?? job.CreatedAt) { JobId = job.Id, JobStatus = job.Status };

    public static NotificationEntry ForHealth(Guid userId, string code, string message, DateTimeOffset timestamp) =>
        new(userId, message, timestamp) { HealthCode = code };

    public void SetRead(bool isRead, DateTimeOffset now) => ReadAt = isRead ? ReadAt ?? now : null;

    public void UpdateHealthMessage(string message) => Message = message;

    public void Resolve(DateTimeOffset now) => ResolvedAt = now;

    public void Dismiss(DateTimeOffset now) => DismissedAt ??= now;
}
