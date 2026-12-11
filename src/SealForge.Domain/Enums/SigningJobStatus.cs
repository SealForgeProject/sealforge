namespace SealForge.Domain.Enums;

/// <summary>
/// V1.0.0 job statuses. 'Signed' and 'Verified' are job/audit events, not user-facing statuses.
/// </summary>
public enum SigningJobStatus
{
    Created,
    Queued,
    AwaitingPin,
    Processing,
    ReadyForDownload,
    Failed,
    Cancelled,
    Expired,
    BlockedByTokenState,
    PendingApproval,
    Rejected
}
