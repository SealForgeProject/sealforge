using SealForge.Domain.Enums;

namespace SealForge.Web.Services;

/// <summary>
/// Origin of a notification shown in the interactive application shell.
/// </summary>
public enum NotificationSource
{
    Health,
    Signing,
    AdminJob
}

/// <summary>
/// Presentation category used to select an icon and colour in the notification menu.
/// </summary>
public enum NotificationKind
{
    Critical,
    Success,
    Error,
    Warning,
    Info
}

/// <summary>
/// A notification projected from the user's inbox.
/// </summary>
public sealed record NotificationItem(
    Guid Id,
    NotificationSource Source,
    NotificationKind Kind,
    string Key,
    string Message,
    DateTimeOffset Timestamp,
    string TargetUrl,
    bool IsRead,
    bool IsResolved,
    SigningJobStatus? JobStatus = null);
