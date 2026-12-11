namespace SealForge.Web.Services;

/// <summary>
/// The history filters shared by the notification list and its bulk actions.
/// Bulk read and dismissal must target exactly what the list shows.
/// </summary>
public sealed record NotificationFilter(
    string? SearchText = null,
    bool? IsRead = null,
    DateTimeOffset? FromUtc = null,
    DateTimeOffset? ToUtc = null);

/// <summary>
/// Reads active notifications and the current user's persistent history.
/// </summary>
public interface INotificationService
{
    IReadOnlyList<NotificationItem> Notifications { get; }

    int UnreadCount { get; }

    event Action? ReadStateChanged;

    Task RefreshAsync(CancellationToken cancellationToken = default);

    Task<(IReadOnlyList<NotificationItem> Items, int Total)> GetHistoryAsync(
        int offset,
        int limit,
        CancellationToken cancellationToken = default,
        string? searchText = null,
        bool? isRead = null,
        DateTimeOffset? fromUtc = null,
        DateTimeOffset? toUtc = null);

    Task<bool> SetReadAsync(Guid notificationId, bool isRead, CancellationToken cancellationToken = default);

    /// <summary>
    /// Marks every unread entry matching <paramref name="filter"/> as read. A
    /// null filter means the whole visible history.
    /// </summary>
    Task MarkAllAsReadAsync(NotificationFilter? filter = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Dismisses exactly the supplied ids when any are given. Otherwise it
    /// dismisses every entry matching <paramref name="filter"/>; a null filter
    /// means the whole visible history.
    /// </summary>
    Task<int> DismissAsync(
        IReadOnlyCollection<Guid>? notificationIds,
        NotificationFilter? filter = null,
        CancellationToken cancellationToken = default);
}
