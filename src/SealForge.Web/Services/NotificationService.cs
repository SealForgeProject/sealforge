using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;

namespace SealForge.Web.Services;

public sealed class NotificationService(
    AuthenticationStateProvider authenticationStateProvider,
    IServiceScopeFactory scopeFactory,
    NotificationMessageFormatter? messageFormatter = null) : INotificationService, IDisposable
{
    public const int MaxNotificationCount = 20;
    private const int SigningJobBatchSize = 50;

    private static readonly SigningJobStatus[] NotifiableSigningStatuses =
    [
        SigningJobStatus.ReadyForDownload,
        SigningJobStatus.Failed,
        SigningJobStatus.Cancelled,
        SigningJobStatus.Rejected,
        SigningJobStatus.BlockedByTokenState,
        SigningJobStatus.Expired
    ];

    private static readonly SigningJobStatus[] AdminAttentionStatuses =
    [
        SigningJobStatus.AwaitingPin,
        SigningJobStatus.PendingApproval
    ];

    private readonly SemaphoreSlim _updateLock = new(1);
    private DateTimeOffset _lastRefreshCompletedAt = DateTimeOffset.MinValue;

    public IReadOnlyList<NotificationItem> Notifications { get; private set; } = [];
    public int UnreadCount { get; private set; }
    public event Action? ReadStateChanged;

    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        var requestedAtUtc = DateTimeOffset.UtcNow;
        await _updateLock.WaitAsync(cancellationToken);
        try
        {
            // The layout poll and the notifications page can ask at the same
            // moment. Once a refresh that started after this request completed,
            // share its result instead of repeating the token-status probe.
            if (_lastRefreshCompletedAt >= requestedAtUtc)
                return;

            var (userId, isAdmin) = await GetIdentityAsync();
            if (userId is null)
            {
                Notifications = [];
                UnreadCount = 0;
                _lastRefreshCompletedAt = DateTimeOffset.UtcNow;
                return;
            }

            try
            {
                await RefreshCoreAsync(userId.Value, isAdmin, cancellationToken);
            }
            catch (DbUpdateException ex) when (ex.InnerException is PostgresException
                   { SqlState: PostgresErrorCodes.UniqueViolation, TableName: "notifications" })
            {
                // Another tab created the same notice. Refresh from the committed rows.
                await RefreshCoreAsync(userId.Value, isAdmin, cancellationToken);
            }

            _lastRefreshCompletedAt = DateTimeOffset.UtcNow;
        }
        finally
        {
            _updateLock.Release();
        }
    }

    public async Task<(IReadOnlyList<NotificationItem> Items, int Total)> GetHistoryAsync(
        int offset,
        int limit,
        CancellationToken cancellationToken = default,
        string? searchText = null,
        bool? isRead = null,
        DateTimeOffset? fromUtc = null,
        DateTimeOffset? toUtc = null)
    {
        var (userId, isAdmin) = await GetIdentityAsync();
        if (userId is null)
            return ([], 0);

        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var query = ApplyFilter(VisibleEntries(db, userId.Value, isAdmin).AsNoTracking(), new NotificationFilter(
            searchText, isRead, fromUtc, toUtc));

        var total = await query.CountAsync(cancellationToken);
        var entries = await NewestFirst(query).Skip(offset).Take(limit).ToListAsync(cancellationToken);
        return (entries.Select(ToItem).ToArray(), total);
    }

    public Task<bool> SetReadAsync(Guid notificationId, bool isRead, CancellationToken cancellationToken = default) =>
        UpdateReadStateAsync(notificationId, isRead, cancellationToken);

    public async Task MarkAllAsReadAsync(NotificationFilter? filter = null,
        CancellationToken cancellationToken = default) =>
        await UpdateReadStateAsync(null, true, filter, cancellationToken);

    public async Task<int> DismissAsync(IReadOnlyCollection<Guid>? notificationIds,
        NotificationFilter? filter = null, CancellationToken cancellationToken = default)
    {
        var dismissed = await UpdateReadStateAsync(
            notificationIds, isRead: null, filter, cancellationToken);
        return dismissed;
    }

    private async Task<bool> UpdateReadStateAsync(Guid? id, bool isRead, CancellationToken ct) =>
        await UpdateReadStateAsync(id is null ? null : new[] { id.Value }, isRead, filter: null, ct) == 1;

    /// <summary>
    /// One mutation path for read state and dismissal. <paramref name="ids"/>
    /// wins over <paramref name="filter"/> so a user's explicit selection is
    /// never widened by the active filter. A null <paramref name="isRead"/>
    /// dismisses instead of changing the read flag.
    /// </summary>
    private async Task<int> UpdateReadStateAsync(
        IReadOnlyCollection<Guid>? ids,
        bool? isRead,
        NotificationFilter? filter,
        CancellationToken ct)
    {
        await _updateLock.WaitAsync(ct);
        try
        {
            var (userId, isAdmin) = await GetIdentityAsync();
            if (userId is null)
                return 0;

            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var query = VisibleEntries(db, userId.Value, isAdmin);
            query = ids is { Count: > 0 }
                ? query.Where(entry => ids.Contains(entry.Id))
                : ApplyFilter(query, filter);
            if (isRead.HasValue)
                query = query.Where(entry => (entry.ReadAt != null) != isRead.Value);

            var entries = await query.ToListAsync(ct);
            if (ids is { Count: > 0 } && entries.Count == 0)
            {
                // The explicit notification may already be in the requested
                // read state (or resolved). It is still a visible target: the
                // caller must be able to navigate to the linked job.
                var exists = await VisibleEntries(db, userId.Value, isAdmin)
                    .AnyAsync(entry => ids.Contains(entry.Id), ct);
                return exists ? 1 : 0;
            }

            var now = DateTimeOffset.UtcNow;
            foreach (var entry in entries)
            {
                if (isRead.HasValue)
                    entry.SetRead(isRead.Value, now);
                else
                    entry.Dismiss(now);
            }

            await db.SaveChangesAsync(ct);
            await LoadMenuAsync(db, userId.Value, isAdmin, ct);
            if (entries.Count > 0)
                ReadStateChanged?.Invoke();
            return entries.Count;
        }
        finally
        {
            _updateLock.Release();
        }
    }

    private IQueryable<NotificationEntry> ApplyFilter(
        IQueryable<NotificationEntry> query, NotificationFilter? filter)
    {
        if (filter is null)
            return query;
        if (!string.IsNullOrWhiteSpace(filter.SearchText))
        {
            var rawSearch = filter.SearchText.Trim();
            var search = rawSearch.ToLower();
            var matches = messageFormatter?.MatchSearch(rawSearch) ?? [];
            var localizedStatuses = matches
                .Where(match => match.Detail is null)
                .Select(match => match.Status)
                .ToArray();
            IQueryable<NotificationEntry> searchQuery = query.Where(entry =>
                entry.Message.ToLower().Contains(search) ||
                (entry.JobStatus != null && localizedStatuses.Contains(entry.JobStatus.Value)));
            foreach (var match in matches.Where(match => match.Detail is not null))
            {
                var status = match.Status;
                var detail = match.Detail!.ToLower();
                searchQuery = searchQuery.Union(query.Where(entry =>
                    entry.JobStatus == status &&
                    entry.Message.Substring(entry.Message.IndexOf(": ") + 2)
                        .ToLower().StartsWith(detail)));
            }
            query = searchQuery;
        }
        if (filter.IsRead.HasValue)
            query = query.Where(entry => (entry.ReadAt != null) == filter.IsRead.Value);
        if (filter.FromUtc.HasValue)
            query = query.Where(entry => entry.Timestamp >= filter.FromUtc.Value);
        if (filter.ToUtc.HasValue)
            query = query.Where(entry => entry.Timestamp < filter.ToUtc.Value);
        return query;
    }

    private async Task RefreshCoreAsync(Guid userId, bool isAdmin, CancellationToken ct)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        if (isAdmin)
        {
            var health = scope.ServiceProvider.GetRequiredService<IHealthWarningService>();
            await HealthNotificationSynchronizer.SynchronizeAsync(
                db,
                [userId],
                await health.GetWarningsAsync(),
                ct);
            await SynchronizeAdminJobAttentionAsync(db, userId, ct);
        }

        var jobs = await db.SigningJobs.AsNoTracking()
            .Where(job => job.UserId == userId && job.ApiClientId == null &&
                NotifiableSigningStatuses.Contains(job.Status) &&
                !db.Notifications.Any(entry => entry.UserId == userId && entry.JobId == job.Id && entry.JobStatus == job.Status))
            .OrderByDescending(job => job.CompletedAt ?? job.CreatedAt)
            .ThenByDescending(job => job.Id)
            .Take(SigningJobBatchSize)
            .ToListAsync(ct);
        foreach (var job in jobs)
            db.Notifications.Add(NotificationEntry.ForSigning(userId, job, SigningMessage(job)));

        await db.SaveChangesAsync(ct);
        await LoadMenuAsync(db, userId, isAdmin, ct);
    }

    private static async Task SynchronizeAdminJobAttentionAsync(
        SealForgeDbContext db,
        Guid adminUserId,
        CancellationToken ct)
    {
        var jobs = await db.SigningJobs.AsNoTracking()
            .Where(job => AdminAttentionStatuses.Contains(job.Status))
            .OrderByDescending(job => job.CreatedAt)
            .ThenByDescending(job => job.Id)
            .Take(SigningJobBatchSize)
            .ToListAsync(ct);
        var open = await db.Notifications
            .Where(entry => entry.UserId == adminUserId &&
                entry.JobId != null &&
                (entry.JobStatus == SigningJobStatus.AwaitingPin ||
                 entry.JobStatus == SigningJobStatus.PendingApproval) &&
                entry.ResolvedAt == null)
            .ToListAsync(ct);

        var current = jobs.ToDictionary(job => job.Id);
        var now = DateTimeOffset.UtcNow;
        foreach (var entry in open)
        {
            if (entry.JobId is { } jobId &&
                current.TryGetValue(jobId, out var job) &&
                job.Status == entry.JobStatus)
            {
                continue;
            }

            entry.Resolve(now);
        }

        var openKeys = open
            .Where(entry => entry.ResolvedAt == null)
            .Select(entry => (entry.JobId!.Value, entry.JobStatus!.Value))
            .ToHashSet();
        foreach (var job in jobs)
        {
            if (openKeys.Contains((job.Id, job.Status)))
                continue;
            db.Notifications.Add(NotificationEntry.ForSigning(
                adminUserId,
                job,
                AdminAttentionMessage(job)));
        }
    }

    private static string AdminAttentionMessage(SigningJob job) => job.Status switch
    {
        SigningJobStatus.AwaitingPin => $"Job awaiting PIN: {job.FileName}",
        SigningJobStatus.PendingApproval => $"Job awaiting approval: {job.FileName}",
        _ => throw new InvalidOperationException($"Unexpected admin attention status: {job.Status}.")
    };

    private async Task LoadMenuAsync(SealForgeDbContext db, Guid userId, bool isAdmin, CancellationToken ct)
    {
        var query = VisibleEntries(db, userId, isAdmin).AsNoTracking()
            .Where(entry => entry.ReadAt == null && entry.ResolvedAt == null);
        var count = await query.CountAsync(ct);
        var items = await NewestFirst(query).Take(MaxNotificationCount).ToListAsync(ct);
        Notifications = items.Select(ToItem).ToArray();
        UnreadCount = count;
    }

    private static IQueryable<NotificationEntry> VisibleEntries(SealForgeDbContext db, Guid userId, bool isAdmin) =>
        db.Notifications.Where(entry => entry.UserId == userId && entry.DismissedAt == null &&
            (isAdmin || (entry.JobId != null &&
                entry.JobStatus != SigningJobStatus.AwaitingPin &&
                entry.JobStatus != SigningJobStatus.PendingApproval)));

    private static IOrderedQueryable<NotificationEntry> NewestFirst(IQueryable<NotificationEntry> query) =>
        query.OrderByDescending(entry => entry.Timestamp).ThenByDescending(entry => entry.Id);

    private static string SigningMessage(SigningJob job) => job.Status switch
    {
        SigningJobStatus.ReadyForDownload => $"Signing completed: {job.FileName}",
        SigningJobStatus.Failed => $"Signing failed: {job.FileName}",
        SigningJobStatus.Cancelled => $"Signing cancelled: {job.FileName}",
        SigningJobStatus.Rejected => $"Signing rejected: {job.FileName}",
        SigningJobStatus.BlockedByTokenState => $"Blocked by token state: {job.FileName}",
        SigningJobStatus.Expired => $"Signing expired: {job.FileName}",
        _ => throw new InvalidOperationException($"Unexpected notification status: {job.Status}.")
    };

    private static NotificationItem ToItem(NotificationEntry entry) => new(
        entry.Id,
        entry.JobId.HasValue
            ? IsAdminAttention(entry.JobStatus) ? NotificationSource.AdminJob : NotificationSource.Signing
            : NotificationSource.Health,
        entry.JobId.HasValue
            ? entry.JobStatus switch
            {
                SigningJobStatus.ReadyForDownload => NotificationKind.Success,
                SigningJobStatus.Failed => NotificationKind.Error,
                SigningJobStatus.Cancelled or SigningJobStatus.Rejected or SigningJobStatus.Expired
                    or SigningJobStatus.AwaitingPin or SigningJobStatus.PendingApproval => NotificationKind.Warning,
                _ => NotificationKind.Critical
            }
            : HealthNotificationPolicy.KindFor(entry.HealthCode ?? string.Empty),
        entry.HealthCode ?? $"{entry.JobId:N}:{entry.JobStatus}",
        entry.Message,
        entry.Timestamp,
        entry.JobId is { } jobId
            ? IsAdminAttention(entry.JobStatus)
                ? $"/admin/jobs?jobId={jobId}"
                : $"/jobs?jobId={jobId}"
            : "/admin/health",
        entry.ReadAt.HasValue,
        entry.ResolvedAt.HasValue,
        entry.JobStatus);

    private static bool IsAdminAttention(SigningJobStatus? status) =>
        status is SigningJobStatus.AwaitingPin or SigningJobStatus.PendingApproval;

    private async Task<(Guid? UserId, bool IsAdmin)> GetIdentityAsync()
    {
        var principal = (await authenticationStateProvider.GetAuthenticationStateAsync()).User;
        if (principal.Identity is not { IsAuthenticated: true } ||
            !principal.HasClaim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive) ||
            !principal.HasClaim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue) ||
            !Guid.TryParse(principal.FindFirstValue(ClaimTypes.NameIdentifier), out var userId))
            return (null, false);

        return (userId, principal.IsInRole("InteractiveUser") &&
            principal.HasClaim(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue));
    }

    public void Dispose() => _updateLock.Dispose();
}
