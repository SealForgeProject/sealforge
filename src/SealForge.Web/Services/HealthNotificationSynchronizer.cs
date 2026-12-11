using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Security;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

/// <summary>
/// Keeps one open notification per critical health warning and resolves it
/// when the warning disappears. Serialized so the notification menu poll and
/// the background alert monitor cannot race on the unique open-row index.
/// </summary>
internal static class HealthNotificationSynchronizer
{
    private static readonly SemaphoreSlim Gate = new(1, 1);

    public static async Task SynchronizeAsync(
        SealForgeDbContext db,
        IReadOnlyCollection<Guid> userIds,
        IReadOnlyCollection<HealthWarning> warnings,
        CancellationToken cancellationToken)
    {
        if (userIds.Count == 0)
            return;

        await Gate.WaitAsync(cancellationToken);
        try
        {
            var activeByCode = warnings
                .Where(HealthNotificationPolicy.IsNotifiable)
                .ToDictionary(warning => warning.Code, StringComparer.Ordinal);
            var known = await db.Notifications
                .Where(entry => userIds.Contains(entry.UserId) &&
                    entry.HealthCode != null &&
                    entry.ResolvedAt == null)
                .ToListAsync(cancellationToken);
            var now = DateTimeOffset.UtcNow;

            foreach (var entry in known)
            {
                if (activeByCode.TryGetValue(entry.HealthCode!, out var warning))
                    entry.UpdateHealthMessage(SensitiveDataSanitizer.Sanitize(warning.Message));
                else
                    entry.Resolve(now);
            }

            if (activeByCode.Count > 0)
            {
                var openKeys = known
                    .Where(entry => entry.ResolvedAt == null)
                    .Select(entry => (entry.UserId, Code: entry.HealthCode!))
                    .ToHashSet();
                foreach (var userId in userIds)
                {
                    foreach (var warning in activeByCode.Values)
                    {
                        if (openKeys.Contains((userId, warning.Code)))
                            continue;
                        db.Notifications.Add(NotificationEntry.ForHealth(
                            userId,
                            warning.Code,
                            SensitiveDataSanitizer.Sanitize(warning.Message),
                            warning.Timestamp));
                    }
                }
            }

            await db.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            Gate.Release();
        }
    }
}
