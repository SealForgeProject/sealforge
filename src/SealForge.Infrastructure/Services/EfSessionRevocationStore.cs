using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Services;

/// <summary>
/// Database-backed per-session revocation list. Used by sign-out and by both
/// cookie and circuit validation so a restart cannot resurrect the cookie.
/// </summary>
public sealed class EfSessionRevocationStore(SealForgeDbContext db) : ISessionRevocationStore
{
    public async Task PersistAsync(
        string sessionId,
        Guid userId,
        string reason,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);

        var now = DateTimeOffset.UtcNow;
        var existing = await db.RevokedSessions.FindAsync([sessionId], cancellationToken);
        var expired = await db.RevokedSessions
            .Where(entry => entry.ExpiresAt <= now && entry.SessionId != sessionId)
            .ToListAsync(cancellationToken);

        db.RevokedSessions.RemoveRange(expired);
        if (existing is not null)
            db.RevokedSessions.Remove(existing);

        db.RevokedSessions.Add(new RevokedSession(
            sessionId, userId, reason, now, expiresAt));
        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task<bool> IsRevokedAsync(
        string sessionId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sessionId))
            return false;

        var now = DateTimeOffset.UtcNow;
        var entry = await db.RevokedSessions
            .AsNoTracking()
            .FirstOrDefaultAsync(candidate => candidate.SessionId == sessionId, cancellationToken);
        return entry is not null && entry.ExpiresAt > now;
    }
}
