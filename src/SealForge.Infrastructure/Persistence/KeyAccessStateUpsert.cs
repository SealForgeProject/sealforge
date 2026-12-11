using Microsoft.EntityFrameworkCore;
using SealForge.Domain.Entities;

namespace SealForge.Infrastructure.Persistence;

/// <summary>
/// Creates key-access rows without racing on the unique KeyInstanceId index.
/// The INSERT is atomic; a concurrent creator simply keeps the existing row.
/// </summary>
public static class KeyAccessStateUpsert
{
    public static async Task<KeyAccessState> GetOrCreateAsync(
        SealForgeDbContext db,
        string keyInstanceId,
        string displayName,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyInstanceId);
        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);

        var tracked = db.KeyAccessStates.Local
            .FirstOrDefault(state => string.Equals(state.KeyInstanceId, keyInstanceId, StringComparison.Ordinal));
        if (tracked is not null)
            return tracked;

        if (db.Database.IsRelational())
        {
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"""
                INSERT INTO key_access_states ("Id", "KeyInstanceId", "DisplayName", "IsLocked", "CreatedAt", "ConcurrencyToken")
                VALUES ({Guid.NewGuid()}, {keyInstanceId}, {displayName}, {false}, {DateTimeOffset.UtcNow}, {Guid.NewGuid()})
                ON CONFLICT ("KeyInstanceId") DO NOTHING
                """,
                cancellationToken);
        }

        var state = await db.KeyAccessStates
            .FirstOrDefaultAsync(candidate => candidate.KeyInstanceId == keyInstanceId, cancellationToken);
        if (state is not null)
            return state;

        state = new KeyAccessState(keyInstanceId, displayName);
        db.KeyAccessStates.Add(state);
        await db.SaveChangesAsync(cancellationToken);
        return state;
    }
}
