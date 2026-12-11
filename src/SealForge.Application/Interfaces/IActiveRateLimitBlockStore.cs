namespace SealForge.Application.Interfaces;

/// <summary>
/// Persists only currently active rate-limit blocks so that a principal which is
/// already blocked stays blocked across Web restarts. Below-threshold failure
/// counters are intentionally not persisted.
/// </summary>
public interface IActiveRateLimitBlockStore
{
    /// <summary>
    /// Durably stores a newly active block. Called once at the threshold
    /// transition, never on every request.
    /// </summary>
    Task SaveActiveAsync(
        RateLimitKind kind,
        string key,
        DateTimeOffset blockedUntil,
        int failureCount,
        CancellationToken cancellationToken = default);

    /// <summary>Returns all active blocks that have not expired yet.</summary>
    Task<IReadOnlyList<ActiveRateLimitBlockInfo>> GetActiveAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes blocks cleared by a successful login or password reset in one
    /// transaction. These clears are not administrative unlocks and are not audited.
    /// </summary>
    Task ClearAfterSuccessAsync(
        IReadOnlyCollection<RateLimitBlockKey> blocks,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes the given active block and writes its audit event in a single
    /// database transaction. If either step fails nothing is changed.
    /// </summary>
    Task UnlockAtomicAsync(
        RateLimitKind kind,
        string key,
        AuditRecord auditRecord,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes expired blocks and writes one audit event per deleted block in a
    /// single database transaction. If the audit write fails, no row is deleted.
    /// Returns the blocks this caller removed.
    /// </summary>
    Task<IReadOnlyList<ActiveRateLimitBlockInfo>> RemoveExpiredAtomicAsync(
        Func<ActiveRateLimitBlockInfo, AuditRecord> auditRecordFactory,
        CancellationToken cancellationToken = default);
}

/// <summary>Snapshot of a persisted active rate-limit block.</summary>
public sealed record ActiveRateLimitBlockInfo(
    RateLimitKind Kind,
    string Key,
    DateTimeOffset BlockedUntil,
    int FailureCount);

/// <summary>A persisted block identity to clear after successful authentication.</summary>
public sealed record RateLimitBlockKey(RateLimitKind Kind, string Key);

/// <summary>
/// A rate-limit block transition that has not been durably stored yet.
/// </summary>
public sealed record NewRateLimitBlock(
    RateLimitKind Kind,
    string Key,
    DateTimeOffset BlockedUntil,
    int FailureCount);

/// <summary>
/// Coordinates durable persistence of active blocks with the process-local
/// limiters. Implementations must complete the initial hydration before the
/// Web host serves requests.
/// </summary>
public interface IRateLimitBlockPersistence
{
    /// <summary>
    /// Loads persisted active blocks into the local limiters. Throws when the
    /// database read fails so startup can fail closed.
    /// </summary>
    Task HydrateAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Durably stores every newly active block. Must be awaited at the
    /// threshold transition; a failed write is propagated so the triggering
    /// request is rejected instead of being treated as protected.
    /// </summary>
    Task PersistNewBlocksAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes matching durable blocks and then clears their local limiter state.
    /// Serialized with writes so a concurrent threshold transition cannot restore
    /// a block after a successful login or password reset.
    /// </summary>
    Task ClearAfterSuccessAsync(
        IReadOnlyCollection<RateLimitBlockKey> blocks,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes the persisted block and writes its audit event atomically, then
    /// clears the matching local entry and pending transition. Serialized with
    /// pending persistence so an in-flight write cannot recreate the row.
    /// On failure the local state and pending block are retained.
    /// </summary>
    Task UnlockAsync(
        RateLimitKind kind,
        string key,
        AuditRecord auditRecord,
        CancellationToken cancellationToken = default);
}

/// <summary>Shared normalization for persisted rate-limit keys.</summary>
public static class RateLimitKeys
{
    /// <summary>
    /// The in-memory limiters compare keys case-insensitively, so the persisted
    /// lookup key is upper-cased. The display key keeps its original casing.
    /// </summary>
    public static string Normalize(string key) => key.Trim().ToUpperInvariant();
}
