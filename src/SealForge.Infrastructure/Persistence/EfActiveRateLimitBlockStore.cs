using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Services;

namespace SealForge.Infrastructure.Persistence;

/// <summary>
/// PostgreSQL-backed store for active rate-limit blocks. Registered as a
/// singleton: every operation opens its own short-lived scope so the store can
/// be used from singletons, Blazor circuits and background workers alike.
/// Non-relational test providers are a no-op; the in-memory limiters remain
/// authoritative there.
/// </summary>
public class EfActiveRateLimitBlockStore : IActiveRateLimitBlockStore
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TimeProvider _timeProvider;

    public EfActiveRateLimitBlockStore(IServiceScopeFactory scopeFactory, TimeProvider timeProvider)
    {
        _scopeFactory = scopeFactory;
        _timeProvider = timeProvider;
    }

    public async Task SaveActiveAsync(
        RateLimitKind kind,
        string key,
        DateTimeOffset blockedUntil,
        int failureCount,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);

        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        if (!db.Database.IsRelational())
            return;

        var kindName = kind.ToString();
        var normalizedKey = RateLimitKeys.Normalize(key);

        // Single-statement upsert at the threshold transition. Block entries
        // have no ApiClientId/RecordedAt; the partial unique index keys them.
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO rate_limit_entries ("Id", "Kind", "KeyNormalized", "Key", "FailureCount", "BlockedUntil", "RecordedAt", "ApiClientId")
            VALUES ({Guid.NewGuid()}, {kindName}, {normalizedKey}, {key}, {failureCount}, {blockedUntil}, NULL, NULL)
            ON CONFLICT ("Kind", "KeyNormalized") WHERE "ApiClientId" IS NULL DO UPDATE
            SET "Key" = EXCLUDED."Key",
                "FailureCount" = GREATEST(rate_limit_entries."FailureCount", EXCLUDED."FailureCount"),
                "BlockedUntil" = GREATEST(rate_limit_entries."BlockedUntil", EXCLUDED."BlockedUntil")
            """, cancellationToken);
    }

    public async Task<IReadOnlyList<ActiveRateLimitBlockInfo>> GetActiveAsync(
        CancellationToken cancellationToken = default)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        if (!db.Database.IsRelational())
            return Array.Empty<ActiveRateLimitBlockInfo>();

        var now = _timeProvider.GetUtcNow();
        var rows = await db.RateLimitEntries
            .AsNoTracking()
            .Where(row => row.ApiClientId == null && row.BlockedUntil > now)
            .Select(row => new { row.Kind, row.Key, row.BlockedUntil, row.FailureCount })
            .ToListAsync(cancellationToken);

        return rows
            .Select(row => Enum.TryParse<RateLimitKind>(row.Kind, out var kind)
                ? new ActiveRateLimitBlockInfo(kind, row.Key, row.BlockedUntil!.Value, row.FailureCount)
                : null)
            .Where(info => info is not null)
            .Cast<ActiveRateLimitBlockInfo>()
            .ToList();
    }

    public async Task ClearAfterSuccessAsync(
        IReadOnlyCollection<RateLimitBlockKey> blocks,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(blocks);

        var normalizedBlocks = blocks.Select(block =>
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(block.Key);
            return (Kind: block.Kind.ToString(), Key: RateLimitKeys.Normalize(block.Key));
        }).Distinct().ToList();
        if (normalizedBlocks.Count == 0)
            return;

        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        if (!db.Database.IsRelational())
            return;

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            foreach (var (kind, key) in normalizedBlocks)
            {
                await db.RateLimitEntries
                    .Where(row => row.ApiClientId == null && row.Kind == kind && row.KeyNormalized == key)
                    .ExecuteDeleteAsync(cancellationToken);
            }

            await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            await transaction.RollbackAsync(CancellationToken.None);
            throw;
        }
    }

    public async Task UnlockAtomicAsync(
        RateLimitKind kind,
        string key,
        AuditRecord auditRecord,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(auditRecord);

        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        if (!db.Database.IsRelational())
            return;

        var kindName = kind.ToString();
        var normalizedKey = RateLimitKeys.Normalize(key);

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            // Deleting the row and writing its audit event commit together:
            // an audit failure rolls the delete back, so the block remains.
            await db.RateLimitEntries
                .Where(row => row.ApiClientId == null && row.Kind == kindName && row.KeyNormalized == normalizedKey)
                .ExecuteDeleteAsync(cancellationToken);

            AddAuditEvent(db, auditRecord);
            await db.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            await transaction.RollbackAsync(CancellationToken.None);
            throw;
        }
    }

    public async Task<IReadOnlyList<ActiveRateLimitBlockInfo>> RemoveExpiredAtomicAsync(
        Func<ActiveRateLimitBlockInfo, AuditRecord> auditRecordFactory,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auditRecordFactory);

        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        if (!db.Database.IsRelational())
            return Array.Empty<ActiveRateLimitBlockInfo>();

        var now = _timeProvider.GetUtcNow();
        var expired = await db.RateLimitEntries
            .AsNoTracking()
            .Where(row => row.ApiClientId == null && row.BlockedUntil <= now)
            .Select(row => new { row.Kind, row.KeyNormalized, row.Key, row.BlockedUntil, row.FailureCount })
            .ToListAsync(cancellationToken);

        if (expired.Count == 0)
            return Array.Empty<ActiveRateLimitBlockInfo>();

        var removed = new List<ActiveRateLimitBlockInfo>(expired.Count);

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            foreach (var row in expired)
            {
                // Conditional delete keeps concurrent instances from auditing
                // the same timeout twice: only the deleting instance reports it.
                var deleted = await db.RateLimitEntries
                    .Where(candidate =>
                        candidate.ApiClientId == null &&
                        candidate.Kind == row.Kind &&
                        candidate.KeyNormalized == row.KeyNormalized &&
                        candidate.BlockedUntil <= now)
                    .ExecuteDeleteAsync(cancellationToken);

                if (deleted == 0 || !Enum.TryParse<RateLimitKind>(row.Kind, out var kind))
                    continue;

                var info = new ActiveRateLimitBlockInfo(kind, row.Key, row.BlockedUntil!.Value, row.FailureCount);
                AddAuditEvent(db, auditRecordFactory(info));
                removed.Add(info);
            }

            // No audit row means no deletion: both are committed together.
            await db.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            await transaction.RollbackAsync(CancellationToken.None);
            throw;
        }

        return removed;
    }

    /// <summary>
    /// Adds the sanitized audit row to the transaction's context. Overridable
    /// so tests can inject an audit-write failure and prove the transaction rolls back.
    /// </summary>
    protected virtual void AddAuditEvent(SealForgeDbContext db, AuditRecord record)
        => db.AuditEvents.Add(AuditEventFactory.Create(record));
}
