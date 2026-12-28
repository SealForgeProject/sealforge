using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Security;

namespace SealForge.Infrastructure.Services;

/// <summary>
/// Coordinates persisted active rate-limit blocks with the process-local
/// limiters. Only active blocks are stored for these kinds; below-threshold
/// counters are intentionally process-local and may reset on restart. API
/// client traffic entries share the same table but are managed by
/// PostgresApiClientRateLimiter.
///
/// Writes happen exactly once, at the threshold transition, and are awaited by
/// the calling request. The periodic loop only hydrates blocks created by other
/// instances and deletes/audits expired rows; it never re-upserts local rows,
/// so a stale local snapshot cannot recreate a block another instance unlocked.
/// </summary>
public sealed class RateLimitBlockPersistenceService : BackgroundService, IRateLimitBlockPersistence
{
    internal static readonly TimeSpan Interval = TimeSpan.FromSeconds(15);

    private readonly InMemoryInteractiveLoginRateLimiter _loginLimiter;
    private readonly InMemoryPasswordResetRateLimiter _passwordResetLimiter;
    private readonly IActiveRateLimitBlockStore _store;
    private readonly RateLimitPersistenceHealthState _healthState;
    private readonly ILogger<RateLimitBlockPersistenceService> _logger;

    // Serializes drain+write so a concurrent threshold transition cannot
    // observe an empty queue and return before the other caller's write commits.
    private readonly SemaphoreSlim _persistLock = new(1, 1);

    public RateLimitBlockPersistenceService(
        InMemoryInteractiveLoginRateLimiter loginLimiter,
        InMemoryPasswordResetRateLimiter passwordResetLimiter,
        IActiveRateLimitBlockStore store,
        RateLimitPersistenceHealthState healthState,
        ILogger<RateLimitBlockPersistenceService> logger)
    {
        _loginLimiter = loginLimiter;
        _passwordResetLimiter = passwordResetLimiter;
        _store = store;
        _healthState = healthState;
        _logger = logger;
    }

    public async Task HydrateAsync(CancellationToken cancellationToken = default)
    {
        // Shares the persist lock so an admin unlock or a successful login
        // clear cannot commit between this read and the local restore. Without
        // it, hydration can re-add a block that was just removed.
        await _persistLock.WaitAsync(cancellationToken);
        try
        {
            var active = await _store.GetActiveAsync(cancellationToken);

            foreach (var block in active)
            {
                switch (block.Kind)
                {
                    case RateLimitKind.LoginIp:
                        _loginLimiter.RestoreActiveBlock(
                            block.Key, BlockedEntryType.Ip, block.BlockedUntil, block.FailureCount);
                        break;
                    case RateLimitKind.LoginUsername:
                        _loginLimiter.RestoreActiveBlock(
                            block.Key, BlockedEntryType.Username, block.BlockedUntil, block.FailureCount);
                        break;
                    case RateLimitKind.PasswordResetConsume:
                        _passwordResetLimiter.RestoreActiveBlock(
                            block.Key, PasswordResetLimitType.Consume, block.BlockedUntil, block.FailureCount);
                        break;
                    case RateLimitKind.PasswordResetGenerate:
                        _passwordResetLimiter.RestoreActiveBlock(
                            block.Key, PasswordResetLimitType.Generate, block.BlockedUntil, block.FailureCount);
                        break;
                }
            }
        }
        finally
        {
            _persistLock.Release();
        }
    }

    public async Task PersistNewBlocksAsync(CancellationToken cancellationToken = default)
    {
        await _persistLock.WaitAsync(cancellationToken);
        try
        {
            // A successful direct write never clears a persistence failure:
            // only a full maintenance cycle (hydrate + expiry + retry) proves
            // the store is healthy again.
            await PersistNewBlocksCoreAsync(cancellationToken);
        }
        finally
        {
            _persistLock.Release();
        }
    }

    public async Task ClearAfterSuccessAsync(
        IReadOnlyCollection<RateLimitBlockKey> blocks,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(blocks);
        if (blocks.Count == 0)
            return;

        foreach (var block in blocks)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(block.Key);
            if (block.Kind is not (
                RateLimitKind.LoginIp or
                RateLimitKind.LoginUsername or
                RateLimitKind.PasswordResetConsume))
            {
                throw new ArgumentOutOfRangeException(
                    nameof(blocks), block.Kind, "This rate-limit kind cannot be cleared by a successful action.");
            }
        }

        await _persistLock.WaitAsync(cancellationToken);
        try
        {
            await _store.ClearAfterSuccessAsync(blocks, cancellationToken);

            foreach (var block in blocks)
            {
                switch (block.Kind)
                {
                    case RateLimitKind.LoginIp:
                        _loginLimiter.Unlock(block.Key, BlockedEntryType.Ip);
                        break;
                    case RateLimitKind.LoginUsername:
                        _loginLimiter.Unlock(block.Key, BlockedEntryType.Username);
                        break;
                    case RateLimitKind.PasswordResetConsume:
                        _passwordResetLimiter.Unlock(block.Key, PasswordResetLimitType.Consume);
                        break;
                }
            }
        }
        finally
        {
            _persistLock.Release();
        }
    }

    public async Task UnlockAsync(
        RateLimitKind kind,
        string key,
        AuditRecord auditRecord,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(auditRecord);

        // Shares the persist lock so a block write that was already drained
        // cannot complete after the unlock delete and resurrect the row.
        await _persistLock.WaitAsync(cancellationToken);
        try
        {
            // Commit DB delete + audit first. If either fails, the local
            // limiter entry and any pending transition stay in place.
            await _store.UnlockAtomicAsync(kind, key, auditRecord, cancellationToken);

            switch (kind)
            {
                case RateLimitKind.LoginIp:
                    _loginLimiter.Unlock(key, BlockedEntryType.Ip);
                    break;
                case RateLimitKind.LoginUsername:
                    _loginLimiter.Unlock(key, BlockedEntryType.Username);
                    break;
                case RateLimitKind.PasswordResetConsume:
                    _passwordResetLimiter.Unlock(key, PasswordResetLimitType.Consume);
                    break;
                case RateLimitKind.PasswordResetGenerate:
                    _passwordResetLimiter.Unlock(key, PasswordResetLimitType.Generate);
                    break;
            }
        }
        finally
        {
            _persistLock.Release();
        }
    }

    private async Task PersistNewBlocksCoreAsync(CancellationToken cancellationToken)
    {
        var pending = _loginLimiter.TakePendingNewBlocks()
            .Concat(_passwordResetLimiter.TakePendingNewBlocks())
            .ToList();

        if (pending.Count == 0)
            return;

        try
        {
            foreach (var block in pending)
            {
                await _store.SaveActiveAsync(
                    block.Kind, block.Key, block.BlockedUntil, block.FailureCount, cancellationToken);
            }
        }
        catch (Exception ex)
        {
            // The block stays enforced in memory and is retried; the caller
            // must reject the operation instead of treating it as durable.
            _loginLimiter.RequeuePendingNewBlocks(
                pending.Where(block => block.Kind is RateLimitKind.LoginIp or RateLimitKind.LoginUsername));
            _passwordResetLimiter.RequeuePendingNewBlocks(
                pending.Where(block =>
                    block.Kind is RateLimitKind.PasswordResetConsume or RateLimitKind.PasswordResetGenerate));

            _healthState.MarkFailed(ex);
            _logger.LogError(ex, "Failed to persist new rate-limit blocks; the request is rejected.");
            throw;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            await RunMaintenanceAsync(stoppingToken);

            try
            {
                await Task.Delay(Interval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>
    /// One hydrate + expiry cycle. Exposed for tests; production execution
    /// goes through <see cref="ExecuteAsync"/>.
    /// </summary>
    internal async Task RunMaintenanceAsync(CancellationToken cancellationToken)
    {
        var healthy = true;

        try
        {
            await HydrateAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            healthy = false;
            _healthState.MarkFailed(ex);
            _logger.LogError(ex, "Failed to hydrate persisted rate-limit blocks. Local blocks stay enforced.");
        }

        try
        {
            await _store.RemoveExpiredAtomicAsync(
                block => new AuditRecord(
                    "RateLimit",
                    AuditEventTypes.RateLimitBlockExpired,
                    AuditOutcomes.Success,
                    AuditActorTypes.System,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["Kind"] = block.Kind.ToString(),
                        ["Key"] = block.Key,
                        ["BlockedUntil"] = block.BlockedUntil,
                        ["FailureCount"] = block.FailureCount
                    }),
                cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            healthy = false;
            _healthState.MarkFailed(ex);
            _logger.LogError(ex, "Failed to expire persisted rate-limit blocks.");
        }

        // Retry transitions left unsaved by a failed request-path write. This is
        // the only place besides the request path that persists new blocks.
        try
        {
            await _persistLock.WaitAsync(cancellationToken);
            try
            {
                var failureVersion = _healthState.FailureVersion;
                await PersistNewBlocksCoreAsync(cancellationToken);
                if (healthy)
                    _healthState.MarkHealthyIfUnchanged(failureVersion);
            }
            finally
            {
                _persistLock.Release();
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            healthy = false;
            _healthState.MarkFailed(ex);
            _logger.LogError(ex, "Failed to retry pending rate-limit block persistence.");
        }

    }
}
