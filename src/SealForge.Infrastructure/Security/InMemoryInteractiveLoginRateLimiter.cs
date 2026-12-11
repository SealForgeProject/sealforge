using SealForge.Application.Interfaces;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// Thread-safe in-memory rate limiter for interactive login attempts.
/// Tracks failed attempts per IP and per username with automatic expiry cleanup.
/// </summary>
public class InMemoryInteractiveLoginRateLimiter : IInteractiveLoginRateLimiter
{
    private readonly object _sync = new();

    private readonly Dictionary<string, FailureState> _ipFailures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, FailureState> _usernameFailures = new(StringComparer.OrdinalIgnoreCase);

    // Expiry queues — each entry is (key, expiresAt). Dequeued at most once, giving amortized O(1).
    private readonly Queue<(string Key, DateTimeOffset Expires)> _ipExpiryQueue = new();
    private readonly Queue<(string Key, DateTimeOffset Expires)> _usernameExpiryQueue = new();

    // New block transitions awaiting a durable write. Only transitions are
    // queued: below-threshold counters and each restore stay local.
    private readonly List<NewRateLimitBlock> _pendingNewBlocks = new();

    private readonly int _maxFailures;
    private readonly TimeSpan _failureWindow;
    private readonly TimeSpan _blockDuration;

    /// <param name="maxFailures">Maximum failed attempts within the window before blocking.</param>
    /// <param name="failureWindowSeconds">Window in seconds for counting failures.</param>
    /// <param name="blockDurationSeconds">Block duration in seconds after exceeding maxFailures.</param>
    public InMemoryInteractiveLoginRateLimiter(
        int maxFailures = 5,
        int failureWindowSeconds = 300,
        int blockDurationSeconds = 900)
    {
        _maxFailures = maxFailures;
        _failureWindow = TimeSpan.FromSeconds(failureWindowSeconds);
        _blockDuration = TimeSpan.FromSeconds(blockDurationSeconds);
    }

    /// <inheritdoc />
    public int IncrementIpFailure(string ip)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ip);
        return IncrementFailure(_ipFailures, _ipExpiryQueue, ip, BlockedEntryType.Ip);
    }

    /// <inheritdoc />
    public int IncrementUsernameFailure(string username)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        return IncrementFailure(_usernameFailures, _usernameExpiryQueue, username, BlockedEntryType.Username);
    }

    /// <inheritdoc />
    public TimeSpan GetRemainingIpBlockTime(string ip)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ip);
        return GetRemainingBlockTime(_ipFailures, ip);
    }

    /// <inheritdoc />
    public TimeSpan GetRemainingUsernameBlockTime(string username)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        return GetRemainingBlockTime(_usernameFailures, username);
    }

    /// <inheritdoc />
    public void Reset(string ip, string username)
    {
        lock (_sync)
        {
            _ipFailures.Remove(ip);
            _usernameFailures.Remove(username);
            _pendingNewBlocks.RemoveAll(block =>
                (block.Kind == RateLimitKind.LoginIp &&
                 string.Equals(block.Key, ip, StringComparison.OrdinalIgnoreCase)) ||
                (block.Kind == RateLimitKind.LoginUsername &&
                 string.Equals(block.Key, username, StringComparison.OrdinalIgnoreCase)));
        }
    }

    /// <inheritdoc />
    public void Unlock(string key, BlockedEntryType type)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);

        var failures = type == BlockedEntryType.Ip ? _ipFailures : _usernameFailures;

        lock (_sync)
        {
            failures.Remove(key);
            _pendingNewBlocks.RemoveAll(block =>
                string.Equals(block.Key, key, StringComparison.OrdinalIgnoreCase) &&
                block.Kind == (type == BlockedEntryType.Ip ? RateLimitKind.LoginIp : RateLimitKind.LoginUsername));
        }
    }

    /// <summary>
    /// Restores an already-active block, for example after a Web restart.
    /// Only the active block is restored; below-threshold counters are not.
    /// </summary>
    public void RestoreActiveBlock(
        string key,
        BlockedEntryType type,
        DateTimeOffset blockedUntil,
        int failureCount)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);

        var now = DateTimeOffset.UtcNow;
        if (blockedUntil <= now)
            return;

        var failures = type == BlockedEntryType.Ip ? _ipFailures : _usernameFailures;
        var expiryQueue = type == BlockedEntryType.Ip ? _ipExpiryQueue : _usernameExpiryQueue;

        lock (_sync)
        {
            if (failures.TryGetValue(key, out var existing) && existing.BlockedUntil >= blockedUntil)
                return;

            failures[key] = new FailureState(Math.Max(failureCount, 1), now, blockedUntil);
            expiryQueue.Enqueue((key, blockedUntil));
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<BlockedEntry> GetAllBlockedEntries()
    {
        var now = DateTimeOffset.UtcNow;
        var entries = new List<BlockedEntry>();

        lock (_sync)
        {
            ExpireStale(_ipFailures, _ipExpiryQueue, now);
            ExpireStale(_usernameFailures, _usernameExpiryQueue, now);

            foreach (var (key, state) in _ipFailures)
            {
                if (state.BlockedUntil > now)
                {
                    entries.Add(new BlockedEntry(key, BlockedEntryType.Ip, state.BlockedUntil!.Value, state.Count));
                }
            }

            foreach (var (key, state) in _usernameFailures)
            {
                if (state.BlockedUntil > now)
                {
                    entries.Add(new BlockedEntry(key, BlockedEntryType.Username, state.BlockedUntil!.Value, state.Count));
                }
            }
        }

        return entries;
    }

    private int IncrementFailure(
        Dictionary<string, FailureState> failures,
        Queue<(string Key, DateTimeOffset Expires)> expiryQueue,
        string key,
        BlockedEntryType type)
    {
        var now = DateTimeOffset.UtcNow;

        lock (_sync)
        {
            // Amortized O(1): dequeue at most one expired entry per call.
            ExpireOneStale(failures, expiryQueue, now);

            if (failures.TryGetValue(key, out var state))
            {
                // If the failure window has passed, reset the counter.
                if (now - state.FirstFailure > _failureWindow)
                {
                    state = new FailureState(1, now, null);
                    failures[key] = state;
                    expiryQueue.Enqueue((key, now + _blockDuration));
                }
                else
                {
                    state = state with { Count = state.Count + 1 };
                    failures[key] = state;
                }
            }
            else
            {
                state = new FailureState(1, now, null);
                failures[key] = state;
                expiryQueue.Enqueue((key, now + _blockDuration));
            }

            // Check if threshold exceeded and block if not already blocked.
            if (state.BlockedUntil == null && state.Count >= _maxFailures)
            {
                state = state with { BlockedUntil = now + _blockDuration };
                failures[key] = state;

                // Only the transition is durable-write work; the periodic loop
                // never re-upserts an existing blocked row.
                _pendingNewBlocks.Add(new NewRateLimitBlock(
                    type == BlockedEntryType.Ip ? RateLimitKind.LoginIp : RateLimitKind.LoginUsername,
                    key,
                    state.BlockedUntil.Value,
                    state.Count));
            }

            return state.Count;
        }
    }

    /// <summary>
    /// Removes and returns every block transition that still needs a durable write.
    /// </summary>
    public IReadOnlyList<NewRateLimitBlock> TakePendingNewBlocks()
    {
        lock (_sync)
        {
            var pending = _pendingNewBlocks.ToList();
            _pendingNewBlocks.Clear();
            return pending;
        }
    }

    /// <summary>
    /// Puts transitions back after a failed durable write so the next attempt retries them.
    /// </summary>
    public void RequeuePendingNewBlocks(IEnumerable<NewRateLimitBlock> blocks)
    {
        lock (_sync)
        {
            _pendingNewBlocks.AddRange(blocks);
        }
    }

    private TimeSpan GetRemainingBlockTime(Dictionary<string, FailureState> failures, string key)
    {
        var now = DateTimeOffset.UtcNow;

        lock (_sync)
        {
            if (!failures.TryGetValue(key, out var state) || state.BlockedUntil == null)
                return TimeSpan.Zero;

            var remaining = state.BlockedUntil.Value - now;
            return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
        }
    }

    /// <summary>Dequeues at most one stale entry from the expiry queue (hot-path).</summary>
    private static void ExpireOneStale(
        Dictionary<string, FailureState> failures,
        Queue<(string Key, DateTimeOffset Expires)> expiryQueue,
        DateTimeOffset now)
    {
        if (expiryQueue.Count == 0)
            return;

        var (key, expires) = expiryQueue.Peek();
        if (expires > now)
            return;

        expiryQueue.Dequeue();

        // Only remove if this exact entry is still the one referenced (it might have been re-added).
        if (failures.TryGetValue(key, out var state) && state.BlockedUntil <= now)
        {
            // If the entire failure window has also passed, clean up entirely.
            if (now - state.FirstFailure > TimeSpan.FromHours(1)) // generous cleanup threshold
            {
                failures.Remove(key);
            }
        }
    }

    /// <summary>Bulk expire all stale entries (admin listing path).</summary>
    private static void ExpireStale(
        Dictionary<string, FailureState> failures,
        Queue<(string Key, DateTimeOffset Expires)> expiryQueue,
        DateTimeOffset now)
    {
        while (expiryQueue.Count > 0)
        {
            var (key, expires) = expiryQueue.Peek();
            if (expires > now)
                break;

            expiryQueue.Dequeue();

            if (failures.TryGetValue(key, out var state) && state.BlockedUntil <= now)
            {
                failures.Remove(key);
            }
        }
    }

    private sealed record FailureState(int Count, DateTimeOffset FirstFailure, DateTimeOffset? BlockedUntil);
}
