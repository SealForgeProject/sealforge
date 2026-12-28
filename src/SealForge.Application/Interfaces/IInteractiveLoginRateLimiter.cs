namespace SealForge.Application.Interfaces;

/// <summary>
/// Rate limiter for interactive login attempts.
/// Tracks failed attempts per IP and per username with automatic expiry.
/// Thread-safe implementation required.
/// </summary>
public interface IInteractiveLoginRateLimiter
{
    /// <summary>
    /// Increments the failed attempt count for the given IP address.
    /// Returns the current count after increment.
    /// </summary>
    int IncrementIpFailure(string ip);

    /// <summary>
    /// Increments the failed attempt count for the given username.
    /// Returns the current count after increment.
    /// </summary>
    int IncrementUsernameFailure(string username);

    /// <summary>
    /// Returns the remaining block time for the given IP.
    /// Returns <see cref="TimeSpan.Zero"/> if the IP is not currently blocked.
    /// </summary>
    TimeSpan GetRemainingIpBlockTime(string ip);

    /// <summary>
    /// Returns the remaining block time for the given username.
    /// Returns <see cref="TimeSpan.Zero"/> if the username is not currently blocked.
    /// </summary>
    TimeSpan GetRemainingUsernameBlockTime(string username);

    /// <summary>
    /// Resets failure counts and active blocks for the given IP and username.
    /// Called on successful login or manual admin unlock.
    /// </summary>
    void Reset(string ip, string username);

    /// <summary>
    /// Manually unlocks a specific blocked entry by key and type.
    /// Called from the admin unlock endpoint.
    /// </summary>
    void Unlock(string key, BlockedEntryType type);

    /// <summary>
    /// Returns all currently blocked entries for admin overview.
    /// </summary>
    IReadOnlyList<BlockedEntry> GetAllBlockedEntries();
}

/// <summary>
/// Common interface for rate limit entries returned by any rate limiter.
/// Enables unified admin listing across login and password-reset rate limiters.
/// </summary>
public interface IRateLimitEntry
{
    /// <summary>The IP address or username that is blocked.</summary>
    string Key { get; }

    /// <summary>When the block expires.</summary>
    DateTimeOffset BlockedUntil { get; }

    /// <summary>Number of failures recorded at the time of the snapshot.</summary>
    int FailureCount { get; }

    /// <summary>Describes which rate limit kind this entry belongs to.</summary>
    RateLimitKind Kind { get; }
}

/// <summary>Describes the kind of rate limit entry for unified admin listing.</summary>
public enum RateLimitKind { LoginIp, LoginUsername, PasswordResetConsume, PasswordResetGenerate, ApiClientTraffic }

/// <summary>Type of blocked entry.</summary>
public enum BlockedEntryType { Ip, Username }

/// <summary>Snapshot of a blocked entry for admin listing.</summary>
public record BlockedEntry(
    string Key,
    BlockedEntryType Type,
    DateTimeOffset BlockedUntil,
    int FailureCount) : IRateLimitEntry
{
    RateLimitKind IRateLimitEntry.Kind => Type switch
    {
        BlockedEntryType.Ip => RateLimitKind.LoginIp,
        BlockedEntryType.Username => RateLimitKind.LoginUsername,
        _ => throw new ArgumentOutOfRangeException(nameof(Type), Type, "Unknown blocked-entry type."),
    };
}
