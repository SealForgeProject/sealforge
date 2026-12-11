namespace SealForge.Application.Interfaces;

/// <summary>
/// Rate limiter for password reset code consumption and admin code generation.
/// Tracks failed consumption per IP and code generation per IP with automatic expiry.
/// Thread-safe implementation required.
/// </summary>
public interface IPasswordResetRateLimiter
{
    /// <summary>
    /// Checks whether code consumption is allowed for the given IP.
    /// Returns true if the IP is not currently blocked for consumption.
    /// </summary>
    bool IsConsumeAllowed(string ip);

    /// <summary>
    /// Records a failed password reset code consumption attempt for the given IP.
    /// Returns the current rate limit status including whether the IP is now blocked.
    /// </summary>
    PasswordResetRateLimitStatus RecordFailedConsume(string ip);

    /// <summary>
    /// Resets consumption failure counters for the given IP (called on successful consumption).
    /// </summary>
    void RecordSuccessfulConsume(string ip);

    /// <summary>
    /// Checks whether code generation is allowed for the given IP (admin).
    /// Returns true if the IP is not currently blocked for generation.
    /// </summary>
    bool IsGenerateAllowed(string ip);

    /// <summary>
    /// Records a code generation for the given IP (admin).
    /// Returns the current rate limit status.
    /// </summary>
    PasswordResetRateLimitStatus RecordCodeGeneration(string ip);

    /// <summary>
    /// Returns all entries for admin overview.
    /// </summary>
    IReadOnlyList<PasswordResetBlockedEntry> GetAllEntries();

    /// <summary>
    /// Manually unlocks a specific entry by IP and type.
    /// </summary>
    void Unlock(string ip, PasswordResetLimitType type);
}

/// <summary>Type of password reset rate limit.</summary>
public enum PasswordResetLimitType { Consume, Generate }

/// <summary>Snapshot of a password reset rate limit entry for admin listing.</summary>
public sealed record PasswordResetBlockedEntry(
    string Ip,
    PasswordResetLimitType Type,
    DateTimeOffset BlockedUntil,
    int FailureCount) : IRateLimitEntry
{
    string IRateLimitEntry.Key => Ip;
    RateLimitKind IRateLimitEntry.Kind => Type switch
    {
        PasswordResetLimitType.Consume => RateLimitKind.PasswordResetConsume,
        PasswordResetLimitType.Generate => RateLimitKind.PasswordResetGenerate,
        _ => throw new ArgumentOutOfRangeException(nameof(Type), Type, "Unknown password-reset limit type."),
    };
}

/// <summary>Status returned after a rate limit check or failure record.</summary>
public sealed record PasswordResetRateLimitStatus(
    bool IsBlocked,
    TimeSpan RemainingBlockTime,
    int FailureCount,
    bool NewlyBlocked);
