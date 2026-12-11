namespace SealForge.Domain.Entities;

/// <summary>
/// A rate-limit block that is currently in force. Only blocked entries are
/// persisted; below-threshold failure counters stay in process memory.
/// </summary>
public class ActiveRateLimitBlock
{
    /// <summary>Persisted kind name (a <c>RateLimitKind</c> member name).</summary>
    public string Kind { get; private set; } = null!;

    /// <summary>Case-normalized lookup key; part of the primary key.</summary>
    public string KeyNormalized { get; private set; } = null!;

    /// <summary>Original key shown in the admin rate-limit list.</summary>
    public string Key { get; private set; } = null!;

    public int FailureCount { get; private set; }

    public DateTimeOffset BlockedUntil { get; private set; }

    private ActiveRateLimitBlock() { } // EF Core

    public ActiveRateLimitBlock(
        string kind,
        string keyNormalized,
        string key,
        int failureCount,
        DateTimeOffset blockedUntil)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyNormalized);
        ArgumentException.ThrowIfNullOrWhiteSpace(key);

        Kind = kind;
        KeyNormalized = keyNormalized;
        Key = key;
        FailureCount = failureCount;
        BlockedUntil = blockedUntil;
    }
}
