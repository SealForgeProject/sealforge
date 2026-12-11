namespace SealForge.Application.Interfaces;

/// <summary>
/// Immutable payload emitted when an admin manually unlocks a rate-limited entry.
/// </summary>
public sealed record LoginRateLimitUnlocked(
    string? AdminUserId,
    string? UnlockedKey,
    string? EntryType,
    string? SourceIp,
    DateTimeOffset Timestamp);
