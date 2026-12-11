namespace SealForge.Application.Interfaces;

/// <summary>
/// Immutable payload emitted when an interactive-login rate limit creates a new block.
/// </summary>
public sealed record LoginRateLimitTriggered(
    string? IP,
    string? Username,
    TimeSpan BlockDuration,
    DateTimeOffset Timestamp)
{
    /// <summary>
    /// Identifies which limiter caused the event (IP, username, or both).
    /// </summary>
    public string? BlockType { get; init; }

    /// <summary>
    /// Known account behind the blocked attempt, when credential validation
    /// resolved one. Without it the event stays attributed to an anonymous actor.
    /// </summary>
    public Guid? ActorUserId { get; init; }
}
