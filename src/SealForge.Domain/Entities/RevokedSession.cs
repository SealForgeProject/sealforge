namespace SealForge.Domain.Entities;

/// <summary>
/// Durable per-session revocation. A sign-out must survive a Web restart even
/// when the in-memory session activity store is empty.
/// </summary>
public class RevokedSession
{
    public string SessionId { get; private set; } = null!;
    public Guid UserId { get; private set; }
    public string Reason { get; private set; } = null!;
    public DateTimeOffset RevokedAt { get; private set; }
    public DateTimeOffset ExpiresAt { get; private set; }

    private RevokedSession() { } // EF Core

    public RevokedSession(
        string sessionId,
        Guid userId,
        string reason,
        DateTimeOffset revokedAt,
        DateTimeOffset expiresAt)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        SessionId = sessionId;
        UserId = userId;
        Reason = reason;
        RevokedAt = revokedAt;
        ExpiresAt = expiresAt;
    }
}
