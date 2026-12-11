namespace SealForge.Application.Interfaces;

/// <summary>
/// Durable revocation lookup used to reject a cookie after a sign-out even
/// when the in-memory session cache was lost on a restart.
/// </summary>
public interface ISessionRevocationStore
{
    Task PersistAsync(
        string sessionId,
        Guid userId,
        string reason,
        DateTimeOffset expiresAt,
        CancellationToken cancellationToken = default);

    Task<bool> IsRevokedAsync(
        string sessionId,
        CancellationToken cancellationToken = default);
}
