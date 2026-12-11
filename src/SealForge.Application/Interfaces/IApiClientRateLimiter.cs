namespace SealForge.Application.Interfaces;

/// <summary>
/// Rate limiter for API client requests.
/// Deterministic in-memory implementation for V1.
/// </summary>
public interface IApiClientRateLimiter
{
    /// <summary>Returns true if the request is allowed under the rate limit.</summary>
    bool IsAllowed(Guid clientId);

    /// <summary>Resets the rate limit counter for the given client.</summary>
    void Reset(Guid clientId);
}
