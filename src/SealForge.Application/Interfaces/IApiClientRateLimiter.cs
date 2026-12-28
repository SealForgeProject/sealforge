namespace SealForge.Application.Interfaces;

/// <summary>
/// Sliding-window rate limiter for API client requests. The clock and the
/// window/limit are evaluated per call so runtime setting changes preserve
/// accepted-request history instead of resetting it.
/// </summary>
public interface IApiClientRateLimiter
{
    /// <summary>Returns true if the request is allowed under the configured limit.</summary>
    bool IsAllowed(Guid clientId);

    /// <summary>
    /// Applies the caller's effective limit and window. A rejected request does
    /// not enter history, and the result carries the wait until a slot frees.
    /// </summary>
    ApiClientRateLimitDecision Acquire(
        Guid clientId,
        int maxRequests,
        TimeSpan window)
        => IsAllowed(clientId)
            ? ApiClientRateLimitDecision.Allowed
            : new ApiClientRateLimitDecision(false, TimeSpan.FromSeconds(1));

    /// <summary>
    /// Async variant used by the request pipeline. Implementations that keep
    /// durable history override it; process-local implementations inherit the
    /// default forwarder to <see cref="Acquire"/>.
    /// </summary>
    ValueTask<ApiClientRateLimitDecision> AcquireAsync(
        Guid clientId,
        int maxRequests,
        TimeSpan window,
        CancellationToken cancellationToken = default)
        => ValueTask.FromResult(Acquire(clientId, maxRequests, window));

    /// <summary>Resets the rate limit counter for the given client.</summary>
    void Reset(Guid clientId);
}

public readonly record struct ApiClientRateLimitDecision(bool IsAllowed, TimeSpan RetryAfter)
{
    public static ApiClientRateLimitDecision Allowed => new(true, TimeSpan.Zero);
}

/// <summary>Snapshot of one API client whose traffic window is currently exhausted.</summary>
public sealed record BlockedApiClientRateLimit(
    Guid ApiClientId,
    string ClientName,
    int AcceptedRequests,
    int EffectiveLimit,
    DateTimeOffset BlockedUntil);

/// <summary>
/// Administrative listing and unlock of API-client traffic limits. Unlocking
/// clears that client's accepted-request window and records an audit event.
/// </summary>
public interface IApiClientRateLimitAdministration
{
    Task<IReadOnlyList<BlockedApiClientRateLimit>> GetBlockedEntriesAsync(
        CancellationToken cancellationToken = default);

    Task UnlockAsync(
        Guid apiClientId,
        AuditRecord auditRecord,
        CancellationToken cancellationToken = default);
}
