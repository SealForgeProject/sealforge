using System.Collections.Concurrent;
using SealForge.Application.Interfaces;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// Deterministic in-memory sliding-window rate limiter for API clients.
/// Accepted timestamps are retained per client across limit changes; denied
/// requests are not recorded and therefore cannot extend the window.
/// </summary>
public class InMemoryApiClientRateLimiter : IApiClientRateLimiter
{
    private readonly ConcurrentDictionary<Guid, List<DateTimeOffset>> _requestLog = new();
    private readonly int _maxRequests;
    private readonly TimeSpan _window;
    private readonly TimeProvider _timeProvider;

    public InMemoryApiClientRateLimiter(int maxRequests, int windowSeconds)
        : this(maxRequests, windowSeconds, TimeProvider.System)
    {
    }

    public InMemoryApiClientRateLimiter(
        int maxRequests,
        int windowSeconds,
        TimeProvider timeProvider)
    {
        _maxRequests = maxRequests;
        _window = TimeSpan.FromSeconds(windowSeconds);
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
    }

    public bool IsAllowed(Guid clientId)
        => Acquire(clientId, _maxRequests, _window).IsAllowed;

    public ApiClientRateLimitDecision Acquire(
        Guid clientId,
        int maxRequests,
        TimeSpan window)
    {
        var now = _timeProvider.GetUtcNow();
        var timestamps = _requestLog.GetOrAdd(clientId, _ => new List<DateTimeOffset>());

        lock (timestamps)
        {
            Prune(timestamps, now, window);

            if (maxRequests <= 0)
                return new ApiClientRateLimitDecision(false, PositiveOrWindow(window));

            if (timestamps.Count < maxRequests)
            {
                timestamps.Add(now);
                return ApiClientRateLimitDecision.Allowed;
            }

            // Accepted entries are bounded by the hard per-client maximum while
            // inside the window; rejected calls are never stored.
            // Need one of the oldest entries beyond the newest (maxRequests - 1) to expire.
            // count - maxRequests indexes the entry whose expiry restores count < maxRequests.
            // If count=5 and maxRequests=3, the third-oldest (index 2) must expire.
            var blockingTimestamp = timestamps[timestamps.Count - maxRequests];
            var retryAfter = blockingTimestamp + window - now;
            if (retryAfter < TimeSpan.Zero)
                retryAfter = TimeSpan.Zero;

            return new ApiClientRateLimitDecision(false, retryAfter);
        }
    }

    public void Reset(Guid clientId)
    {
        _requestLog.TryRemove(clientId, out _);
    }

    private static void Prune(List<DateTimeOffset> timestamps, DateTimeOffset now, TimeSpan window)
    {
        if (window <= TimeSpan.Zero)
        {
            timestamps.Clear();
            return;
        }

        timestamps.RemoveAll(timestamp => now - timestamp >= window);
    }

    private static TimeSpan PositiveOrWindow(TimeSpan window)
        => window > TimeSpan.Zero ? window : TimeSpan.FromSeconds(1);
}
