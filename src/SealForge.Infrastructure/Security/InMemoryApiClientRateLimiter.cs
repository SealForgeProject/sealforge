using System.Collections.Concurrent;
using SealForge.Application.Interfaces;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// Deterministic in-memory sliding-window rate limiter for API clients.
/// Thread-safe implementation suitable for V1 testing and single-instance deployments.
/// </summary>
public class InMemoryApiClientRateLimiter : IApiClientRateLimiter
{
    private readonly ConcurrentDictionary<Guid, List<DateTimeOffset>> _requestLog = new();
    private readonly int _maxRequests;
    private readonly int _windowSeconds;

    public InMemoryApiClientRateLimiter(int maxRequests, int windowSeconds)
    {
        _maxRequests = maxRequests;
        _windowSeconds = windowSeconds;
    }

    public bool IsAllowed(Guid clientId)
    {
        var now = DateTimeOffset.UtcNow;
        var timestamps = _requestLog.GetOrAdd(clientId, _ => new List<DateTimeOffset>());

        lock (timestamps)
        {
            // Remove timestamps outside the sliding window
            timestamps.RemoveAll(t => (now - t).TotalSeconds > _windowSeconds);

            if (timestamps.Count >= _maxRequests)
                return false;

            timestamps.Add(now);
            return true;
        }
    }

    public void Reset(Guid clientId)
    {
        _requestLog.TryRemove(clientId, out _);
    }
}
