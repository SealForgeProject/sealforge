using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace SealForge.Web.Auth;

/// <summary>
/// Temporary in-memory cache for login results.
/// Blazor Server interactive components cannot call HttpContext.SignInAsync
/// directly because the response has already started. The Blazor page
/// stores the ClaimsPrincipal here with a nonce, then redirects (forceLoad)
/// to a minimal API endpoint that retrieves the principal from the cache
/// and calls SignInAsync on a fresh HTTP context.
/// Entries expire after 30 seconds and are bound to the initiating client.
/// </summary>
public class LoginResultCache
{
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new();
    private readonly TimeProvider _timeProvider;
    private static readonly TimeSpan EntryTtl = TimeSpan.FromSeconds(30);
    private const int MaxEntries = 10_000;

    public LoginResultCache()
        : this(TimeProvider.System)
    {
    }

    public LoginResultCache(TimeProvider timeProvider)
    {
        _timeProvider = timeProvider;
    }

    private sealed record CacheEntry(
        ClaimsPrincipal Principal,
        DateTimeOffset CreatedAt,
        byte[] Binding);

    public virtual string Store(ClaimsPrincipal principal, string clientBinding)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentException.ThrowIfNullOrWhiteSpace(clientBinding);

        EvictExpired();
        if (_cache.Count >= MaxEntries)
            throw new InvalidOperationException("Too many pending login results. Try again.");

        var nonce = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        _cache[nonce] = new CacheEntry(
            principal,
            _timeProvider.GetUtcNow(),
            Encoding.UTF8.GetBytes(clientBinding));
        return nonce;
    }

    public ClaimsPrincipal? Consume(string nonce, string clientBinding)
    {
        if (string.IsNullOrWhiteSpace(nonce) ||
            string.IsNullOrWhiteSpace(clientBinding) ||
            !_cache.TryRemove(nonce, out var entry))
        {
            return null;
        }

        if (entry.CreatedAt + EntryTtl <= _timeProvider.GetUtcNow())
            return null;

        var candidate = Encoding.UTF8.GetBytes(clientBinding);
        if (candidate.Length != entry.Binding.Length ||
            !CryptographicOperations.FixedTimeEquals(candidate, entry.Binding))
        {
            // A mismatched binding is treated as a failed redemption; the entry
            // is already removed, so the nonce cannot be retried.
            return null;
        }

        return entry.Principal;
    }

    /// <summary>
    /// Removes expired entries. Called on store and on demand.
    /// </summary>
    public void EvictExpired()
    {
        var cutoff = _timeProvider.GetUtcNow() - EntryTtl;
        foreach (var (key, entry) in _cache)
        {
            if (entry.CreatedAt < cutoff)
                _cache.TryRemove(key, out _);
        }
    }
}
