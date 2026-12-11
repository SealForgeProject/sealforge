using System.Collections.Concurrent;
using Microsoft.Extensions.Caching.Memory;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Web.Auth;

namespace SealForge.Web.Infrastructure;

/// <summary>
/// V1 server-authoritative session activity store backed by <see cref="IMemoryCache"/>.
///
/// IMPORTANT: This is a process-local cache. Multi-instance deployments MUST use
/// sticky sessions (circuit affinity) or replace this with a distributed implementation
/// (Redis). A session created on instance A is invisible to instance B.
///
/// Fail-closed on cache loss: if the entry is missing (eviction, restart), validation
/// falls back to the signed cookie claims. The missing entry is NOT treated as "now active."
/// </summary>
public sealed class SessionActivityStore : ISessionActivityStore
{
    private readonly IMemoryCache _cache;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<SessionActivityStore> _logger;
    private readonly IRuntimeConfigurationService? _runtimeConfiguration;

    /// <summary>Server-side coalesce window for browser activity signals.</summary>
    private static readonly TimeSpan CoalesceWindow = TimeSpan.FromSeconds(20);

    /// <summary>Reverse index: userId → set of active sids. Enables bulk revocation on disable/stamp-rotation.</summary>
    private readonly ConcurrentDictionary<Guid, ConcurrentDictionary<string, byte>> _userSessions = new();

    public SessionActivityStore(
        IMemoryCache cache,
        TimeProvider timeProvider,
        ILogger<SessionActivityStore> logger,
        IRuntimeConfigurationService? runtimeConfiguration = null)
    {
        _cache = cache;
        _timeProvider = timeProvider;
        _logger = logger;
        _runtimeConfiguration = runtimeConfiguration;
    }

    public void Register(
        string sid,
        Guid userId,
        DateTimeOffset createdAtUtc,
        DateTimeOffset? lastActivityAtUtc = null)
    {
        var entry = new SessionActivityEntry
        {
            Sid = sid,
            UserId = userId,
            CreatedAtUtc = createdAtUtc,
            LastActivityAtUtc = lastActivityAtUtc ?? createdAtUtc
        };

        // Cache lifetime = absolute deadline so the entry is auto-evicted
        // when the session can never be valid again. Sliding expiration
        // must NOT extend this — we set absolute expiration only.
        var absoluteDeadline = createdAtUtc.Add(GetAbsoluteLifetime());
        _cache.Set(sid, entry, absoluteDeadline);

        // Track in reverse index for bulk revocation
        var sessions = _userSessions.GetOrAdd(userId, _ => new ConcurrentDictionary<string, byte>());
        sessions.TryAdd(sid, 0);
    }

    public SessionValidationOutcome TryValidateAndTouch(
        string sid,
        DateTimeOffset now,
        TimeSpan absoluteLimit,
        TimeSpan idleLimit,
        bool securityStampValid)
    {
        var outcome = TryValidate(sid, now, absoluteLimit, idleLimit, securityStampValid);
        if (outcome != SessionValidationOutcome.Valid)
        {
            return outcome;
        }

        // ── Valid — touch the activity timestamp ────────────
        if (!_cache.TryGetValue<SessionActivityEntry>(sid, out var entry) || entry is null)
        {
            return SessionValidationOutcome.EntryNotFound;
        }
        entry.LastActivityAtUtc = now;

        // Re-set to refresh the cache entry's absolute expiration
        var absoluteDeadline = entry.CreatedAtUtc.Add(absoluteLimit);
        _cache.Set(sid, entry, absoluteDeadline);

        return SessionValidationOutcome.Valid;
    }

    public SessionValidationOutcome TryValidate(
        string sid,
        DateTimeOffset now,
        TimeSpan absoluteLimit,
        TimeSpan idleLimit,
        bool securityStampValid)
    {
        if (!_cache.TryGetValue<SessionActivityEntry>(sid, out var entry) || entry is null)
        {
            return SessionValidationOutcome.EntryNotFound;
        }

        // ── Revocation check ──────────────────────────────────
        if (entry.RevokedAtUtc.HasValue)
        {
            return SessionValidationOutcome.Revoked;
        }

        // ── Security stamp check ─────────────────────────────
        if (!securityStampValid)
        {
            return SessionValidationOutcome.SecurityStampInvalid;
        }

        // ── Absolute lifetime check ──────────────────────────
        if (now - entry.CreatedAtUtc > absoluteLimit)
        {
            return SessionValidationOutcome.AbsoluteExpired;
        }

        // ── Idle check ──────────────────────────────────────
        if (now - entry.LastActivityAtUtc > idleLimit)
        {
            return SessionValidationOutcome.IdleExpired;
        }

        return SessionValidationOutcome.Valid;
    }

    public bool RecordActivity(string sid, DateTimeOffset now, TimeSpan coalesceWindow)
    {
        if (!_cache.TryGetValue<SessionActivityEntry>(sid, out var entry) || entry is null)
        {
            return false;
        }

        // Coalesce: skip if touched recently
        if (now - entry.LastActivityAtUtc < coalesceWindow)
        {
            return false;
        }

        entry.LastActivityAtUtc = now;

        // Re-set preserving the original absolute deadline
        var absoluteDeadline = entry.CreatedAtUtc.Add(GetAbsoluteLifetime());
        _cache.Set(sid, entry, absoluteDeadline);

        return true;
    }

    public void Revoke(string sid, string reason)
    {
        if (_cache.TryGetValue<SessionActivityEntry>(sid, out var entry) && entry is not null)
        {
            entry.RevokedAtUtc = _timeProvider.GetUtcNow();

            // Keep the entry in cache so follow-up validation reads the revoked state
            var absoluteDeadline = entry.CreatedAtUtc.Add(GetAbsoluteLifetime());
            _cache.Set(sid, entry, absoluteDeadline);

            _logger.LogInformation(
                "Session {Sid} revoked (reason: {Reason})",
                sid,
                reason);
        }
    }

    public SessionDeadlines? GetDeadlines(
        string sid,
        DateTimeOffset now,
        TimeSpan absoluteLimit,
        TimeSpan idleLimit)
    {
        if (!_cache.TryGetValue<SessionActivityEntry>(sid, out var entry) || entry is null)
        {
            return null;
        }

        return new SessionDeadlines
        {
            AbsoluteDeadline = entry.CreatedAtUtc.Add(absoluteLimit),
            IdleDeadline = entry.LastActivityAtUtc.Add(idleLimit),
            MfaDeadline = null, // Populated by the UI task from MFA claim
            IsRevoked = entry.RevokedAtUtc.HasValue
        };
    }

    public bool TryContinue(
        string sid,
        DateTimeOffset now,
        TimeSpan absoluteLimit,
        TimeSpan idleLimit,
        bool securityStampValid)
    {
        if (!_cache.TryGetValue<SessionActivityEntry>(sid, out var entry) || entry is null)
        {
            return false;
        }

        if (entry.RevokedAtUtc.HasValue || !securityStampValid)
        {
            return false;
        }

        var idleDeadline = entry.LastActivityAtUtc.Add(idleLimit);
        var absoluteDeadline = entry.CreatedAtUtc.Add(absoluteLimit);

        if (now >= idleDeadline || now >= absoluteDeadline)
        {
            return false;
        }

        // Update last activity only — do NOT change absolute creation,
        // MFA freshness, or admin claims.
        entry.LastActivityAtUtc = now;
        _cache.Set(sid, entry, absoluteDeadline);

        return true;
    }

    public DateTimeOffset GetEffectiveDeadline(
        string sid,
        DateTimeOffset now,
        TimeSpan absoluteLimit,
        TimeSpan idleLimit)
    {
        if (!_cache.TryGetValue<SessionActivityEntry>(sid, out var entry) || entry is null)
        {
            return now;
        }

        var absoluteDeadline = entry.CreatedAtUtc.Add(absoluteLimit);
        var idleDeadline = entry.LastActivityAtUtc.Add(idleLimit);

        // If absolute expires within 60s, no new idle window may open
        if (absoluteDeadline - now < TimeSpan.FromSeconds(60))
        {
            return absoluteDeadline;
        }

        return absoluteDeadline < idleDeadline ? absoluteDeadline : idleDeadline;
    }

    public bool MarkAudited(string sid)
    {
        if (!_cache.TryGetValue<SessionActivityEntry>(sid, out var entry) || entry is null)
        {
            return false;
        }

        if (entry.Audited)
        {
            return true; // Already marked — not an error
        }

        entry.Audited = true;
        var absoluteDeadline = entry.CreatedAtUtc.Add(GetAbsoluteLifetime());
        _cache.Set(sid, entry, absoluteDeadline);
        return true;
    }

    private TimeSpan GetAbsoluteLifetime()
        => _runtimeConfiguration?.Current.SessionAbsoluteLifetime
            ?? RuntimeConfigurationDefaults.DefaultSnapshot.SessionAbsoluteLifetime;

    public SessionActivityEntry? GetEntry(string sid)
    {
        return _cache.TryGetValue<SessionActivityEntry>(sid, out var entry)
            ? entry
            : null;
    }

    public int RevokeAllForUser(Guid userId, string reason)
    {
        if (!_userSessions.TryGetValue(userId, out var sessions))
        {
            return 0;
        }

        var count = 0;
        foreach (var sid in sessions.Keys)
        {
            Revoke(sid, reason);
            count++;
        }

        // Remove the user from the index after revoking all sessions
        _userSessions.TryRemove(userId, out _);

        return count;
    }
}
