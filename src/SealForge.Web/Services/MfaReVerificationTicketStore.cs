using System.Security.Claims;
using Microsoft.Extensions.Caching.Memory;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Web.Auth;

namespace SealForge.Web.Services;

/// <summary>
/// Keeps a server-side, circuit-independent record of an accepted MFA step-up
/// until the normal high-risk freshness window expires. This bridges the HTTP
/// cookie refresh performed by the re-verification endpoint and the existing
/// Blazor Server circuit that triggered it.
/// </summary>
public sealed class MfaReVerificationTicketStore
{
    private readonly IMemoryCache _cache;
    private readonly TimeProvider _timeProvider;
    private readonly IRuntimeConfigurationService? _runtimeConfiguration;

    public MfaReVerificationTicketStore(
        IMemoryCache cache,
        TimeProvider timeProvider,
        IRuntimeConfigurationService? runtimeConfiguration = null)
    {
        _cache = cache;
        _timeProvider = timeProvider;
        _runtimeConfiguration = runtimeConfiguration;
    }

    public void MarkVerified(ClaimsPrincipal principal, DateTimeOffset verifiedAt)
    {
        if (!TryGetTicketKey(principal, out var key))
        {
            return;
        }

        if (!principal.HasClaim(
                AuthConstants.AuthMethodClaim,
                AuthConstants.AuthMethodInteractive) ||
            !principal.HasClaim(
                AuthConstants.MfaAuthenticatedClaim,
                AuthConstants.MfaAuthenticatedValue))
        {
            _cache.Remove(key);
            return;
        }

        var elapsed = _timeProvider.GetUtcNow() - verifiedAt;
        if (elapsed < TimeSpan.Zero || elapsed >= GetFreshnessWindow())
        {
            _cache.Remove(key);
            return;
        }

        _cache.Set(
            key,
            verifiedAt,
            GetFreshnessWindow() - elapsed);
    }

    public bool IsFresh(Guid userId, string? sessionId)
    {
        if (userId == Guid.Empty || string.IsNullOrWhiteSpace(sessionId))
        {
            return false;
        }

        var key = new TicketKey(userId, sessionId);
        if (!_cache.TryGetValue<DateTimeOffset>(key, out var verifiedAt))
        {
            return false;
        }

        var elapsed = _timeProvider.GetUtcNow() - verifiedAt;
        if (elapsed < TimeSpan.Zero || elapsed > GetFreshnessWindow())
        {
            _cache.Remove(key);
            return false;
        }

        return true;
    }

    /// <summary>
    /// Returns the <c>verifiedAt</c> timestamp stored in the cache for the given
    /// user and session, if the ticket is still fresh. Returns <c>false</c> when
    /// no ticket exists, the ticket has expired, or the timestamp is in the future.
    /// </summary>
    public bool TryGetVerifiedAt(Guid userId, string? sessionId, out DateTimeOffset verifiedAt)
    {
        verifiedAt = default;
        if (userId == Guid.Empty || string.IsNullOrWhiteSpace(sessionId))
            return false;

        var key = new TicketKey(userId, sessionId);
        if (!_cache.TryGetValue<DateTimeOffset>(key, out verifiedAt))
            return false;

        var elapsed = _timeProvider.GetUtcNow() - verifiedAt;
        if (elapsed < TimeSpan.Zero || elapsed > GetFreshnessWindow())
        {
            _cache.Remove(key);
            verifiedAt = default;
            return false;
        }

        return true;
    }

    public void Remove(ClaimsPrincipal principal)
    {
        if (TryGetTicketKey(principal, out var key))
        {
            _cache.Remove(key);
        }
    }

    private TimeSpan GetFreshnessWindow()
        => _runtimeConfiguration?.Current.MfaFreshnessWindow
            ?? RuntimeConfigurationDefaults.DefaultSnapshot.MfaFreshnessWindow;

    private static bool TryGetTicketKey(ClaimsPrincipal? principal, out TicketKey key)
    {
        key = default;
        if (principal?.Identity?.IsAuthenticated != true ||
            !Guid.TryParse(
                principal.FindFirst(AuthConstants.AdminUserIdClaim)?.Value,
                out var userId) ||
            userId == Guid.Empty)
        {
            return false;
        }

        var sessionId = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(sessionId))
        {
            return false;
        }

        key = new TicketKey(userId, sessionId);
        return true;
    }

    private readonly record struct TicketKey(Guid UserId, string SessionId);
}
