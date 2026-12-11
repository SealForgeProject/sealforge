using System.Globalization;
using System.Security.Claims;
using Microsoft.Extensions.Logging;
using SealForge.Application;
using SealForge.Application.Interfaces;

namespace SealForge.Web.Auth;

/// <summary>
/// The reason a cookie session was rejected by lifecycle validation.
/// </summary>
public enum SessionExpiryReason
{
    None,
    SessionTimeout,
    IdleExpiry
}

/// <summary>
/// Result of validating the lifecycle claims carried by an interactive session cookie.
/// </summary>
public readonly record struct SessionValidationResult(
    bool IsValid,
    SessionExpiryReason ExpiryReason,
    bool ValidationUnavailable = false);

/// <summary>
/// Validates and renews interactive session lifecycle claims.
///
/// The cookie itself is non-persistent, has a fixed absolute expiration, and has
/// sliding expiration disabled. These claims provide the idle timeout while the
/// absolute lifetime remains bounded even when the cookie is renewed.
///
/// V2: Idle validation now uses <see cref="ISessionActivityStore"/> (server-authoritative)
/// when available, falling back to the <c>last_activity_at</c> claim when the store
/// entry is missing (cache restart / eviction).
/// </summary>
public sealed class SessionManagementService
{
    private const string AuditCategory = "SessionManagement";

    private readonly IAuditService _auditService;
    private readonly ISessionActivityStore _sessionStore;
    private readonly ILogger<SessionManagementService> _logger;
    private readonly IRuntimeConfigurationService? _runtimeConfiguration;
    private readonly ISessionRevocationStore? _revocationStore;

    public SessionManagementService(
        IAuditService auditService,
        ISessionActivityStore sessionStore,
        ILogger<SessionManagementService> logger,
        IRuntimeConfigurationService? runtimeConfiguration = null,
        ISessionRevocationStore? revocationStore = null)
    {
        _auditService = auditService;
        _sessionStore = sessionStore;
        _logger = logger;
        _runtimeConfiguration = runtimeConfiguration;
        _revocationStore = revocationStore;
    }

    /// <summary>
    /// Validates the absolute lifetime and idle timeout of an interactive
    /// principal. Uses the server-authoritative store for idle timing when
    /// available, falling back to the claim on cache miss.
    /// Expiry is audited exactly once via the store's <c>audited</c> flag.
    /// </summary>
    public Task<SessionValidationResult> ValidateAsync(
        ClaimsPrincipal? principal,
        CancellationToken cancellationToken = default)
    {
        return ValidateAsync(principal, DateTimeOffset.UtcNow, cancellationToken);
    }

    /// <summary>
    /// Deterministic overload used by tests and by the cookie validation event.
    /// </summary>
    public async Task<SessionValidationResult> ValidateAsync(
        ClaimsPrincipal? principal,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        var runtime = _runtimeConfiguration is null
            ? RuntimeConfigurationDefaults.DefaultSnapshot
            : await _runtimeConfiguration.RefreshAsync(cancellationToken);

        if (principal is null)
        {
            await AuditSessionExpiryOnceAsync(
                null,
                AuditEventTypes.SessionTimeout,
                "SessionPrincipalMissing",
                cancellationToken);
            return new SessionValidationResult(false, SessionExpiryReason.SessionTimeout);
        }

        if (!TryReadTimestamp(principal, AuthConstants.SessionCreatedAtClaim, out var sessionCreatedAt))
        {
            await AuditSessionExpiryOnceAsync(
                principal,
                AuditEventTypes.SessionTimeout,
                "SessionCreatedAtMissingOrInvalid",
                cancellationToken);
            return new SessionValidationResult(false, SessionExpiryReason.SessionTimeout);
        }

        if (sessionCreatedAt > now)
        {
            await AuditSessionExpiryOnceAsync(
                principal,
                AuditEventTypes.SessionTimeout,
                "SessionCreatedAtInFuture",
                cancellationToken);
            return new SessionValidationResult(false, SessionExpiryReason.SessionTimeout);
        }

        if (now - sessionCreatedAt > runtime.SessionAbsoluteLifetime)
        {
            await AuditSessionExpiryOnceAsync(
                principal,
                AuditEventTypes.SessionTimeout,
                "AbsoluteLifetimeExceeded",
                cancellationToken);
            return new SessionValidationResult(false, SessionExpiryReason.SessionTimeout);
        }

        // ── Idle check: prefer store (server-authoritative), fall back to claim ──
        var sidClaim = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        var storeUsed = false;

        if (!string.IsNullOrWhiteSpace(sidClaim))
        {
            if (_revocationStore is not null)
            {
                try
                {
                    if (await _revocationStore.IsRevokedAsync(sidClaim, cancellationToken))
                    {
                        await AuditSessionExpiryOnceAsync(
                            principal,
                            AuditEventTypes.SessionTimeout,
                            "SessionRevoked",
                            cancellationToken);
                        return new SessionValidationResult(false, SessionExpiryReason.SessionTimeout);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch
                {
                    // A durable-revocation lookup failure must not let a cookie
                    // through. Fail closed and let the user sign in again.
                    await AuditSessionExpiryOnceAsync(
                        principal,
                        AuditEventTypes.SessionTimeout,
                        "SessionRevocationCheckFailed",
                        cancellationToken);
                    return new SessionValidationResult(
                        false,
                        SessionExpiryReason.SessionTimeout,
                        ValidationUnavailable: true);
                }
            }

            // A restart with persisted data-protection keys leaves the cookie
            // valid but the in-memory entry gone. Rebuild it from the signed
            // claims so the session keeps its real idle/absolute deadlines
            // instead of being rejected as expired.
            EnsureStoreEntry(principal, now);

            var storeResult = _sessionStore.TryValidateAndTouch(
                sidClaim,
                now,
                runtime.SessionAbsoluteLifetime,
                runtime.SessionIdleTimeout,
                securityStampValid: true); // stamp is validated separately in OnValidatePrincipal

            switch (storeResult)
            {
                case SessionValidationOutcome.AbsoluteExpired:
                    await AuditSessionExpiryOnceAsync(
                        principal,
                        AuditEventTypes.SessionTimeout,
                        "StoreAbsoluteLifetimeExceeded",
                        cancellationToken);
                    return new SessionValidationResult(false, SessionExpiryReason.SessionTimeout);

                case SessionValidationOutcome.IdleExpired:
                    await AuditSessionExpiryOnceAsync(
                        principal,
                        AuditEventTypes.IdleExpiry,
                        "StoreIdleTimeoutExceeded",
                        cancellationToken);
                    return new SessionValidationResult(false, SessionExpiryReason.IdleExpiry);

                case SessionValidationOutcome.Revoked:
                    await AuditSessionExpiryOnceAsync(
                        principal,
                        AuditEventTypes.SessionTimeout,
                        "SessionRevoked",
                        cancellationToken);
                    return new SessionValidationResult(false, SessionExpiryReason.SessionTimeout);

                case SessionValidationOutcome.Valid:
                    storeUsed = true;
                    break;

                // EntryNotFound: fall through to claim-based check below
            }
        }

        if (!storeUsed)
        {
            // ── Claim-based idle fallback ─────────────────────────────
            if (!TryReadTimestamp(principal, AuthConstants.LastActivityAtClaim, out var lastActivityAt))
            {
                await AuditSessionExpiryOnceAsync(
                    principal,
                    AuditEventTypes.IdleExpiry,
                    "LastActivityAtMissingOrInvalid",
                    cancellationToken);
                return new SessionValidationResult(false, SessionExpiryReason.IdleExpiry);
            }

            if (lastActivityAt > now)
            {
                await AuditSessionExpiryOnceAsync(
                    principal,
                    AuditEventTypes.IdleExpiry,
                    "LastActivityAtInFuture",
                    cancellationToken);
                return new SessionValidationResult(false, SessionExpiryReason.IdleExpiry);
            }

            if (now - lastActivityAt > runtime.SessionIdleTimeout)
            {
                await AuditSessionExpiryOnceAsync(
                    principal,
                    AuditEventTypes.IdleExpiry,
                    "IdleTimeoutExceeded",
                    cancellationToken);
                return new SessionValidationResult(false, SessionExpiryReason.IdleExpiry);
            }
        }

        return new SessionValidationResult(true, SessionExpiryReason.None);
    }

    /// <summary>
    /// Replaces all existing last-activity claims with the current UTC timestamp.
    /// The cookie validation event sets <c>ShouldRenew</c> after this mutation,
    /// so the refreshed claim is persisted without enabling sliding expiration.
    /// </summary>
    public static bool RefreshLastActivityClaim(ClaimsPrincipal? principal, DateTimeOffset now)
    {
        if (principal?.Identity is not ClaimsIdentity identity)
        {
            return false;
        }

        foreach (var claim in identity.FindAll(AuthConstants.LastActivityAtClaim).ToList())
        {
            identity.RemoveClaim(claim);
        }

        identity.AddClaim(new Claim(
            AuthConstants.LastActivityAtClaim,
            now.ToString("O", CultureInfo.InvariantCulture)));
        return true;
    }

    /// <summary>
    /// Registers a new session in the activity store after successful sign-in.
    /// Called from the sign-in endpoint.
    /// </summary>
    public void RegisterSession(ClaimsPrincipal principal, DateTimeOffset? now = null)
    {
        var sid = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(sid)) return;

        var userId = TryGetActorUserId(principal);
        if (!userId.HasValue) return;

        if (TryReadTimestamp(principal, AuthConstants.SessionCreatedAtClaim, out var createdAt))
        {
            // Re-registration (login, MFA re-verification) must not rewind the
            // idle clock to the session creation time; doing so expired any
            // session older than the idle timeout the moment MFA was re-entered.
            _sessionStore.Register(sid, userId.Value, createdAt, now ?? DateTimeOffset.UtcNow);
        }
    }

    /// <summary>
    /// Rebuilds the server-side activity entry from the signed cookie claims
    /// when the in-memory store lost it (process restart, cache eviction).
    ///
    /// A store miss must not open a fresh idle window: that would resurrect a
    /// signed-out or idle-expired cookie after a restart. The rebuilt entry uses
    /// the signed <c>last_activity_at</c> claim, so the original deadline still
    /// applies. If the claim is missing or in the future, no entry is created
    /// and validation fails closed. Global revocations additionally rotate the
    /// security stamp, which invalidates the cookie itself.
    /// </summary>
    public bool EnsureStoreEntry(ClaimsPrincipal principal, DateTimeOffset now)
    {
        var sid = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(sid)) return false;

        if (_sessionStore.GetEntry(sid) is not null) return true;

        var userId = TryGetActorUserId(principal);
        if (!userId.HasValue) return false;

        if (!TryReadTimestamp(principal, AuthConstants.SessionCreatedAtClaim, out var createdAt))
            return false;
        if (!TryReadTimestamp(principal, AuthConstants.LastActivityAtClaim, out var lastActivityAt))
            return false;

        if (createdAt > now || lastActivityAt > now) return false;

        _sessionStore.Register(sid, userId.Value, createdAt, lastActivityAt);
        _logger.LogInformation(
            "Session {Sid} rehydrated after a store miss; idle deadline keeps signed last activity {LastActivityAt:O}",
            sid,
            lastActivityAt);
        return true;
    }

    /// <summary>
    /// Returns deadline information for the header chip UI (future task).
    /// </summary>
    public SessionDeadlines? GetDeadlines(ClaimsPrincipal principal, DateTimeOffset now)
    {
        var sid = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(sid)) return null;

        var runtime = _runtimeConfiguration?.Current ?? RuntimeConfigurationDefaults.DefaultSnapshot;

        // Survive a process restart: rebuild the entry before reporting deadlines,
        // otherwise the header widget hides itself (GetDeadlines returned null).
        EnsureStoreEntry(principal, now);

        return _sessionStore.GetDeadlines(
            sid,
            now,
            runtime.SessionAbsoluteLifetime,
            runtime.SessionIdleTimeout);
    }

    /// <summary>
    /// Server-side Continue-session decision. The future UI's Continue button
    /// calls this. Accepted only if now &lt; idleDeadline AND now &lt; absoluteDeadline
    /// AND not revoked AND security stamp valid.
    /// Must NOT change absolute creation, MFA freshness, or admin claims.
    /// </summary>
    public bool TryContinue(ClaimsPrincipal principal, DateTimeOffset now, bool securityStampValid)
    {
        var sid = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(sid)) return false;

        var runtime = _runtimeConfiguration?.Current ?? RuntimeConfigurationDefaults.DefaultSnapshot;

        EnsureStoreEntry(principal, now);

        return _sessionStore.TryContinue(
            sid,
            now,
            runtime.SessionAbsoluteLifetime,
            runtime.SessionIdleTimeout,
            securityStampValid);
    }

    /// <summary>
    /// Returns the effective deadline = min(absolute, idle).
    /// If absolute expires within 60s, no new idle window may open.
    /// </summary>
    public DateTimeOffset GetEffectiveDeadline(ClaimsPrincipal principal, DateTimeOffset now)
    {
        var sid = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(sid)) return now;

        var runtime = _runtimeConfiguration?.Current ?? RuntimeConfigurationDefaults.DefaultSnapshot;

        EnsureStoreEntry(principal, now);

        return _sessionStore.GetEffectiveDeadline(
            sid,
            now,
            runtime.SessionAbsoluteLifetime,
            runtime.SessionIdleTimeout);
    }

    private async Task AuditSessionExpiryOnceAsync(
        ClaimsPrincipal? principal,
        string eventType,
        string reason,
        CancellationToken cancellationToken)
    {
        // Deduplicate via the store's audited flag (3 tabs must not produce 3 audit rows)
        var sid = principal?.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (!string.IsNullOrWhiteSpace(sid))
        {
            if (!_sessionStore.MarkAudited(sid))
            {
                return; // Already audited or entry gone — skip duplicate
            }
        }

        var actorUserId = TryGetActorUserId(principal);
        var actorType = actorUserId.HasValue
            ? AuditActorTypes.User
            : AuditActorTypes.Anonymous;

        try
        {
            await _auditService.RecordAuditAsync(
                new AuditRecord(
                    AuditCategory,
                    eventType,
                    AuditOutcomes.Denied,
                    actorType,
                    ActorUserId: actorUserId,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["Reason"] = reason
                    }),
                cancellationToken);
        }
        catch (Exception ex)
        {
            // Session validation must fail closed even if the audit store is
            // temporarily unavailable; do not turn an expired cookie into 500.
            _logger.LogError(
                ex,
                "Failed to persist session expiry audit event {EventType} ({Reason})",
                eventType,
                reason);
        }
    }

    private static Guid? TryGetActorUserId(ClaimsPrincipal? principal)
    {
        var rawUserId = principal?.FindFirst(AuthConstants.AdminUserIdClaim)?.Value
            ?? principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        return Guid.TryParse(rawUserId, out var userId)
            ? userId
            : null;
    }

    private static bool TryReadTimestamp(
        ClaimsPrincipal principal,
        string claimType,
        out DateTimeOffset timestamp)
    {
        timestamp = default;
        var rawValue = principal.FindFirst(claimType)?.Value;
        return !string.IsNullOrWhiteSpace(rawValue)
            && DateTimeOffset.TryParse(
                rawValue,
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind,
                out timestamp);
    }
}
