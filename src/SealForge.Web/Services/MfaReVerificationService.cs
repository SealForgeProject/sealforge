using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;

namespace SealForge.Web.Services;

public enum MfaReVerificationOutcome
{
    Accepted,
    InvalidCode,
    CredentialUnavailable,
    RateLimited,
    SessionUnavailable
}

/// <summary>Client-side response returned by the browser MFA helper.</summary>
public sealed record MfaReVerificationClientResult(
    bool Success,
    bool Terminated,
    int Attempt,
    int AttemptsRemaining,
    string Message);

/// <summary>
/// Result of one TOTP re-verification attempt. No code or secret material is
/// retained in this result.
/// </summary>
public sealed record MfaReVerificationResult(
    MfaReVerificationOutcome Outcome,
    int AttemptCount = 0,
    int AttemptsRemaining = MfaReVerificationService.MaxAttempts,
    TimeSpan? RemainingBlockTime = null,
    DateTimeOffset? VerifiedAt = null)
{
    public bool IsAccepted => Outcome == MfaReVerificationOutcome.Accepted;

    public bool ShouldTerminateSession => Outcome == MfaReVerificationOutcome.RateLimited;
}

/// <summary>
/// Performs a session-wide MFA step-up verification for high-risk interactive
/// actions. TOTP verification is delegated to the central verifier, while the
/// signed cookie refresh is performed by the HTTP endpoint after acceptance.
/// </summary>
public sealed class MfaReVerificationService
{
    public const int MaxAttempts = 3;

    private readonly SealForgeDbContext _db;
    private readonly ITotpVerificationService _totpVerificationService;
    private readonly IAdminMfaStepUpRateLimiter _rateLimiter;
    private readonly IAuditService _auditService;
    private readonly TimeProvider _timeProvider;

    public MfaReVerificationService(
        SealForgeDbContext db,
        ITotpVerificationService totpVerificationService,
        IAdminMfaStepUpRateLimiter rateLimiter,
        IAuditService auditService,
        TimeProvider? timeProvider = null)
    {
        _db = db;
        _totpVerificationService = totpVerificationService;
        _rateLimiter = rateLimiter;
        _auditService = auditService;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Verifies the current interactive user's TOTP code. The actor and session
    /// identifiers are read from signed authentication claims; the MFA state
    /// claim is cross-checked against the actor in the database.
    /// </summary>
    public async Task<MfaReVerificationResult> VerifyAsync(
        ClaimsPrincipal? principal,
        string? totpCode,
        CancellationToken cancellationToken = default)
    {
        if (!TryGetUserId(principal, out var userId) ||
            !TryGetSessionId(principal, out var sessionId))
        {
            return new MfaReVerificationResult(
                MfaReVerificationOutcome.SessionUnavailable,
                AttemptsRemaining: MaxAttempts);
        }

        var currentLimit = _rateLimiter.GetStatus(userId, sessionId);
        if (currentLimit.IsBlocked)
        {
            await RecordAuditAsync(
                userId,
                AuditEventTypes.MfaReVerificationLockout,
                AuditOutcomes.RateLimited,
                "RateLimited",
                currentLimit.FailureCount,
                cancellationToken);

            return new MfaReVerificationResult(
                MfaReVerificationOutcome.RateLimited,
                AttemptsRemaining: 0,
                RemainingBlockTime: currentLimit.RemainingBlockTime);
        }

        var mfaStateId = TryGetMfaStateId(principal);
        var mfaStateQuery = _db.MfaStates
            .AsNoTracking()
            .Where(state =>
                state.UserId == userId &&
                state.Enrolled &&
                !state.ResetRequired);

        if (mfaStateId.HasValue)
        {
            mfaStateQuery = mfaStateQuery.Where(state => state.Id == mfaStateId.Value);
        }

        var resolvedMfaStateId = await mfaStateQuery
            .Select(state => (Guid?)state.Id)
            .SingleOrDefaultAsync(cancellationToken);

        var verification = resolvedMfaStateId.HasValue
            ? await _totpVerificationService.VerifyAndConsumeAsync(
                resolvedMfaStateId.Value,
                totpCode ?? string.Empty,
                cancellationToken)
            : new TotpVerificationResult(TotpVerificationOutcome.CredentialUnavailable, null);

        if (verification.Outcome == TotpVerificationOutcome.Accepted)
        {
            _rateLimiter.Reset(userId, sessionId);
            var verifiedAt = _timeProvider.GetUtcNow();

            await RecordAuditAsync(
                userId,
                AuditEventTypes.MfaReVerificationSucceeded,
                AuditOutcomes.Success,
                "Accepted",
                0,
                cancellationToken);

            return new MfaReVerificationResult(
                MfaReVerificationOutcome.Accepted,
                VerifiedAt: verifiedAt);
        }

        var failureState = _rateLimiter.RegisterFailure(userId, sessionId);
        var failureOutcome = verification.Outcome == TotpVerificationOutcome.CredentialUnavailable
            ? MfaReVerificationOutcome.CredentialUnavailable
            : MfaReVerificationOutcome.InvalidCode;
        var attemptsRemaining = Math.Max(0, MaxAttempts - failureState.FailureCount);

        await RecordAuditAsync(
            userId,
            AuditEventTypes.MfaReVerificationFailed,
            AuditOutcomes.Denied,
            verification.Outcome.ToString(),
            failureState.FailureCount,
            cancellationToken);

        if (failureState.IsBlocked)
        {
            await RecordAuditAsync(
                userId,
                AuditEventTypes.MfaReVerificationLockout,
                AuditOutcomes.RateLimited,
                verification.Outcome.ToString(),
                failureState.FailureCount,
                cancellationToken);

            return new MfaReVerificationResult(
                MfaReVerificationOutcome.RateLimited,
                failureState.FailureCount,
                AttemptsRemaining: 0,
                RemainingBlockTime: failureState.RemainingBlockTime);
        }

        return new MfaReVerificationResult(
            failureOutcome,
            failureState.FailureCount,
            attemptsRemaining);
    }

    /// <summary>
    /// Creates a new principal with a current MFA verification timestamp while
    /// preserving every other authentication claim and identity property.
    /// </summary>
    public static ClaimsPrincipal RefreshMfaFreshnessClaim(
        ClaimsPrincipal principal,
        DateTimeOffset verifiedAt)
    {
        ArgumentNullException.ThrowIfNull(principal);

        var refreshedPrincipal = new ClaimsPrincipal();
        ClaimsIdentity? authenticatedIdentity = null;

        foreach (var identity in principal.Identities)
        {
            var claims = identity.Claims
                .Where(claim => claim.Type != AuthConstants.MfaVerifiedAtClaim)
                .ToList();
            var refreshedIdentity = new ClaimsIdentity(
                claims,
                identity.AuthenticationType,
                identity.NameClaimType,
                identity.RoleClaimType);
            refreshedPrincipal.AddIdentity(refreshedIdentity);

            if (authenticatedIdentity is null && identity.IsAuthenticated)
            {
                authenticatedIdentity = refreshedIdentity;
            }
        }

        authenticatedIdentity ??= refreshedPrincipal.Identities.FirstOrDefault();
        authenticatedIdentity?.AddClaim(new Claim(
            AuthConstants.MfaVerifiedAtClaim,
            verifiedAt.ToString("O", CultureInfo.InvariantCulture)));

        return refreshedPrincipal;
    }

    /// <summary>
    /// Re-issues cookie properties without moving the original absolute session
    /// deadline forward.
    /// </summary>
    public static AuthenticationProperties CreateSessionProperties(
        ClaimsPrincipal principal,
        TimeSpan? absoluteLifetime = null)
    {
        DateTimeOffset? sessionCreatedAt = null;
        var rawSessionCreatedAt = principal.FindFirst(AuthConstants.SessionCreatedAtClaim)?.Value;
        if (DateTimeOffset.TryParse(
                rawSessionCreatedAt,
                CultureInfo.InvariantCulture,
                DateTimeStyles.RoundtripKind,
                out var parsedSessionCreatedAt))
        {
            sessionCreatedAt = parsedSessionCreatedAt;
        }

        return InteractiveLoginService.CreateSessionProperties(sessionCreatedAt, absoluteLifetime);
    }

    private Task RecordAuditAsync(
        Guid userId,
        string eventType,
        string outcome,
        string reason,
        int failureCount,
        CancellationToken cancellationToken)
        => _auditService.RecordAuditAsync(new AuditRecord(
            "MfaReVerification",
            eventType,
            outcome,
            AuditActorTypes.AdminUser,
            ActorUserId: userId,
            Metadata: new Dictionary<string, object?>
            {
                ["Reason"] = reason,
                ["FailureCount"] = failureCount
            }),
            cancellationToken);

    private static bool TryGetUserId(ClaimsPrincipal? principal, out Guid userId)
    {
        var rawUserId = principal?.FindFirst(AuthConstants.AdminUserIdClaim)?.Value
            ?? principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        return Guid.TryParse(rawUserId, out userId) && userId != Guid.Empty;
    }

    private static bool TryGetSessionId(ClaimsPrincipal? principal, out string sessionId)
    {
        sessionId = principal?.FindFirst(AuthConstants.SessionIdClaim)?.Value ?? string.Empty;
        return !string.IsNullOrWhiteSpace(sessionId);
    }

    private static Guid? TryGetMfaStateId(ClaimsPrincipal? principal)
    {
        var rawMfaStateId = principal?.FindFirst(AuthConstants.MfaStateIdClaim)?.Value;
        return Guid.TryParse(rawMfaStateId, out var mfaStateId) && mfaStateId != Guid.Empty
            ? mfaStateId
            : null;
    }
}
