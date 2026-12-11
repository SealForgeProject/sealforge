using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;

namespace SealForge.Web.Services;

/// <summary>
/// Live per-action session guard implementation.
///
/// Consumed at the first line of every mutating / high-risk service method.
/// Validates the session against the store, database security stamp, admin
/// policy, and MFA freshness — closing the ≤30 s revalidation window.
/// </summary>
public sealed class SessionAuthorizationGuard : ISessionAuthorizationGuard
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly MfaReVerificationTicketStore _ticketStore;
    private readonly AuthenticationStateProvider _authStateProvider;
    private readonly ILogger<SessionAuthorizationGuard> _logger;

    public SessionAuthorizationGuard(
        IServiceScopeFactory scopeFactory,
        MfaReVerificationTicketStore ticketStore,
        AuthenticationStateProvider authStateProvider,
        ILogger<SessionAuthorizationGuard> logger)
    {
        _scopeFactory = scopeFactory;
        _ticketStore = ticketStore;
        _authStateProvider = authStateProvider;
        _logger = logger;
    }

    /// <summary>
    /// Convenience overload that reads the principal from the scoped
    /// AuthenticationStateProvider.
    /// </summary>
    public async Task<SessionGuardResult> AuthorizeAsync(
        string category,
        bool requireAdmin = true,
        bool requireMfaFresh = true,
        CancellationToken cancellationToken = default)
    {
        var authState = await _authStateProvider.GetAuthenticationStateAsync();
        return await AuthorizeAsync(authState.User, category, requireAdmin, requireMfaFresh, cancellationToken);
    }

    public async Task<SessionGuardResult> AuthorizeAsync(
        ClaimsPrincipal principal,
        string category,
        bool requireAdmin = true,
        bool requireMfaFresh = true,
        CancellationToken cancellationToken = default)
    {
        if (principal.Identity is not { IsAuthenticated: true })
        {
            return Denied("Not authenticated.");
        }

        var authMethod = principal.FindFirst(AuthConstants.AuthMethodClaim)?.Value;
        if (!string.Equals(authMethod, AuthConstants.AuthMethodInteractive, StringComparison.Ordinal))
        {
            return Denied("API key sessions are not authorized for this action.");
        }

        if (requireAdmin)
        {
            var isAdmin = principal.HasClaim(
                    AuthConstants.AdminRoleClaim,
                    AuthConstants.AdminRoleValue)
                && principal.IsInRole("InteractiveUser");
            if (!isAdmin)
            {
                return Denied("Administrator role is required.");
            }

            var isMfaAuthenticated = principal.HasClaim(
                AuthConstants.MfaAuthenticatedClaim,
                AuthConstants.MfaAuthenticatedValue);
            if (!isMfaAuthenticated)
            {
                return Denied("MFA-authenticated session is required.");
            }
        }

        var sid = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(sid))
        {
            _logger.LogWarning("Guard: missing sid claim for category {Category}", category);
            return Denied("Session identifier is missing — sign in again.");
        }

        var userIdStr = principal.FindFirst(AuthConstants.AdminUserIdClaim)?.Value;
        if (!Guid.TryParse(userIdStr, out var adminUserId))
        {
            return Denied("User identifier is invalid.");
        }

        var now = DateTimeOffset.UtcNow;

        // ── Fresh scope for DB access ────────────────────────────
        await using var scope = _scopeFactory.CreateAsyncScope();
        var scopedProvider = scope.ServiceProvider;

        try
        {
            var runtimeConfiguration = scopedProvider.GetService<IRuntimeConfigurationService>();
            var runtime = runtimeConfiguration is null
                ? RuntimeConfigurationDefaults.DefaultSnapshot
                : await runtimeConfiguration.RefreshAsync(cancellationToken);

            var revocationStore = scopedProvider.GetService<ISessionRevocationStore>();
            if (revocationStore is not null &&
                await revocationStore.IsRevokedAsync(sid, cancellationToken))
            {
                return Denied("Session was revoked — sign in again.");
            }

            // 1. Store validation (fail-closed)
            //    Rehydrate from the signed claims first: after a restart with
            //    persisted data-protection keys the cookie is valid but the
            //    in-memory entry is gone, and a miss is not an expiry.
            scopedProvider.GetService<SessionManagementService>()?.EnsureStoreEntry(principal, now);

            var store = scopedProvider.GetRequiredService<ISessionActivityStore>();
            var storeOutcome = store.TryValidateAndTouch(
                sid,
                now,
                runtime.SessionAbsoluteLifetime,
                runtime.SessionIdleTimeout,
                securityStampValid: true); // stamp validated separately below

            switch (storeOutcome)
            {
                case SessionValidationOutcome.Valid:
                    break;

                case SessionValidationOutcome.EntryNotFound:
                    return Denied("Session entry not found — sign in again.");

                case SessionValidationOutcome.AbsoluteExpired:
                    return Denied("Session has expired — sign in again.");

                case SessionValidationOutcome.IdleExpired:
                    return Denied("Session idle timeout exceeded — sign in again.");

                case SessionValidationOutcome.Revoked:
                    return Denied("Session was revoked — sign in again.");

                case SessionValidationOutcome.SecurityStampInvalid:
                    return Denied("Session security stamp is invalid — sign in again.");

                default:
                    return Denied("Session validation failed.");
            }

            // 2. Security stamp against DB
            var db = scopedProvider.GetRequiredService<SealForgeDbContext>();
            var user = await db.Users.AsNoTracking()
                .FirstOrDefaultAsync(u => u.Id == adminUserId, cancellationToken);

            if (user is null)
            {
                return Denied("User account not found.");
            }

            if (!user.Enabled)
            {
                return Denied("User account is disabled.");
            }

            var claimStamp = principal.FindFirst(AuthConstants.SecurityStampClaim)?.Value;
            if (string.IsNullOrEmpty(claimStamp) || claimStamp != user.SecurityStamp)
            {
                // Revoke so sibling circuits see it immediately
                store.Revoke(sid, "security-stamp-invalid-guard");
                return Denied("Session security stamp mismatch — sign in again.");
            }

            // 3. MFA freshness (for high-risk actions)
            if (requireMfaFresh)
            {
                var isMfaFresh = _ticketStore.IsFresh(adminUserId, sid);

                if (!isMfaFresh)
                {
                    // Fall back to claim-based freshness check
                    var mfaVerifiedAtValue = principal.FindFirst(
                        AuthConstants.MfaVerifiedAtClaim)?.Value;
                    if (DateTimeOffset.TryParse(mfaVerifiedAtValue, out var mfaVerifiedAt))
                    {
                        var elapsed = now - mfaVerifiedAt;
                        isMfaFresh = elapsed >= TimeSpan.Zero
                            && elapsed <= runtime.MfaFreshnessWindow;
                    }
                }

                if (!isMfaFresh)
                {
                    return Denied("MFA re-verification is required for this action.");
                }
            }

            return new SessionGuardResult(true, null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Guard: validation failed for category {Category} — fail-closed", category);
            return Denied("Session validation failed — try again or sign in.");
        }
    }

    private static SessionGuardResult Denied(string reason) =>
        new(false, reason);
}
