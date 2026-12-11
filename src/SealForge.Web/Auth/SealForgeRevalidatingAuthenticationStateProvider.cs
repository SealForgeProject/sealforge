using System.Security.Claims;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Interfaces;

namespace SealForge.Web.Auth;

/// <summary>
/// Circuit-aware revalidating authentication state provider that closes
/// the gap between cookie-level session validation (OnValidatePrincipal,
/// HTTP-only) and live Blazor circuits. A stale circuit that outlives
/// a dead session can keep performing admin actions — this provider
/// periodically re-validates the session and flips the circuit to
/// anonymous when the session is no longer valid.
///
/// Revalidation interval: 30 s (template default 30 min is too long
/// for the sealforge threat model — small admin audience, cheap check).
///
/// Each revalidation opens a FRESH DI scope — the circuit's long-lived
/// scoped services (DbContext, etc.) are deliberately bypassed because
/// they may be stale or poisoned.
/// </summary>
public sealed class SealForgeRevalidatingAuthenticationStateProvider
    : RevalidatingServerAuthenticationStateProvider
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger _logger;

    /// <summary>
    /// External signal — set to true when a session-level component detects
    /// that the auth state just flipped to anonymous because of revalidation.
    /// Consumed by the session coordinator to trigger force-load navigation.
    /// </summary>
    public string? LastSessionEndReason { get; private set; }

    public SealForgeRevalidatingAuthenticationStateProvider(
        IServiceScopeFactory scopeFactory,
        ILoggerFactory loggerFactory)
        : base(loggerFactory)
    {
        _scopeFactory = scopeFactory;
        _logger = loggerFactory.CreateLogger<SealForgeRevalidatingAuthenticationStateProvider>();
    }

    /// <summary>
    /// Revalidate every 30 s — max 60 s (one missed tick is not catastrophic,
    /// the per-action guard (§3) closes the ≤30 s window).
    /// </summary>
    protected override TimeSpan RevalidationInterval => TimeSpan.FromSeconds(30);

    /// <summary>
    /// IMPORTANT SEMANTICS: returns TRUE when the session is VALID (no change),
    /// FALSE when INVALID (framework flips the circuit auth state to anonymous).
    /// This is the opposite of the "changed" intuition — the framework contract is
    /// "true = still valid". Verified against
    /// https://github.com/dotnet/aspnetcore/blob/release/10.0/src/Components/Server/src/Circuits/RevalidatingServerAuthenticationStateProvider.cs
    /// (RevalidationLoop: isValid = await ValidateAuthenticationStateAsync(...);
    ///  if (!isValid) → SetAuthenticationStateAsync(anonymous)).
    /// </summary>
    protected override async Task<bool> ValidateAuthenticationStateAsync(
        AuthenticationState authenticationState,
        CancellationToken cancellationToken)
    {
        var user = authenticationState.User;
        if (user.Identity is not { IsAuthenticated: true })
        {
            // Already anonymous — nothing to revalidate.
            return false;
        }

        // Only revalidate interactive sessions (skip API-key circuits).
        var authMethod = user.FindFirst(AuthConstants.AuthMethodClaim)?.Value;
        if (!string.Equals(authMethod, AuthConstants.AuthMethodInteractive, StringComparison.Ordinal))
        {
            // true = VALID — non-interactive sessions are skipped, not invalidated.
            return true;
        }

        var sid = user.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(sid))
        {
            _logger.LogWarning("Revalidation: interactive principal missing sid claim — treating as invalid");
            LastSessionEndReason = "session-invalid";
            return false; // false = INVALID → framework flips to anonymous
        }

        // ── Fresh scope ──────────────────────────────────────────
        await using var scope = _scopeFactory.CreateAsyncScope();
        var scopedProvider = scope.ServiceProvider;

        try
        {
            var now = DateTimeOffset.UtcNow;
            var runtimeConfiguration = scopedProvider.GetService<IRuntimeConfigurationService>();
            var runtime = runtimeConfiguration is null
                ? RuntimeConfigurationDefaults.DefaultSnapshot
                : await runtimeConfiguration.RefreshAsync(cancellationToken);

            // 1. Store validation (fail-closed on entry not found).
            //    TryValidate (NOT TryValidateAndTouch): this is an automatic
            //    background check — it must NOT extend the idle deadline.
            //    Only genuine user activity (HTTP requests / browser events)
            //    may touch the store; otherwise idle timeout never fires.
            //
            //    The entry may be gone after a process restart while the cookie
            //    stays valid (data-protection keys are persisted). Rehydrate it
            //    from the signed claims first — a store miss on its own is a
            //    cache loss, not an expired session.
            var revocationStore = scopedProvider.GetService<ISessionRevocationStore>();
            if (revocationStore is not null &&
                await revocationStore.IsRevokedAsync(sid, cancellationToken))
            {
                _logger.LogInformation("Revalidation: session {Sid} is durably revoked", sid);
                LastSessionEndReason = "session-ended";
                return false;
            }

            var sessionManagement = scopedProvider.GetService<SessionManagementService>();
            sessionManagement?.EnsureStoreEntry(user, now);

            var store = scopedProvider.GetRequiredService<ISessionActivityStore>();
            var storeOutcome = store.TryValidate(
                sid,
                now,
                runtime.SessionAbsoluteLifetime,
                runtime.SessionIdleTimeout,
                securityStampValid: true); // stamp validated separately below

            string? reason = null;
            switch (storeOutcome)
            {
                case SessionValidationOutcome.Valid:
                    break; // Continue to stamp check

                case SessionValidationOutcome.EntryNotFound:
                    _logger.LogWarning("Revalidation: store entry not found for sid {Sid} — fail-closed", sid);
                    reason = "session-expired";
                    break;

                case SessionValidationOutcome.AbsoluteExpired:
                    _logger.LogInformation("Revalidation: absolute lifetime exceeded for sid {Sid}", sid);
                    reason = "session-expired";
                    break;

                case SessionValidationOutcome.IdleExpired:
                    _logger.LogInformation("Revalidation: idle timeout exceeded for sid {Sid}", sid);
                    reason = "session-expired";
                    break;

                case SessionValidationOutcome.Revoked:
                    _logger.LogInformation("Revalidation: session revoked for sid {Sid}", sid);
                    reason = "session-ended";
                    break;

                case SessionValidationOutcome.SecurityStampInvalid:
                    _logger.LogInformation("Revalidation: security stamp invalid for sid {Sid}", sid);
                    reason = "session-ended";
                    break;

                default:
                    reason = "session-invalid";
                    break;
            }

            if (reason is not null)
            {
                LastSessionEndReason = reason;
                return false; // false = INVALID → framework flips to anonymous
            }

            // 2. Security stamp validation against DB (fail-closed)
            var stampValidator = scopedProvider.GetRequiredService<SecurityStampValidator>();
            var stampResult = await stampValidator.ValidateAsync(user);

            if (!stampResult.IsValid)
            {
                // Proactively revoke in the store so sibling circuits see it.
                store.Revoke(sid, "security-stamp-invalid-revalidation");
                _logger.LogInformation(
                    "Revalidation: stamp invalid for sid {Sid} (exists={UserExists}, enabled={UserEnabled})",
                    sid, stampResult.UserExists, stampResult.UserEnabled);
                LastSessionEndReason = stampResult.UserExists && !stampResult.UserEnabled
                    ? "user-disabled"
                    : "session-ended";
                return false; // false = INVALID → framework flips to anonymous
            }

            // true = VALID — no change; the session is still good.
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Fail-closed: any unexpected error during revalidation is treated
            // as session-invalid. A transient DB outage should not leave a
            // zombie circuit running.
            _logger.LogError(ex, "Revalidation failed for sid {Sid} — fail-closed", sid);
            LastSessionEndReason = "session-error";
            return false; // false = INVALID → framework flips to anonymous
        }
    }

    /// <summary>
    /// Called by the session coordinator after it has consumed the reason
    /// and initiated the force-load navigation. Prevents re-triggering on
    /// subsequent revalidation ticks.
    /// </summary>
    public void ClearSessionEndReason()
    {
        LastSessionEndReason = null;
    }

    /// <summary>
    /// Public test seam — exposes the protected validation method.
    /// </summary>
    public Task<bool> TestValidateAsync(
        AuthenticationState state,
        CancellationToken ct = default)
        => ValidateAuthenticationStateAsync(state, ct);
}
