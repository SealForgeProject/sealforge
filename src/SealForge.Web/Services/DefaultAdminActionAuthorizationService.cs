using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Web.Auth;

namespace SealForge.Web.Services;

/// <summary>
/// V1 implementation of <see cref="IAdminActionAuthorizationService"/> that reads
/// the current authenticated admin identity and MFA state from the Blazor
/// <see cref="AuthenticationStateProvider"/>.
///
/// Returns <see cref="AdminActionAuthorization.Denied"/> for:
/// - Unauthenticated users (anonymous)
/// - API key authenticated users (they never receive admin claims)
/// - Interactive users without MFA claim
///
/// Returns authorized with the user's ID and MFA state when authenticated
/// interactively with MFA.
/// </summary>
public sealed class DefaultAdminActionAuthorizationService : IAdminActionAuthorizationService
{
    private readonly AuthenticationStateProvider _authStateProvider;
    private readonly MfaReVerificationTicketStore _ticketStore;
    private readonly IRuntimeConfigurationService? _runtimeConfiguration;

    public DefaultAdminActionAuthorizationService(
        AuthenticationStateProvider authStateProvider,
        MfaReVerificationTicketStore ticketStore,
        IRuntimeConfigurationService? runtimeConfiguration = null)
    {
        _authStateProvider = authStateProvider;
        _ticketStore = ticketStore;
        _runtimeConfiguration = runtimeConfiguration;
    }

    public async Task<AdminActionAuthorization> GetCurrentAsync()
    {
        if (_runtimeConfiguration is not null)
        {
            await _runtimeConfiguration.RefreshAsync();
        }

        var authState = await _authStateProvider.GetAuthenticationStateAsync();
        var user = authState.User;

        if (user.Identity == null || !user.Identity.IsAuthenticated)
        {
            return AdminActionAuthorization.Denied;
        }

        // API key authentication must NOT be treated as admin
        var authMethod = user.FindFirst(AuthConstants.AuthMethodClaim)?.Value;
        if (!string.Equals(authMethod, AuthConstants.AuthMethodInteractive, StringComparison.Ordinal))
        {
            return AdminActionAuthorization.Denied;
        }

        var isAdmin = user.HasClaim(
                AuthConstants.AdminRoleClaim,
                AuthConstants.AdminRoleValue)
            && user.IsInRole("InteractiveUser");
        if (!isAdmin)
        {
            return AdminActionAuthorization.Denied;
        }

        var adminUserId = user.FindFirst(AuthConstants.AdminUserIdClaim)?.Value;
        if (!Guid.TryParse(adminUserId, out var parsedAdminUserId))
        {
            return AdminActionAuthorization.Denied;
        }

        // Interactive user must have MFA claim for admin authorization
        var isMfaAuthenticated = user.HasClaim(
            AuthConstants.MfaAuthenticatedClaim,
            AuthConstants.MfaAuthenticatedValue);

        var sessionId = user.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        var isMfaFresh = isMfaAuthenticated
            && _ticketStore.IsFresh(parsedAdminUserId, sessionId);
        var mfaVerifiedAtValue = user.FindFirst(AuthConstants.MfaVerifiedAtClaim)?.Value;
        if (!isMfaFresh &&
            isMfaAuthenticated &&
            DateTimeOffset.TryParse(mfaVerifiedAtValue, out var mfaVerifiedAt))
        {
            var elapsed = DateTimeOffset.UtcNow - mfaVerifiedAt;
            var freshnessWindow = _runtimeConfiguration?.Current.MfaFreshnessWindow
                ?? RuntimeConfigurationDefaults.DefaultSnapshot.MfaFreshnessWindow;
            isMfaFresh = elapsed >= TimeSpan.Zero
                && elapsed <= freshnessWindow;
        }

        return new AdminActionAuthorization
        {
            IsAdmin = true,
            IsMfaAuthenticated = isMfaAuthenticated,
            IsMfaFresh = isMfaFresh,
            AdminUserId = adminUserId,
        };
    }
}
