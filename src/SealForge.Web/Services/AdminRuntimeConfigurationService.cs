using SealForge.Application;
using SealForge.Application.Interfaces;

namespace SealForge.Web.Services;

/// <summary>
/// Web mutation boundary for runtime settings. Infrastructure cannot reference
/// the Web session guard, so every UI save goes through this service.
/// </summary>
public sealed class AdminRuntimeConfigurationService(
    IRuntimeConfigurationService runtimeConfiguration,
    ISessionAuthorizationGuard sessionGuard,
    IAdminActionAuthorizationService adminAuthorization)
{
    public RuntimeConfigurationSnapshot Current => runtimeConfiguration.Current;

    public Task<RuntimeConfigurationSnapshot> RefreshAsync(CancellationToken cancellationToken = default) =>
        runtimeConfiguration.RefreshAsync(cancellationToken);

    public async Task<RuntimeConfigurationChange> SetValueAsync(
        string key,
        string value,
        CancellationToken cancellationToken = default)
    {
        var guard = await sessionGuard.AuthorizeAsync(
            "RuntimeConfiguration",
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        var authorization = await adminAuthorization.GetCurrentAsync();
        if (!guard.IsAuthorized ||
            !authorization.IsAdmin ||
            !authorization.IsMfaAuthenticated ||
            !authorization.IsMfaFresh ||
            !Guid.TryParse(authorization.AdminUserId, out _))
        {
            throw new InvalidOperationException(
                "A fresh MFA-authenticated administrator session is required.");
        }

        return await runtimeConfiguration.SetValueAsync(key, value, cancellationToken);
    }

    public async Task<RuntimeConfigurationBatchSaveResult> SaveAsync(
        IReadOnlyList<RuntimeConfigurationValueEdit> edits,
        CancellationToken cancellationToken = default)
    {
        var guard = await sessionGuard.AuthorizeAsync(
            "RuntimeConfiguration",
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        var authorization = await adminAuthorization.GetCurrentAsync();
        if (!guard.IsAuthorized ||
            !authorization.IsAdmin ||
            !authorization.IsMfaAuthenticated ||
            !authorization.IsMfaFresh ||
            !Guid.TryParse(authorization.AdminUserId, out var actorUserId))
        {
            throw new InvalidOperationException(
                "A fresh MFA-authenticated administrator session is required.");
        }

        return await runtimeConfiguration.SetValuesAsync(edits, actorUserId, cancellationToken);
    }
}
