namespace SealForge.Application.Interfaces;

/// <summary>
/// Result model for admin action authorization check.
/// In V1, the default implementation returns not-authorized until real MFA
/// authentication is wired. Provides the admin identity for audit logging.
/// </summary>
public class AdminActionAuthorization
{
    public bool IsAdmin { get; init; }
    public bool IsMfaAuthenticated { get; init; }
    public bool IsMfaFresh { get; init; }
    public string? AdminUserId { get; init; }

    public static AdminActionAuthorization Denied { get; } = new()
    {
        IsAdmin = false,
        IsMfaAuthenticated = false,
        IsMfaFresh = false,
        AdminUserId = null
    };
}

/// <summary>
/// Service that provides the current admin session authorization state,
/// sourced from an external authentication/authorization context (e.g. cookie,
/// token, or header). The default V1 implementation returns denied.
/// </summary>
public interface IAdminActionAuthorizationService
{
    /// <summary>
    /// Returns the current admin authorization state. A token re-enable action
    /// requires both IsAdmin and IsMfaAuthenticated to be true.
    /// </summary>
    Task<AdminActionAuthorization> GetCurrentAsync();
}
