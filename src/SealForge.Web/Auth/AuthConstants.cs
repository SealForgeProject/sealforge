using SealForge.Application;

namespace SealForge.Web.Auth;

/// <summary>
/// Authentication scheme and policy constants for SealForge V1.
/// </summary>
public static class AuthConstants
{
    /// <summary>Scheme name for API key authentication.</summary>
    public const string ApiKeyScheme = "ApiKey";

    /// <summary>Scheme name for interactive cookie authentication.</summary>
    public const string InteractiveScheme = "InteractiveCookie";

    /// <summary>Policy name for API client access (non-admin endpoints only).</summary>
    public const string ApiClientPolicy = "ApiClient";

    /// <summary>
    /// Policy name for interactive authenticated user access (MFA-authenticated,
    /// admin not required).
    /// </summary>
    public const string InteractiveUserPolicy = "InteractiveUser";

    /// <summary>
    /// Policy name for interactive admin access. Requires an MFA-authenticated
    /// interactive session with admin privileges.
    /// </summary>
    public const string InteractiveAdminPolicy = "InteractiveAdmin";

    /// <summary>Claim type for the admin user ID.</summary>
    public const string AdminUserIdClaim = "sealforge:admin_user_id";

    /// <summary>Claim type for MFA authentication status.</summary>
    public const string MfaAuthenticatedClaim = "sealforge:mfa_authenticated";

    /// <summary>Claim value indicating MFA is authenticated.</summary>
    public const string MfaAuthenticatedValue = "true";

    /// <summary>Claim type for the MFA state identifier used by step-up verification.</summary>
    public const string MfaStateIdClaim = "sealforge:mfa_state_id";

    /// <summary>Claim type for the last MFA verification timestamp (ISO 8601 UTC).</summary>
    public const string MfaVerifiedAtClaim = "sealforge:mfa_verified_at";

    /// <summary>Claim type for the user display name.</summary>
    public const string DisplayNameClaim = "sealforge:display_name";

    /// <summary>Claim type indicating the authentication method (apikey or interactive).</summary>
    public const string AuthMethodClaim = "sealforge:auth_method";

    /// <summary>Claim type for the selected authentication realm ID.</summary>
    public const string RealmIdClaim = "sealforge:realm_id";

    /// <summary>Compatibility alias for the selected authentication realm ID claim.</summary>
    public const string AuthRealmIdClaim = RealmIdClaim;

    /// <summary>Claim type for the selected authentication realm name.</summary>
    public const string RealmNameClaim = "sealforge:realm_name";

    /// <summary>Compatibility alias for the selected authentication realm name claim.</summary>
    public const string AuthRealmNameClaim = RealmNameClaim;

    /// <summary>Claim value for API key authentication method.</summary>
    public const string AuthMethodApiKey = "apikey";

    /// <summary>Claim value for interactive authentication method.</summary>
    public const string AuthMethodInteractive = "interactive";

    /// <summary>Claim type for admin role (sealforge:admin).</summary>
    public const string AdminRoleClaim = "sealforge:admin";

    /// <summary>Claim value indicating user is an admin.</summary>
    public const string AdminRoleValue = "true";

    /// <summary>Claim type for session creation timestamp (ISO 8601 UTC). Used to enforce absolute lifetime.</summary>
    public const string SessionCreatedAtClaim = "sealforge:session_created_at";

    /// <summary>Claim type for last activity timestamp (ISO 8601 UTC). Used to enforce idle timeout.</summary>
    public const string LastActivityAtClaim = "sealforge:last_activity_at";

    /// <summary>Claim type for session identifier (cryptographically random). Used as the authoritative session key.</summary>
    public const string SessionIdClaim = "sealforge:sid";

    /// <summary>Claim type for the user security stamp. Used to validate session integrity against the database.</summary>
    public const string SecurityStampClaim = "sealforge:security_stamp";

    /// <summary>
    /// HttpContext.Items marker set when a cookie was rejected because a
    /// transient database read prevented revocation or stamp validation.
    /// </summary>
    public const string SessionValidationUnavailableItem = "sealforge:session_validation_unavailable";

    public const string SessionIdleTimeoutConfigurationKey = RuntimeConfigurationDefaults.SessionIdleTimeoutKey;
    public const string SessionAbsoluteLifetimeConfigurationKey = RuntimeConfigurationDefaults.SessionAbsoluteLifetimeKey;
    public const string MfaFreshnessWindowConfigurationKey = RuntimeConfigurationDefaults.MfaFreshnessWindowKey;

    /// <summary>Fallback idle time used when the runtime configuration database is unavailable.</summary>
    public static readonly TimeSpan SessionIdleTimeout = RuntimeConfigurationDefaults.DefaultSnapshot.SessionIdleTimeout;

    /// <summary>Fallback absolute lifetime used when the runtime configuration database is unavailable.</summary>
    public static readonly TimeSpan SessionAbsoluteLifetime = RuntimeConfigurationDefaults.DefaultSnapshot.SessionAbsoluteLifetime;

    /// <summary>Fallback MFA freshness window used when the runtime configuration database is unavailable.</summary>
    public static readonly TimeSpan HighRiskActionMfaFreshnessWindow = RuntimeConfigurationDefaults.DefaultSnapshot.MfaFreshnessWindow;

    /// <summary>Default session duration for legacy compatibility (15 minutes).</summary>
    public static readonly TimeSpan SessionDuration = TimeSpan.FromMinutes(RuntimeConfigurationDefaults.SessionIdleTimeoutDefaultMinutes);
}
