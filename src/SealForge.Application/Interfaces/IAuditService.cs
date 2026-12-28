namespace SealForge.Application.Interfaces;

/// <summary>
/// Centralized audit/access writer. Implementations must sanitize metadata before persistence.
/// </summary>
public interface IAuditService
{
    Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default);
    Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default);
}

public sealed record AuditRecord(
    string Category,
    string EventType,
    string Outcome,
    string ActorType,
    Guid? ActorUserId = null,
    Guid? ActorApiClientId = null,
    string? SourceIp = null,
    Guid? JobId = null,
    string? ClientCorrelationId = null,
    string? RequestId = null,
    IReadOnlyDictionary<string, object?>? Metadata = null);

public sealed record AccessRecord(
    string EventType,
    string Outcome,
    string ActorType,
    Guid? ActorUserId = null,
    Guid? ActorApiClientId = null,
    string? SourceIp = null,
    string? Endpoint = null,
    string? HttpMethod = null,
    int? HttpStatus = null,
    Guid? JobId = null,
    string? ClientCorrelationId = null,
    string? RequestId = null,
    IReadOnlyDictionary<string, object?>? Metadata = null);

public static class AuditEventTypes
{
    public const string ApiAuthentication = "ApiAuthentication";
    public const string ApiAccess = "ApiAccess";
    public const string JobSubmit = "JobSubmit";
    public const string JobStatus = "JobStatus";
    public const string JobCancelled = "JobCancelled";
    public const string JobApproved = "JobApproved";
    public const string JobRejected = "JobRejected";
    public const string ArtifactDownload = "ArtifactDownload";
    public const string SigningAttempt = "SigningAttempt";
    public const string SigningSucceeded = "SigningSucceeded";
    public const string SigningFailed = "SigningFailed";
    public const string TimestampSucceeded = "TimestampSucceeded";
    public const string TimestampFailed = "TimestampFailed";
    public const string VerificationSucceeded = "VerificationSucceeded";
    public const string VerificationFailed = "VerificationFailed";
    public const string SigningPipelineCompleted = "SigningPipelineCompleted";
    public const string SigningRecovered = "SigningRecovered";
    public const string SigningRecoveryFailed = "SigningRecoveryFailed";
    public const string TokenSoftLock = "TokenSoftLock";
    public const string JobBlockedByTokenState = "JobBlockedByTokenState";
    public const string JobAwaitingPin = "JobAwaitingPin";
    public const string PinProvisioned = "PinProvisioned";
    public const string PinProvisioningFailed = "PinProvisioningFailed";
    public const string PinZeroized = "PinZeroized";
    public const string PasswordResetCodeGenerated = "PasswordResetCodeGenerated";
    public const string PasswordResetCodeGeneratedDenied = "PasswordResetCodeGeneratedDenied";
    public const string AdminRecoveryInitiated = "AdminRecoveryInitiated";
    public const string PasswordResetCodeConsumed = "PasswordResetCodeConsumed";
    public const string PasswordResetCodeConsumeFailed = "PasswordResetCodeConsumeFailed";
    public const string PasswordChanged = "PasswordChanged";
    public const string PasswordChangeFailed = "PasswordChangeFailed";
    public const string RetentionSweepStarted = "RetentionSweepStarted";
    public const string RetentionSweepCompleted = "RetentionSweepCompleted";
    public const string RetentionSweepFailed = "RetentionSweepFailed";
    public const string InputCleanupStarted = "InputCleanupStarted";
    public const string InputCleanupCompleted = "InputCleanupCompleted";
    public const string MfaResetDenied = "MfaResetDenied";
    public const string MfaResetStepUpLockout = "MfaResetStepUpLockout";
    public const string MfaResetSucceeded = "MfaResetSucceeded";
    public const string MfaReVerificationSucceeded = "MfaReVerificationSucceeded";
    public const string MfaReVerificationFailed = "MfaReVerificationFailed";
    public const string MfaReVerificationLockout = "MfaReVerificationLockout";
    public const string InteractiveLoginSuccess = "InteractiveLoginSuccess";
    public const string InteractiveLoginFailure = "InteractiveLoginFailure";
    public const string InteractiveLoginTotpFailure = "InteractiveLoginTotpFailure";
    public const string LoginRateLimitTriggered = "LoginRateLimitTriggered";
    public const string LoginRateLimitUnlocked = "LoginRateLimitUnlocked";
    public const string RateLimitBlockExpired = "RateLimitBlockExpired";
    public const string InteractiveLoginRecoveryCodeSuccess = "InteractiveLoginRecoveryCodeSuccess";
    public const string InteractiveLoginRecoveryCodeFailure = "InteractiveLoginRecoveryCodeFailure";
    public const string MfaEnrollmentSuccess = "MfaEnrollmentSuccess";
    public const string MfaEnrollmentFailure = "MfaEnrollmentFailure";
    public const string FirstAdminCreated = "FirstAdminCreated";
    public const string UserEnabled = "UserEnabled";
    public const string UserDisabled = "UserDisabled";
    public const string UserCreated = "UserCreated";
    public const string UserDeleted = "UserDeleted";
    public const string UserDisplayNameChanged = "UserDisplayNameChanged";
    public const string UserUsernameChanged = "UserUsernameChanged";
    public const string UserDirectoryIdentityRefreshed = "UserDirectoryIdentityRefreshed";
    public const string UserAdminRoleGranted = "UserAdminRoleGranted";
    public const string UserAdminRoleRevoked = "UserAdminRoleRevoked";
    public const string SigningAssignmentCreated = "SigningAssignmentCreated";
    public const string SigningAssignmentUpdated = "SigningAssignmentUpdated";
    public const string SigningAssignmentDeleted = "SigningAssignmentDeleted";
    public const string ApiClientCreated = "ApiClientCreated";
    public const string ApiClientEnabled = "ApiClientEnabled";
    public const string ApiClientDisabled = "ApiClientDisabled";
    public const string ApiClientKeyRotated = "ApiClientKeyRotated";
    public const string ApiClientOwnerAssigned = "ApiClientOwnerAssigned";
    public const string ApiClientSettingsUpdated = "ApiClientSettingsUpdated";
    public const string ApiClientDeleted = "ApiClientDeleted";
    public const string ApiClientRateLimitUnlocked = "ApiClientRateLimitUnlocked";
    public const string AuthRealmCreated = "AuthRealmCreated";
    public const string AuthRealmStateChanged = "AuthRealmStateChanged";
    public const string AuthRealmUpdated = "AuthRealmUpdated";
    public const string AuthRealmDeleted = "AuthRealmDeleted";
    public const string LdapRealmUsersSynchronized = "LdapRealmUsersSynchronized";
    public const string SessionTimeout = "SessionTimeout";
    public const string IdleExpiry = "IdleExpiry";
    public const string RuntimeConfigurationChanged = "RuntimeConfigurationChanged";
    public const string AuditLogExported = "AuditLogExported";
}

public static class AuditOutcomes
{
    public const string Started = "Started";
    public const string Success = "Success";
    public const string Failure = "Failure";
    public const string Denied = "Denied";
    public const string Blocked = "Blocked";
    public const string NotFound = "NotFound";
    public const string RateLimited = "RateLimited";
    public const string Replayed = "Replayed";
    public const string Conflict = "Conflict";
}

public static class AuditActorTypes
{
    public const string Anonymous = "Anonymous";
    public const string ApiClient = "ApiClient";
    public const string User = "User";
    public const string AdminUser = "AdminUser";
    public const string Worker = "Worker";
    public const string System = "System";
}
