namespace SealForge.Application.Dtos;

/// <summary>
/// Consolidated token-health data for health warning evaluation.
/// Contains sanitized fields from the worker token-status endpoint
/// and the soft-locked key-access count from the database.
/// </summary>
public sealed record TokenHealthSnapshot(
    HardwareTokenStatus Status,
    bool PinSecretFileConfigured,
    bool PinSecretFileExists,
    bool PinSecretFileReadable,
    bool PinSecretFileOwnerOnly,
    bool PinSecretFileHasContent,
    int SoftLockedKeyCount,
    bool EndpointReachable,
    string? UnreachableMessage,
    // Signing-tool readiness. Defaulting to false so an unknown or missing
    // field is treated as blocked rather than silently assumed healthy.
    bool JsignAvailable = false,
    bool VerificationAvailable = false,
    bool TimestampReachable = false,
    string? TimestampUrl = null,
    string? TimestampError = null,
    // Missing current component metadata is treated as unavailable.
    Pkcs11ModuleStatus? Pkcs11Module = null,
    HardwareTokenDetails? Token = null,
    SigningReadinessStatus? SigningReadiness = null,
    string? PinStorageMode = null,
    bool EncryptedPinBlobPresent = false,
    bool PinZeroized = false,
    bool SwapActive = false,
    bool PinPersistenceEnabled = false,
    string? PinLifecycleReason = null,
    bool TokenRegistered = false);
