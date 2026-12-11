using System.Text.Json.Serialization;

namespace SealForge.Application.Dtos;

/// <summary>
/// Hardware token operational status for UI display and API responses.
/// Enum member names match the serialized string values exactly.
/// </summary>
public enum HardwareTokenStatus
{
    Detected,
    NotDetected,
    NotConfigured,
    Unavailable
}

/// <summary>
/// Load state of the configured PKCS#11 module.
/// </summary>
public enum Pkcs11ModuleState
{
    NotConfigured,
    Missing,
    PresentButNotLoadable,
    Loaded
}

/// <summary>
/// Sanitized PKCS#11 module-load failure classifications.
/// </summary>
public enum Pkcs11ModuleFailureCode
{
    FileNotFound,
    PermissionDenied,
    InvalidBinary,
    ArchitectureMismatch,
    DependencyMissing,
    MissingPkcs11EntryPoint,
    InitializationFailed,
    SlotQueryFailed,
    UnknownLoadFailure
}

/// <summary>
/// State of an initialized PKCS#11 hardware token.
/// </summary>
public enum HardwareTokenState
{
    NotQueried,
    NoTokenPresent,
    TokenUninitialized,
    TokenPresent,
    TokenQueryFailed
}

/// <summary>
/// Whether the worker has all information required to sign safely.
/// </summary>
public enum SigningReadinessState
{
    Ready,
    Blocked
}

/// <summary>
/// Sanitized hardware-token status returned by the worker status endpoint.
/// It never contains the PIN or the contents of the PIN secret file.
/// </summary>
public sealed record HardwareTokenStatusResponse(
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    HardwareTokenStatus Status,
    bool ModuleConfigured,
    bool ModuleAvailable,
    bool ConfigurationComplete,
    bool TokenDetected,
    string? TokenLabel,
    string? TokenSerialNumber,
    IReadOnlyList<string> TokenCertificateThumbprints,
    bool PinSecretFileConfigured,
    bool PinSecretFileExists,
    bool PinSecretFileReadable,
    bool PinSecretFileOwnerOnly,
    bool PinSecretFileHasContent,
    string? Message,
    DateTimeOffset CheckedAtUtc,

    // ── New fields ──────────────────────────────────────────────
    bool PinConfigured = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? PinStorageMode = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    bool EncryptedPinBlobPresent = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    bool PinZeroized = false,
    bool ToolsReady = false,
    ToolsStatus? Tools = null,
    bool TimestampReachable = false,
    string? TimestampUrl = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? TimestampError = null,
    IReadOnlyList<LockedInstanceEntry>? LockedInstances = null,
    Pkcs11ModuleStatus? Pkcs11Module = null,
    HardwareTokenDetails? Token = null,
    SigningReadinessStatus? SigningReadiness = null,
    string? Pkcs11ModulePath = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    bool SwapActive = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    bool PinPersistenceEnabled = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? PinLifecycleReason = null,
    [property: JsonIgnore] bool IsTransportFailure = false,
    Guid? RegisteredTokenId = null)
{
    public static HardwareTokenStatusResponse Unavailable(string message)
        => CreateUnavailable(message, isTransportFailure: false);

    public static HardwareTokenStatusResponse TransportUnavailable(string message)
        => CreateUnavailable(message, isTransportFailure: true);

    private static HardwareTokenStatusResponse CreateUnavailable(
        string message,
        bool isTransportFailure)
        => new(
            HardwareTokenStatus.Unavailable,
            ModuleConfigured: false,
            ModuleAvailable: false,
            ConfigurationComplete: false,
            TokenDetected: false,
            TokenLabel: null,
            TokenSerialNumber: null,
            TokenCertificateThumbprints: Array.Empty<string>(),
            PinSecretFileConfigured: false,
            PinSecretFileExists: false,
            PinSecretFileReadable: false,
            PinSecretFileOwnerOnly: false,
            PinSecretFileHasContent: false,
            Message: message,
            CheckedAtUtc: DateTimeOffset.UtcNow,
            IsTransportFailure: isTransportFailure);
}

/// <summary>
/// Structured, sanitized state of the configured PKCS#11 module.
/// </summary>
public sealed record Pkcs11ModuleStatus(
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    Pkcs11ModuleState State,
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    Pkcs11ModuleFailureCode? FailureCode,
    string? Reason);

/// <summary>
/// Structured, sanitized state of the discovered hardware token.
/// </summary>
public sealed record HardwareTokenDetails(
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    HardwareTokenState State,
    string? Label,
    string? SerialNumber,
    string? Reason);

/// <summary>
/// Primary, sanitized blocker for signing readiness.
/// </summary>
public sealed record SigningReadinessStatus(
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    SigningReadinessState State,
    string? ReasonCode,
    string? Reason);

/// <summary>
/// Readiness status of the signing and verification tools on the worker.
/// </summary>
public sealed record ToolsStatus(
    bool JsignAvailable,
    bool VerificationAvailable);

/// <summary>
/// Minimal locked key-access instance entry for the health status endpoint.
/// Contains no secrets or raw error details.
/// </summary>
public sealed record LockedInstanceEntry(
    string KeyInstanceId,
    string DisplayName,
    DateTimeOffset? LockedAt);
