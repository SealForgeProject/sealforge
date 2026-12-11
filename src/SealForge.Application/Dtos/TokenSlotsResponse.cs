using System.Text.Json.Serialization;

namespace SealForge.Application.Dtos;

/// <summary>
/// Operational state reported for a token-present PKCS#11 slot.
/// </summary>
public enum TokenSlotStatus
{
    Operable,
    PinRequired,
    Error
}

/// <summary>
/// Load state reported for one configured PKCS#11 module.
/// </summary>
public enum Pkcs11LibraryLoadStatus
{
    Loaded,
    LoadFailed,
    ArchitectureMismatch,
    Missing
}

/// <summary>
/// Coarse, sanitized reachability state for the worker's PC/SC contract.
/// This enum intentionally contains no deployment paths, native error values,
/// process identifiers, or exception text.
/// </summary>
public enum PcscDiagnosticStatus
{
    NotApplicable,
    NotConfigured,
    SocketMissing,
    ConnectionFailed,
    Reachable,
    Unknown
}

/// <summary>
/// One readable certificate object on a PKCS#11 token. Thumbprint is the SHA-1
/// of the object's actual DER (display); Der and KeyId are the object's actual
/// bytes so callers can compute the authoritative SHA-256 fingerprint. Error is
/// set when the object could not be read or parsed — such entries must not be
/// enrolled silently.
/// </summary>
public sealed record TokenCertificateInfo(
    string? Thumbprint,
    string? Label,
    byte[]? Der = null,
    string? KeyId = null,
    string? Error = null,
    Guid? Id = null);

/// <summary>
/// Sanitized metadata for one token-present PKCS#11 slot. There is deliberately
/// no single "selected" certificate: every readable certificate is inventoried.
/// </summary>
public sealed record TokenSlotInfo(
    ulong SlotId,
    string? Label,
    string? Serial,
    string? Manufacturer,
    string SourceLib,
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    TokenSlotStatus Status,
    string? ErrorCode = null,
    string? Message = null,
    IReadOnlyList<TokenCertificateInfo>? Certificates = null);

/// <summary>
/// Sanitized load result for one configured PKCS#11 module.
/// </summary>
public sealed record Pkcs11LibraryInventory(
    string SourceLib,
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    Pkcs11LibraryLoadStatus Status,
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    Pkcs11ModuleFailureCode? FailureCode,
    string? Message);

/// <summary>
/// Combined multi-library token inventory returned by the worker.
/// </summary>
public sealed record TokenSlotsResponse(
    IReadOnlyList<TokenSlotInfo> Tokens,
    IReadOnlyList<Pkcs11LibraryInventory> LoadedLibraries,
    DateTimeOffset CheckedAtUtc,
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    PcscDiagnosticStatus? PcscDiagnostic = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    int? PcscReaderCount = null);

/// <summary>
/// Machine-readable result emitted by the isolated child process.
/// </summary>
public sealed record Pkcs11ChildScanResponse(
    bool Loaded,
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    Pkcs11ModuleFailureCode? FailureCode,
    string? Message,
    IReadOnlyList<TokenSlotInfo> Tokens);
