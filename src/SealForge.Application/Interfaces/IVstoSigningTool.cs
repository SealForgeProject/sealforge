using SealForge.Application.Dtos;
using SealForge.Domain.Enums;

namespace SealForge.Application.Interfaces;

public enum VstoSigningStage
{
    Preflight,
    Sign,
    Timestamp
}

/// <summary>
/// Evidence produced for one signed ClickOnce manifest. Hashes are lowercase
/// hexadecimal SHA-256 values over the exact emitted manifest and timestamp
/// token bytes.
/// </summary>
public sealed record VstoManifestEvidence(
    string Role,
    string EntryName,
    string ManifestSha256,
    string TimestampTokenSha256,
    DateTimeOffset TimestampedAt);

public sealed record VstoSigningResult(
    string FilePath,
    bool Success,
    VstoSigningStage FailedStage = VstoSigningStage.Preflight,
    string? Message = null,
    SigningErrorCode? ErrorCode = null,
    string? Detail = null,
    string? CertificateThumbprint = null,
    string? CertificateFingerprint = null,
    string? KeyId = null,
    string? TimestampUrl = null,
    IReadOnlyList<VstoManifestEvidence>? Manifests = null);

/// <summary>
/// Signs both ClickOnce manifests of a VSTO bundle in place, including
/// mandatory RFC 3161 timestamps. The caller must still independently verify
/// the output before publishing it.
/// </summary>
public interface IVstoSigningTool
{
    Task<VstoSigningResult> SignAsync(
        string filePath,
        SigningTarget target,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Independent verification of a signed VSTO bundle. The signer identity is
/// bound to the authorized certificate fingerprint, never to XML KeyInfo.
/// </summary>
public interface IVstoVerificationTool
{
    Task<VerificationResult> VerifyAsync(
        string filePath,
        string expectedCertificateFingerprint,
        CancellationToken cancellationToken = default);
}
