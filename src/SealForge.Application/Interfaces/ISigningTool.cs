using SealForge.Application.Dtos;
using SealForge.Domain.Enums;

namespace SealForge.Application.Interfaces;

public interface ISigningTool
{
    ArtifactType SupportedArtifacts { get; }

    Task<SigningResult> SignAsync(
        string filePath,
        ArtifactType artifactType,
        SigningTarget target,
        CancellationToken cancellationToken = default);

    Task<TimestampResult> TimestampAsync(string filePath, CancellationToken cancellationToken = default);
}

/// <summary>
/// Validated native target metadata, not proof of the artifact's signer.
/// Final verification independently binds the output to the permission fingerprint.
/// </summary>
public record SigningResult(
    string FilePath,
    bool Success,
    string? Message = null,
    string? CertificateThumbprint = null,
    string? TimestampUrl = null,
    SigningErrorCode? ErrorCode = null,
    string? Detail = null,
    string? CertificateFingerprint = null,
    string? KeyId = null);

public record TimestampResult(string FilePath, bool Success, string? Message = null);
