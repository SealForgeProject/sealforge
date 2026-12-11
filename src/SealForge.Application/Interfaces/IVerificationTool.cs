using SealForge.Domain.Enums;

namespace SealForge.Application.Interfaces;

public interface IVerificationTool
{
    ArtifactType SupportedArtifacts { get; }

    Task<VerificationResult> VerifyAsync(
        string filePath,
        ArtifactType artifactType,
        string expectedCertificateFingerprint,
        CancellationToken cancellationToken = default);
}

public record VerificationResult(
    string FilePath,
    bool IsSigned,
    string? Message = null,
    SigningErrorCode? ErrorCode = null,
    string? Detail = null);
