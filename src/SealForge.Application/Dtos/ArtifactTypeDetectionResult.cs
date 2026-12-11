using SealForge.Domain.Enums;

namespace SealForge.Application.Dtos;

/// <summary>
/// Result of artifact type detection.
/// </summary>
public class ArtifactTypeDetectionResult
{
    public bool IsSuccess { get; private set; }
    public ArtifactType? DetectedType { get; private set; }
    public DetectionErrorKind ErrorKind { get; private set; }
    public string? ErrorDetail { get; private set; }

    private ArtifactTypeDetectionResult() { }

    public static ArtifactTypeDetectionResult Success(ArtifactType detectedType) =>
        new() { IsSuccess = true, DetectedType = detectedType };

    public static ArtifactTypeDetectionResult Unsupported(string detail) =>
        new() { IsSuccess = false, ErrorKind = DetectionErrorKind.UnsupportedType, ErrorDetail = detail };

    public static ArtifactTypeDetectionResult ContentMismatch(string detail) =>
        new() { IsSuccess = false, ErrorKind = DetectionErrorKind.ContentMismatch, ErrorDetail = detail };
}

/// <summary>
/// Categorizes detection failures for appropriate HTTP response mapping.
/// </summary>
public enum DetectionErrorKind
{
    UnsupportedType,
    ContentMismatch
}
