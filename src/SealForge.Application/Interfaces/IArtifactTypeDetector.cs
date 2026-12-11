using SealForge.Domain.Enums;

using SealForge.Application.Dtos;

namespace SealForge.Application.Interfaces;

/// <summary>
/// Detects and validates artifact type from file name/extension and content structure.
/// Replaces client-supplied artifactType with server-side inference.
/// </summary>
public interface IArtifactTypeDetector
{
    /// <summary>
    /// Detect and validate artifact type from the given file name and content stream.
    /// Returns success with the detected ArtifactType, or failure with error details.
    /// </summary>
    Task<ArtifactTypeDetectionResult> DetectAsync(string fileName, Stream contentStream, CancellationToken cancellationToken = default);
}
