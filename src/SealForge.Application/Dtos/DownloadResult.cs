namespace SealForge.Application.Dtos;

/// <summary>
/// Result of a download request.
/// </summary>
public record DownloadResult(
    bool IsAllowed,
    string? Reason,
    string? ArtifactReference = null);
