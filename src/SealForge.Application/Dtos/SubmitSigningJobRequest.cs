namespace SealForge.Application.Dtos;

/// <summary>
/// Request to submit a new signing job.
/// ArtifactType is no longer client-supplied — server detects and validates it from the uploaded file.
/// </summary>
public record SubmitSigningJobRequest(
    string FileName,
    Guid AssignmentId,
    string? ClientCorrelationId = null);
