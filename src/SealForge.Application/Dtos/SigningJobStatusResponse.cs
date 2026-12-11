using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Application.Dtos;

/// <summary>
/// Status response for a signing job. Intentionally minimal — no download
/// convenience fields are included. FailureReason carries a short L1 message,
/// ErrorCode carries a stable machine-readable classification, and
/// FailureDetail is never included in this public response.
/// </summary>
public record SigningJobStatusResponse(
    Guid JobId,
    string Status,
    string FileName,
    string? ArtifactType,
    string? ClientCorrelationId,
    DateTimeOffset CreatedAt,
    DateTimeOffset? CompletedAt,
    string? FailureReason,
    string? ErrorCode,
    IReadOnlyList<string>? InnerExtensions = null,
    IReadOnlyList<string>? InnerEntries = null)
{
    public static SigningJobStatusResponse FromJob(SigningJob job) => new(
        job.Id, job.Status.ToString(), job.FileName, job.ArtifactType.ToString(),
        job.ClientCorrelationId, job.CreatedAt, job.CompletedAt, job.FailureReason, job.ErrorCode,
        ToInnerExtensions(job.NupkgInnerArtifactTypes),
        job.NupkgInnerEntries);

    private static IReadOnlyList<string> ToInnerExtensions(ArtifactType types)
    {
        var values = new List<string>(2);
        if ((types & SealForge.Domain.Enums.ArtifactType.Exe) != 0)
            values.Add(".exe");
        if ((types & SealForge.Domain.Enums.ArtifactType.Dll) != 0)
            values.Add(".dll");
        return values;
    }
}
