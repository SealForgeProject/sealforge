using System.Text.Json.Serialization;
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
    IReadOnlyList<string>? InnerEntries = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    string? OutputSha256 = null)
{
    public static SigningJobStatusResponse FromJob(SigningJob job) => new(
        job.Id, job.Status.ToString(), job.FileName, job.ArtifactType.ToString(),
        job.ClientCorrelationId, job.CreatedAt, job.CompletedAt, job.FailureReason, job.ErrorCode,
        ToInnerExtensions(job.NupkgInnerArtifactTypes),
        job.NupkgInnerEntries);

    /// <summary>
    /// Immutable submission snapshot for an idempotent replay: only the
    /// original queued/pending state and immutable request fields.
    /// </summary>
    public static SigningJobStatusResponse FromSubmission(SigningJob job) => new(
        job.Id,
        (job.RequiresAdminApproval ? SigningJobStatus.PendingApproval : SigningJobStatus.Queued).ToString(),
        job.FileName,
        job.ArtifactType.ToString(),
        job.ClientCorrelationId,
        job.CreatedAt,
        CompletedAt: null,
        FailureReason: null,
        ErrorCode: null,
        ToInnerExtensions(job.NupkgInnerArtifactTypes),
        job.NupkgInnerEntries,
        OutputSha256: null);

    /// <summary>
    /// Status response that exposes the verified output SHA-256 only while the
    /// job is ReadyForDownload, still has an unexpired artifact reference and a
    /// valid digest. Older jobs with a missing digest omit the field.
    /// </summary>
    public static SigningJobStatusResponse FromStatus(SigningJob job, DateTimeOffset now)
    {
        var response = FromJob(job);
        if (job.Status != SigningJobStatus.ReadyForDownload ||
            string.IsNullOrWhiteSpace(job.OutputArtifactReference) ||
            job.ArtifactExpiresAt is { } expiresAt && expiresAt <= now ||
            string.IsNullOrEmpty(job.OutputSha256) ||
            job.OutputSha256.Length != 64 ||
            !job.OutputSha256.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f'))
        {
            return response with { OutputSha256 = null };
        }

        return response with { OutputSha256 = job.OutputSha256 };
    }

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
