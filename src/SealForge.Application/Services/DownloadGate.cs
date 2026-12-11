using SealForge.Application.Dtos;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Application.Services;

/// <summary>
/// Policy gate for download access. Only allows download when the job is
/// ReadyForDownload and its artifact has not passed its expiry.
/// </summary>
public class DownloadGate
{
    public DownloadResult CanDownload(SigningJob job, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(job);

        if (job.Status != SigningJobStatus.ReadyForDownload)
            return new DownloadResult(false, $"Download not available. Job status is {job.Status}.");

        if (job.ArtifactExpiresAt is { } expiresAt && expiresAt <= now)
            return new DownloadResult(false, "Download not available. The artifact has expired.");

        return new DownloadResult(true, null);
    }
}
