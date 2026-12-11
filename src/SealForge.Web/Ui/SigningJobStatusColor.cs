using MudBlazor;
using SealForge.Domain.Enums;

namespace SealForge.Web.Ui;

public static class SigningJobStatusColor
{
    public static Color Of(SigningJobStatus status) => status switch
    {
        SigningJobStatus.Created or SigningJobStatus.Queued => Color.Info,
        SigningJobStatus.Processing => Color.Primary,
        SigningJobStatus.AwaitingPin or SigningJobStatus.PendingApproval => Color.Warning,
        SigningJobStatus.ReadyForDownload => Color.Success,
        SigningJobStatus.Failed or SigningJobStatus.Rejected or SigningJobStatus.BlockedByTokenState => Color.Error,
        SigningJobStatus.Cancelled or SigningJobStatus.Expired => Color.Secondary,
        _ => Color.Info
    };
}
