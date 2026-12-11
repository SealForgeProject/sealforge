using Microsoft.Extensions.Localization;
using SealForge.Domain.Enums;

namespace SealForge.Web.Ui;

/// <summary>
/// Display text for signing job statuses. Every user-facing status string is
/// looked up here so API status values stay English while labels localize.
/// </summary>
public sealed class SigningJobStatusText(IStringLocalizer<SharedResource> localizer)
{
    public string Of(SigningJobStatus status) => status switch
    {
        SigningJobStatus.Created => localizer["Jobs.Column.Created"].Value,
        SigningJobStatus.Queued => localizer["Jobs.Status.Queued"].Value,
        SigningJobStatus.AwaitingPin => localizer["Jobs.Status.AwaitingPin"].Value,
        SigningJobStatus.PendingApproval => localizer["Jobs.Status.PendingApproval"].Value,
        SigningJobStatus.Processing => localizer["Jobs.Status.Processing"].Value,
        SigningJobStatus.ReadyForDownload => localizer["Jobs.Status.ReadyForDownload"].Value,
        SigningJobStatus.Failed => localizer["Dashboard.Stat.Failed"].Value,
        SigningJobStatus.Cancelled => localizer["Jobs.Status.Cancelled"].Value,
        SigningJobStatus.Rejected => localizer["Jobs.Status.Rejected"].Value,
        SigningJobStatus.Expired => localizer["Common.Expired"].Value,
        SigningJobStatus.BlockedByTokenState => localizer["Jobs.Status.BlockedByTokenState"].Value,
        _ => status.ToString()
    };

    /// <summary>
    /// Text for a status received as a string from the job API, where an
    /// unrecognized value must stay visible rather than throw.
    /// </summary>
    public string Of(string? status) => status is not null &&
        Enum.TryParse<SigningJobStatus>(status, ignoreCase: true, out var parsed)
            ? Of(parsed)
            : status ?? "—";
}
