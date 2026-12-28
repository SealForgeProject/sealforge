using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Domain.ValueObjects;

namespace SealForge.Application.Dtos;

public enum JobProgressStage
{
    Queued,
    Waiting,
    Processing,
    InnerSigning,
    Signing,
    Timestamping,
    Verifying,
    Completed,
    Failed,
    Blocked,
    Cancelled,
    Expired
}

public enum NupkgInnerFileState
{
    Pending,
    Signing,
    Signed,
    Verified,
    Failed
}

public sealed record NupkgInnerFileProgress(string Path, NupkgInnerFileState State);

/// <summary>
/// Live, non-secret view of a signing job derived from persisted job events.
/// No new table is required; the worker writes progress events as it goes.
/// </summary>
public enum JobProgressAction
{
    None,
    SigningFile,
    TimestampingFile,
    VerifyingFile,
    SigningPackage,
    TimestampingPackage,
    VerifyingPackage,
    FailedFile
}

public sealed record JobProgress(
    JobProgressStage Stage,
    int CompletedFiles,
    int TotalFiles,
    string? CurrentFile,
    JobProgressAction CurrentAction,
    IReadOnlyList<NupkgInnerFileProgress> InnerFiles);

public static class JobProgressBuilder
{
    public static JobProgress Build(
        SigningJob job,
        IReadOnlyList<JobEvent> events)
    {
        var states = new Dictionary<string, NupkgInnerFileState>(StringComparer.Ordinal);
        foreach (var entry in job.NupkgInnerEntries)
            states[entry] = NupkgInnerFileState.Pending;

        string? currentFile = null;
        var currentAction = JobProgressAction.None;
        var stage = job.Status switch
        {
            SigningJobStatus.PendingApproval or SigningJobStatus.AwaitingPin => JobProgressStage.Waiting,
            SigningJobStatus.Cancelled => JobProgressStage.Cancelled,
            SigningJobStatus.Expired => JobProgressStage.Expired,
            SigningJobStatus.BlockedByTokenState => JobProgressStage.Blocked,
            SigningJobStatus.Failed or SigningJobStatus.Rejected => JobProgressStage.Failed,
            SigningJobStatus.ReadyForDownload => JobProgressStage.Completed,
            SigningJobStatus.Processing => JobProgressStage.Processing,
            _ => JobProgressStage.Queued
        };

        foreach (var item in events.OrderBy(item => item.OccurredAt).ThenBy(item => item.Id))
        {
            switch (item.EventType)
            {
                case "NupkgInnerStarted":
                    stage = JobProgressStage.InnerSigning;
                    currentFile = null;
                    currentAction = JobProgressAction.None;
                    break;
                case "NupkgInnerFileSigning":
                    AddState(states, item.Details, NupkgInnerFileState.Signing);
                    stage = JobProgressStage.InnerSigning;
                    currentFile = item.Details;
                    currentAction = JobProgressAction.SigningFile;
                    break;
                case "NupkgInnerFileTimestamping":
                    stage = JobProgressStage.InnerSigning;
                    currentFile = item.Details;
                    currentAction = JobProgressAction.TimestampingFile;
                    break;
                case "NupkgInnerFileVerifying":
                    stage = JobProgressStage.InnerSigning;
                    currentFile = item.Details;
                    currentAction = JobProgressAction.VerifyingFile;
                    break;
                case "NupkgInnerFileSigned":
                    AddState(states, item.Details, NupkgInnerFileState.Signed);
                    stage = JobProgressStage.InnerSigning;
                    break;
                case "NupkgInnerFileVerified":
                    AddState(states, item.Details, NupkgInnerFileState.Verified);
                    currentFile = null;
                    currentAction = JobProgressAction.None;
                    stage = JobProgressStage.InnerSigning;
                    break;
                case "NupkgInnerFileFailed":
                    AddState(states, item.Details, NupkgInnerFileState.Failed);
                    currentFile = item.Details;
                    currentAction = JobProgressAction.FailedFile;
                    break;
                case "OuterSigningStarted":
                    stage = JobProgressStage.Signing;
                    currentFile = null;
                    currentAction = JobProgressAction.SigningPackage;
                    break;
                case "TimestampStarted":
                    stage = JobProgressStage.Timestamping;
                    currentFile = null;
                    currentAction = JobProgressAction.TimestampingPackage;
                    break;
                case "VerificationStarted":
                    stage = JobProgressStage.Verifying;
                    currentFile = null;
                    currentAction = JobProgressAction.VerifyingPackage;
                    break;
            }
        }

        if (job.Status == SigningJobStatus.ReadyForDownload)
            stage = JobProgressStage.Completed;
        else if (job.Status is SigningJobStatus.Failed or SigningJobStatus.Rejected)
            stage = JobProgressStage.Failed;
        else if (job.Status == SigningJobStatus.Cancelled)
            stage = JobProgressStage.Cancelled;
        else if (job.Status == SigningJobStatus.Expired)
            stage = JobProgressStage.Expired;
        else if (job.Status == SigningJobStatus.BlockedByTokenState)
            stage = JobProgressStage.Blocked;

        var files = states
            .Select(pair => new NupkgInnerFileProgress(pair.Key, pair.Value))
            .OrderBy(item => item.Path, StringComparer.Ordinal)
            .ToArray();
        var completed = files.Count(item => item.State == NupkgInnerFileState.Verified);

        if (stage is JobProgressStage.Completed or JobProgressStage.Cancelled or JobProgressStage.Expired)
        {
            currentFile = null;
            currentAction = JobProgressAction.None;
        }
        else if (stage is JobProgressStage.Failed or JobProgressStage.Blocked)
        {
            currentAction = currentFile is null ? JobProgressAction.None : JobProgressAction.FailedFile;
        }

        return new JobProgress(stage, completed, files.Length, currentFile, currentAction, files);
    }

    private static void AddState(
        Dictionary<string, NupkgInnerFileState> states,
        string? path,
        NupkgInnerFileState state)
    {
        if (string.IsNullOrWhiteSpace(path))
            return;
        states[path] = state;
    }
}
