using SealForge.Application.Dtos;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Domain.ValueObjects;

namespace SealForge.Tests;

public sealed class JobProgressBuilderTests
{
    [Fact]
    public void Build_TracksInnerFilesAndStage()
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerEntries(["lib/A.dll", "lib/B.dll"]);
        job.Enqueue();
        job.StartProcessing();

        var progress = JobProgressBuilder.Build(job, [
            new JobEvent(job.Id, "NupkgInnerStarted", "2"),
            new JobEvent(job.Id, "NupkgInnerFileSigning", "lib/A.dll"),
            new JobEvent(job.Id, "NupkgInnerFileVerified", "lib/A.dll"),
            new JobEvent(job.Id, "NupkgInnerFileSigning", "lib/B.dll")
        ]);

        Assert.Equal(JobProgressStage.InnerSigning, progress.Stage);
        Assert.Equal(2, progress.TotalFiles);
        Assert.Equal(1, progress.CompletedFiles);
        Assert.Equal(NupkgInnerFileState.Verified,
            progress.InnerFiles.Single(file => file.Path == "lib/A.dll").State);
        Assert.Equal(NupkgInnerFileState.Signing,
            progress.InnerFiles.Single(file => file.Path == "lib/B.dll").State);
    }

    [Fact]
    public void Build_ExpiredStatusClearsStaleLiveProgress()
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerEntries(["lib/A.dll"]);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/package.nupkg");
        job.Expire();

        var progress = JobProgressBuilder.Build(job, [
            new JobEvent(job.Id, "VerificationStarted"),
            new JobEvent(job.Id, "NupkgInnerFileVerified", "lib/A.dll")
        ]);

        Assert.Equal(JobProgressStage.Expired, progress.Stage);
        Assert.Null(progress.CurrentFile);
        Assert.Equal(JobProgressAction.None, progress.CurrentAction);
    }

    [Fact]
    public void Build_CompletedStatusWinsOverLastStageEvent()
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerEntries(["lib/A.dll"]);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/package.nupkg");

        var progress = JobProgressBuilder.Build(job, [
            new JobEvent(job.Id, "VerificationStarted"),
            new JobEvent(job.Id, "NupkgInnerFileVerified", "lib/A.dll")
        ]);

        Assert.Equal(JobProgressStage.Completed, progress.Stage);
        Assert.Equal(1, progress.CompletedFiles);
    }
}
