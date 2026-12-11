using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Tests;

public sealed class AdminPinJobFlowTests
{
    [Fact]
    public void MissingPin_HoldsJobAndRequeuesAfterPinRecovery()
    {
        var job = new SigningJob("artifact.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.AwaitPin("PIN required — administrator PIN re-entry is required.");

        Assert.Equal(SigningJobStatus.AwaitingPin, job.Status);
        Assert.Null(job.LeasedBy);
        Assert.Contains("PIN required", job.FailureReason, StringComparison.OrdinalIgnoreCase);

        job.RequeueAfterPin();

        Assert.Equal(SigningJobStatus.Queued, job.Status);
        Assert.Null(job.FailureReason);
        Assert.True(job.TryAcquireLease("worker-1", TimeSpan.FromMinutes(1)));
    }

    [Fact]
    public void TokenFailureZeroize_UsesPinHoldWithoutAutoRetry()
    {
        var job = new SigningJob("artifact.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.AwaitPin("PIN zeroized after token access failure; administrator PIN re-entry is required.");

        Assert.Equal(SigningJobStatus.AwaitingPin, job.Status);
        Assert.False(job.TryAcquireLease("worker-1", TimeSpan.FromMinutes(1)));
    }
}
