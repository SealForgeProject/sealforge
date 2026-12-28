#pragma warning disable CS8618 // Non-nullable field is uninitialized for test fakes
#pragma warning disable CS1998 // Async method lacks await in fake implementations

using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Services;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Storage;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

// ──────────────────────────────────────────────────────────────
// 1. API status DTO
// ──────────────────────────────────────────────────────────────

public class SigningJobStatusResponseTests
{
    [Fact]
    public void StatusResponse_ExposesNoDownloadSurface()
    {
        // The status API never hands out an artifact URL; artifacts are fetched
        // only through the authenticated job endpoint.
        var props = typeof(SigningJobStatusResponse).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name);
        Assert.DoesNotContain("DownloadAvailable", props);
        Assert.DoesNotContain("DownloadUrl", props);
    }

    [Fact]
    public void StatusResponse_ContainsExpectedFields()
    {
        var props = typeof(SigningJobStatusResponse).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name)
            .ToHashSet();
        Assert.Contains("JobId", props);
        Assert.Contains("Status", props);
        Assert.Contains("FileName", props);
        Assert.Contains("ArtifactType", props);
        Assert.Contains("ClientCorrelationId", props);
        Assert.Contains("CreatedAt", props);
        Assert.Contains("CompletedAt", props);
        Assert.Contains("FailureReason", props);
        Assert.Contains("ErrorCode", props);
        Assert.Contains("InnerExtensions", props);
        Assert.Contains("InnerEntries", props);
    }

    [Fact]
    public void StatusResponse_ProjectsNupkgInnerExtensions()
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerArtifacts(ArtifactType.Exe | ArtifactType.Dll);

        var response = SigningJobStatusResponse.FromJob(job);

        Assert.Equal(new[] { ".exe", ".dll" }, response.InnerExtensions);
        Assert.Empty(response.InnerEntries!);
    }

    [Fact]
    public void StatusResponse_ProjectsExactNupkgEntries()
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerEntries(["lib/net8.0/MyCompany.Tool.dll"]);

        var response = SigningJobStatusResponse.FromJob(job);

        Assert.Equal(["lib/net8.0/MyCompany.Tool.dll"], response.InnerEntries);
        Assert.Empty(response.InnerExtensions!);
    }

    [Fact]
    public void StatusResponse_DoesNotContainFailureDetail()
    {
        var props = typeof(SigningJobStatusResponse).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name);
        Assert.DoesNotContain("FailureDetail", props);
    }
}

// ──────────────────────────────────────────────────────────────
// 2. Submit request DTO
// ──────────────────────────────────────────────────────────────

public class SubmitSigningJobRequestTests
{
    [Fact]
    public void SubmitRequest_ContainsExpectedFields()
    {
        var props = typeof(SubmitSigningJobRequest).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name)
            .ToHashSet();
        Assert.Contains("FileName", props);
        Assert.Contains("ClientCorrelationId", props);
    }
}

// ──────────────────────────────────────────────────────────────
// 3. Download gate — refuses all statuses except ReadyForDownload
// ──────────────────────────────────────────────────────────────

public class DownloadGateTests
{
    [Fact]
    public void DownloadGate_AllowsReadyForDownload()
    {
        var gate = new DownloadGate();
        var result = gate.CanDownload(JobInStatus(SigningJobStatus.ReadyForDownload), DateTimeOffset.UtcNow);
        Assert.True(result.IsAllowed);
    }

    [Fact]
    public void DownloadGate_RejectsExpiredArtifact()
    {
        var job = JobInStatus(SigningJobStatus.ReadyForDownload);
        job.SetArtifactExpiry(DateTimeOffset.UtcNow.AddSeconds(-1));
        var result = new DownloadGate().CanDownload(job, DateTimeOffset.UtcNow);
        Assert.False(result.IsAllowed);
        Assert.Contains("expired", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(SigningJobStatus.Created)]
    [InlineData(SigningJobStatus.Queued)]
    [InlineData(SigningJobStatus.Processing)]
    [InlineData(SigningJobStatus.Failed)]
    [InlineData(SigningJobStatus.Cancelled)]
    [InlineData(SigningJobStatus.Expired)]
    [InlineData(SigningJobStatus.BlockedByTokenState)]
    [InlineData(SigningJobStatus.AwaitingPin)]
    [InlineData(SigningJobStatus.PendingApproval)]
    [InlineData(SigningJobStatus.Rejected)]
    public void DownloadGate_RefusesAllNonReadyStatuses(SigningJobStatus status)
    {
        var gate = new DownloadGate();
        var result = gate.CanDownload(JobInStatus(status), DateTimeOffset.UtcNow);
        Assert.False(result.IsAllowed);
        Assert.Contains("download", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    private static SigningJob JobInStatus(SigningJobStatus status)
    {
        var job = new SigningJob("artifact.exe", ArtifactType.Exe);
        typeof(SigningJob).GetProperty(nameof(SigningJob.Status))!.SetValue(job, status);
        return job;
    }
}

// ──────────────────────────────────────────────────────────────
// 4. Job orchestration — full flow to ReadyForDownload
// ──────────────────────────────────────────────────────────────

public class SigningJobProcessorTests
{
    [Fact]
    public async Task ProcessJob_WhenScannerSkippedSignSucceedsTimestampSucceedsVerifySucceeds_MarksReadyForDownload()
    {
        // Arrange
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/fake-ref");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new FakeSigningTool(success: true, timestampSucceeded: true);
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-1", "Test Key");

        var processor = new SigningJobProcessor(scanner, keyAccess, signingTool, verificationTool, storage,
            new TestSigningPermissionAuthorization());

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert
        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        Assert.Equal(SigningJobStatus.ReadyForDownload, job.Status);
        Assert.NotNull(job.OutputArtifactReference);
        Assert.True(job.IsDownloadable);
        // Input and processing-copy deletion belong to the worker after the
        // terminal DB write; deleting them in the processor would make crash
        // recovery lose the signed bytes.
        Assert.DoesNotContain(storage.PreparedPaths[0], storage.DeletedInputPaths);
        Assert.Empty(storage.DeletedProcessingCopies);
    }

    [Fact]
    public async Task ProcessJob_WhenPermissionIsRevokedAfterVerify_FailsClosedBeforePublish()
    {
        var authorization = new TestSigningPermissionAuthorization();
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.BindPermission(authorization.Permission, authorization.Certificate, authorization.Token);
        job.SetInputArtifactReference("input/fake-post-sign-revoke");
        job.Enqueue();
        job.StartProcessing();

        var storage = new FakeArtifactStorage();
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            new FakeSigningTool(success: true, timestampSucceeded: true),
            new FakeVerificationTool(isSigned: true),
            storage,
            new DenyAfterCallsAuthorization(authorization, denyAtCall: 4));

        var result = await processor.ProcessAsync(
            job, new KeyAccessState("key-post-sign", "Post Sign Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Null(job.OutputArtifactReference);
        Assert.False(job.IsDownloadable);
        var storedOutput = Assert.Single(storage.StoredPaths, path => path.Contains("/output/"));
        Assert.Contains(storedOutput, storage.DeletedReferences);
    }

    [Fact]
    public async Task ProcessJob_WhenPipelineSucceeds_CreatesSigningLifecycleAuditEvents()
    {
        // Arrange
        var job = new SigningJob("test.exe", ArtifactType.Exe, "corr-success");
        job.SetInputArtifactReference("input/fake-audit-success");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var permissions = new TestSigningPermissionAuthorization();
        var signingTool = new FakeSigningTool(
            success: true,
            timestampSucceeded: true,
            timestampUrl: "http://tsa.example.com");
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-audit-success", "Audit Success Key");
        var audit = new RecordingAuditService();

        var processor = new SigningJobProcessor(scanner, keyAccess, signingTool, verificationTool, storage,
            permissions, audit);

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert
        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        Assert.Equal(
            new[]
            {
                AuditEventTypes.SigningAttempt,
                AuditEventTypes.SigningSucceeded,
                AuditEventTypes.TimestampSucceeded,
                AuditEventTypes.VerificationSucceeded
            },
            audit.AuditRecords.Select(r => r.EventType));
        Assert.All(audit.AuditRecords, record =>
        {
            Assert.Equal("SigningLifecycle", record.Category);
            Assert.Equal(AuditActorTypes.Worker, record.ActorType);
            Assert.Equal(job.Id, record.JobId);
            Assert.Equal("corr-success", record.ClientCorrelationId);
        });

        // Completion evidence is handed to the worker, which persists the
        // completion audit in the same transaction as ReadyForDownload.
        Assert.NotNull(job.CompletionMetadata);
        Assert.Contains(job.CompletionMetadata, kv =>
            kv.Key == "certificateThumbprint" && kv.Value is string tp && tp == permissions.Target.CertificateThumbprint);
        Assert.Contains(job.CompletionMetadata, kv =>
            kv.Key == "timestampUrl" && kv.Value is string tu && tu == "http://tsa.example.com");
        Assert.Contains(job.CompletionMetadata, kv =>
            kv.Key == "fileHash" && kv.Value is string fh && fh.Length == 64);
    }

    [Fact]
    public async Task ProcessJob_WhenTimestampFails_MarksFailedAndNotDownloadable()
    {
        // Arrange
        var job = new SigningJob("test.dll", ArtifactType.Dll);
        job.SetInputArtifactReference("input/fake-ref2");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new FakeSigningTool(success: true, timestampSucceeded: false);
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-2", "Test Key 2");

        var processor = new SigningJobProcessor(scanner, keyAccess, signingTool, verificationTool, storage,
            new TestSigningPermissionAuthorization());

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert
        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal(SigningJobStatus.Failed, job.Status);
        Assert.False(job.IsDownloadable);
        Assert.Null(job.OutputArtifactReference);
    }

    [Fact]
    public async Task ProcessJob_WhenSigningFails_CreatesSigningFailureAuditEvent()
    {
        // Arrange
        var job = new SigningJob("test.exe", ArtifactType.Exe, "corr-sign-fail");
        job.SetInputArtifactReference("input/fake-audit-sign-fail");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new FakeSigningTool(success: false, timestampSucceeded: true);
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-audit-sign-fail", "Audit Sign Failure Key");
        var audit = new RecordingAuditService();

        var processor = new SigningJobProcessor(scanner, keyAccess, signingTool, verificationTool, storage,
            new TestSigningPermissionAuthorization(), audit);

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert
        Assert.Equal(SigningJobStatus.Failed, result);
        var signingFailure = Assert.Single(audit.AuditRecords,
            r => r.EventType == AuditEventTypes.SigningFailed);
        Assert.Equal("SigningLifecycle", signingFailure.Category);
        Assert.Equal(AuditOutcomes.Failure, signingFailure.Outcome);
        Assert.Equal(job.Id, signingFailure.JobId);
        Assert.DoesNotContain(audit.AuditRecords, r =>
            r.EventType == AuditEventTypes.TimestampSucceeded ||
            r.EventType == AuditEventTypes.VerificationSucceeded ||
            r.EventType == AuditEventTypes.SigningPipelineCompleted);
    }

    [Fact]
    public async Task ProcessJob_WhenSigningFails_PersistsFailureDetailAndSignFailedEventPayload()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/sign-detail");
        job.Enqueue();
        job.StartProcessing();

        const string failureDetail =
            "Jsign command output: signer certificate slot could not be opened (CKR_TOKEN_NOT_PRESENT).";
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            new FakeSigningTool(
                success: false,
                timestampSucceeded: false,
                errorMessage: "Jsign signing command failed.",
                errorCode: SigningErrorCode.SIGNING_COMMAND_FAILED,
                detail: failureDetail),
            new FakeVerificationTool(isSigned: true),
            new FakeArtifactStorage(),
            new TestSigningPermissionAuthorization());

        var result = await processor.ProcessAsync(
            job,
            new KeyAccessState("key-sign-detail", "Sign Detail Key"),
            CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal("Jsign signing command failed.", job.FailureReason);
        Assert.Equal(failureDetail, job.FailureDetail);
        var failedEvent = Assert.Single(job.Events, e => e.EventType == "SignFailed");
        Assert.Equal(failureDetail, failedEvent.Details);
    }

    [Fact]
    public async Task ProcessJob_WhenVerificationFails_PersistsFailureDetailAndVerifyFailedEventPayload()
    {
        var job = new SigningJob("test.msi", ArtifactType.Msi);
        job.SetInputArtifactReference("input/verify-detail");
        job.Enqueue();
        job.StartProcessing();

        const string failureDetail =
            "Signer certificate has no trusted anchor in bundle (12 CAs).";
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            new FakeSigningTool(success: true, timestampSucceeded: true),
            new FakeVerificationTool(
                isSigned: false,
                message: "Authenticode signer certificate-chain verification failed.",
                errorCode: SigningErrorCode.TRUST_ANCHOR_NOT_FOUND,
                detail: failureDetail),
            new FakeArtifactStorage(),
            new TestSigningPermissionAuthorization());

        var result = await processor.ProcessAsync(
            job,
            new KeyAccessState("key-verify-detail", "Verify Detail Key"),
            CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal("Authenticode signer certificate-chain verification failed.", job.FailureReason);
        Assert.Equal(failureDetail, job.FailureDetail);
        var failedEvent = Assert.Single(job.Events, e => e.EventType == "VerifyFailed");
        Assert.Equal(failureDetail, failedEvent.Details);
    }

    [Fact]
    public async Task ProcessJob_WhenTimestampFails_CreatesTimestampFailureAuditEvent()
    {
        // Arrange
        var job = new SigningJob("test.dll", ArtifactType.Dll, "corr-timestamp");
        job.SetInputArtifactReference("input/fake-audit-timestamp");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new FakeSigningTool(success: true, timestampSucceeded: false);
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-audit-timestamp", "Audit Timestamp Key");
        var audit = new RecordingAuditService();

        var processor = new SigningJobProcessor(scanner, keyAccess, signingTool, verificationTool, storage,
            new TestSigningPermissionAuthorization(), audit);

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert
        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Contains(audit.AuditRecords, r =>
            r.EventType == AuditEventTypes.SigningSucceeded && r.Outcome == AuditOutcomes.Success);
        var timestampFailure = Assert.Single(audit.AuditRecords,
            r => r.EventType == AuditEventTypes.TimestampFailed);
        Assert.Equal(AuditOutcomes.Failure, timestampFailure.Outcome);
        Assert.Equal(job.Id, timestampFailure.JobId);
        Assert.DoesNotContain(audit.AuditRecords, r =>
            r.EventType == AuditEventTypes.VerificationSucceeded ||
            r.EventType == AuditEventTypes.SigningPipelineCompleted);
    }

    [Fact]
    public async Task ProcessJob_WhenVerifyFails_MarksFailedAndNotDownloadable()
    {
        // Arrange
        var job = new SigningJob("test.msi", ArtifactType.Msi);
        job.SetInputArtifactReference("input/fake-ref3");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new FakeSigningTool(success: true, timestampSucceeded: true);
        var verificationTool = new FakeVerificationTool(isSigned: false); // verification fails
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-3", "Test Key 3");

        var processor = new SigningJobProcessor(scanner, keyAccess, signingTool, verificationTool, storage,
            new TestSigningPermissionAuthorization());

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert
        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal(SigningJobStatus.Failed, job.Status);
        Assert.False(job.IsDownloadable);
        Assert.Null(job.OutputArtifactReference);
    }

    [Fact]
    public async Task ProcessJob_WhenVerifyFails_CreatesVerificationFailureAuditEvent()
    {
        // Arrange
        var job = new SigningJob("test.msi", ArtifactType.Msi, "corr-verify");
        job.SetInputArtifactReference("input/fake-audit-verify");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new FakeSigningTool(success: true, timestampSucceeded: true);
        var verificationTool = new FakeVerificationTool(isSigned: false);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-audit-verify", "Audit Verify Key");
        var audit = new RecordingAuditService();

        var processor = new SigningJobProcessor(scanner, keyAccess, signingTool, verificationTool, storage,
            new TestSigningPermissionAuthorization(), audit);

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert
        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Contains(audit.AuditRecords, r =>
            r.EventType == AuditEventTypes.TimestampSucceeded && r.Outcome == AuditOutcomes.Success);
        var verificationFailure = Assert.Single(audit.AuditRecords,
            r => r.EventType == AuditEventTypes.VerificationFailed);
        Assert.Equal(AuditOutcomes.Failure, verificationFailure.Outcome);
        Assert.Equal("corr-verify", verificationFailure.ClientCorrelationId);
    }

    [Fact]
    public async Task ProcessJob_CredentialUnavailable_SoftLocksKeyAccessState()
    {
        // Arrange
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/fake-ref4");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        // The signing tool owns the single PKCS#11 validation; its failure is
        // what proves the key became unavailable.
        var signingTool = new FakeSigningTool(
            success: false,
            timestampSucceeded: false,
            errorMessage: "PKCS#11 session error: CKR_SESSION_HANDLE_INVALID");
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-4", "Test Key 4");

        var processor = new SigningJobProcessor(scanner, keyAccess, signingTool, verificationTool, storage,
            new TestSigningPermissionAuthorization());

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert
        Assert.True(keyAccessState.IsLocked);
        Assert.False(keyAccessState.CanSign);
        Assert.Equal(SigningJobStatus.BlockedByTokenState, result);
        // A soft-lock is terminal for this job; recovery requires an admin re-enable.
        Assert.Equal(SigningJobStatus.BlockedByTokenState, job.Status);
    }

    [Fact]
    public async Task ProcessJob_KeyAccessError_CreatesTokenSoftLockAndBlockedAuditEvents()
    {
        // Arrange
        var job = new SigningJob("test.exe", ArtifactType.Exe, "corr-token");
        job.SetInputArtifactReference("input/fake-audit-token");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new FakeSigningTool(
            success: false,
            timestampSucceeded: false,
            errorMessage: "PKCS#11 tokenPin=fake-test-pin session error: CKR_PIN_LOCKED");
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-audit-token", "Audit Token Key");
        var audit = new RecordingAuditService();

        var processor = new SigningJobProcessor(scanner, keyAccess, signingTool, verificationTool, storage,
            new TestSigningPermissionAuthorization(), audit);

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert
        Assert.Equal(SigningJobStatus.BlockedByTokenState, result);
        Assert.True(keyAccessState.IsLocked);
        var tokenSoftLock = Assert.Single(audit.AuditRecords,
            r => r.EventType == AuditEventTypes.TokenSoftLock);
        var blocked = Assert.Single(audit.AuditRecords,
            r => r.EventType == AuditEventTypes.JobBlockedByTokenState);
        Assert.Equal("TokenState", tokenSoftLock.Category);
        Assert.Equal("TokenState", blocked.Category);
        Assert.Equal(AuditOutcomes.Failure, tokenSoftLock.Outcome);
        Assert.Equal(AuditOutcomes.Blocked, blocked.Outcome);
        Assert.Equal(job.Id, tokenSoftLock.JobId);
        Assert.Equal("corr-token", blocked.ClientCorrelationId);
        var combinedMetadata = string.Join(" ", audit.AuditRecords
            .SelectMany(r => r.Metadata?.Values.Select(v => v?.ToString()) ?? Array.Empty<string?>()));
        Assert.DoesNotContain("fake-test-pin", combinedMetadata);
    }

    [Fact]
    public async Task ProcessJob_CredentialFailure_DoesNotRetrySigning()
    {
        // Arrange — prove the processor does NOT attempt retry loops
        var job = new SigningJob("test.dll", ArtifactType.Dll);
        job.SetInputArtifactReference("input/fake-ref5");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new FakeSigningTool(
            success: false,
            timestampSucceeded: false,
            errorMessage: "PKCS#11 tokenPin=fake-test-pin CKR_PIN_LOCKED");
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-5", "Test Key 5");

        int keyAccessCount = 0;
        var trackingKeyAccess = new TrackingKeyAccessProvider(keyAccess, () => keyAccessCount++);

        var processor = new SigningJobProcessor(scanner, trackingKeyAccess, signingTool, verificationTool, storage,
            new TestSigningPermissionAuthorization());

        // Act
        _ = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert — one signing attempt, no retry and no extra token session
        Assert.Equal(1, signingTool.SignCallCount);
        Assert.Equal(0, keyAccessCount);
        Assert.True(keyAccessState.IsLocked);
    }

    [Fact]
    public async Task ProcessJob_ExistingSoftLock_BlocksWithoutOpeningAnotherTokenSession()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe, "corr-existing-lock");
        job.SetInputArtifactReference("input/existing-lock");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var innerKeyAccess = new FakeKeyAccessProvider(success: true);
        var keyAccessCalls = 0;
        var keyAccess = new TrackingKeyAccessProvider(innerKeyAccess, () => keyAccessCalls++);
        var signingTool = new FakeSigningTool(success: true, timestampSucceeded: true);
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-existing-lock", "Existing Locked Key");
        keyAccessState.SoftLock("PKCS#11 token unavailable");
        var audit = new RecordingAuditService();

        var processor = new SigningJobProcessor(
            scanner,
            keyAccess,
            signingTool,
            verificationTool,
            storage,
            new TestSigningPermissionAuthorization(),
            audit);

        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        Assert.Equal(SigningJobStatus.BlockedByTokenState, result);
        Assert.Equal(0, keyAccessCalls);
        Assert.DoesNotContain(audit.AuditRecords, record =>
            record.EventType == AuditEventTypes.TokenSoftLock);
        Assert.Contains(audit.AuditRecords, record =>
            record.EventType == AuditEventTypes.JobBlockedByTokenState &&
            record.Outcome == AuditOutcomes.Blocked);
    }

    [Fact]
    public async Task ProcessJob_SigningFailureFollowedByTokenSessionFailure_SoftLocksKey()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/post-sign-token");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccess = new SequencedKeyAccessProvider(
            new KeyAccessResult(false, null, "PKCS#11 token unavailable"));
        var signingTool = new FakeSigningTool(success: false, timestampSucceeded: false);
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-post-sign-token", "Post Sign Token Key");
        var audit = new RecordingAuditService();

        var processor = new SigningJobProcessor(
            scanner,
            keyAccess,
            signingTool,
            verificationTool,
            storage,
            new TestSigningPermissionAuthorization(),
            audit);

        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        Assert.Equal(SigningJobStatus.BlockedByTokenState, result);
        Assert.True(keyAccessState.IsLocked);
        Assert.Equal(1, keyAccess.CallCount);
        Assert.Contains(audit.AuditRecords, record =>
            record.EventType == AuditEventTypes.TokenSoftLock &&
            record.Metadata!["stage"]!.Equals("PostSigningKeyAccess"));
    }

    [Fact]
    public async Task ProcessJob_JsignTokenProviderFailure_SoftLocksWithoutRecheckingToken()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe, "corr-jsign-token");
        job.SetInputArtifactReference("input/jsign-token");
        job.Enqueue();
        job.StartProcessing();

        var scanner = new FakeArtifactScanner(ScannerStatus.Skipped);
        var keyAccessCalls = 0;
        var keyAccess = new TrackingKeyAccessProvider(
            new FakeKeyAccessProvider(success: true),
            () => keyAccessCalls++);
        var signingTool = new FakeSigningTool(
            success: false,
            timestampSucceeded: false,
            errorMessage: "PKCS#11 ProviderException: tokenPin=jsign-test-pin CKR_PIN_LOCKED");
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var storage = new FakeArtifactStorage();
        var keyAccessState = new KeyAccessState("key-jsign-token", "Jsign Token Key");
        var audit = new RecordingAuditService();

        var processor = new SigningJobProcessor(
            scanner,
            keyAccess,
            signingTool,
            verificationTool,
            storage,
            new TestSigningPermissionAuthorization(),
            audit);

        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        Assert.Equal(SigningJobStatus.BlockedByTokenState, result);
        Assert.True(keyAccessState.IsLocked);
        Assert.Equal(0, keyAccessCalls);
        Assert.DoesNotContain("jsign-test-pin", keyAccessState.SanitizedSummary ?? string.Empty);
        var tokenSoftLock = Assert.Single(audit.AuditRecords,
            record => record.EventType == AuditEventTypes.TokenSoftLock);
        Assert.Equal("JsignTokenAccess", tokenSoftLock.Metadata!["stage"]);
        var auditText = string.Join(" ", audit.AuditRecords
            .SelectMany(record => record.Metadata?.Values.Select(value => value?.ToString()) ?? Array.Empty<string?>()));
        Assert.DoesNotContain("jsign-test-pin", auditText);
    }

    [Theory]
    [InlineData("Remote signing token request failed.")]
    [InlineData("Timestamp server session was interrupted.")]
    [InlineData("Certificate slot was not available.")]
    public async Task ProcessJob_JsignGenericTokenSessionOrSlotFailure_DoesNotSoftLockToken(string errorMessage)
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/jsign-timestamp");
        job.Enqueue();
        job.StartProcessing();

        var keyAccessCalls = 0;
        var keyAccess = new TrackingKeyAccessProvider(
            new FakeKeyAccessProvider(success: true),
            () => keyAccessCalls++);
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            keyAccess,
            new FakeSigningTool(
                success: false,
                timestampSucceeded: false,
                errorMessage: errorMessage),
            new FakeVerificationTool(isSigned: true),
            new FakeArtifactStorage(),
            new TestSigningPermissionAuthorization());
        var keyAccessState = new KeyAccessState("key-jsign-timestamp", "Jsign Timestamp Key");

        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.False(keyAccessState.IsLocked);
        // The signing tool already performed the token validation; only the
        // post-failure recheck touches the provider.
        Assert.Equal(1, keyAccessCalls);
    }

    [Theory]
    [InlineData("PIN is locked")]
    [InlineData("Keystore password was rejected")]
    public async Task ProcessJob_JsignExplicitSecretAuthenticationFailure_SoftLocksWithoutRecheckingToken(
        string errorMessage)
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/jsign-secret");
        job.Enqueue();
        job.StartProcessing();

        var keyAccessCalls = 0;
        var keyAccess = new TrackingKeyAccessProvider(
            new FakeKeyAccessProvider(success: true),
            () => keyAccessCalls++);
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            keyAccess,
            new FakeSigningTool(
                success: false,
                timestampSucceeded: false,
                errorMessage: errorMessage),
            new FakeVerificationTool(isSigned: true),
            new FakeArtifactStorage(),
            new TestSigningPermissionAuthorization());
        var keyAccessState = new KeyAccessState("key-jsign-secret", "Jsign Secret Key");

        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        Assert.Equal(SigningJobStatus.BlockedByTokenState, result);
        Assert.True(keyAccessState.IsLocked);
        Assert.Equal(0, keyAccessCalls);
    }

    [Fact]
    public async Task ProcessJob_UsesAuthorizedTargetAndRejectsSigningCertificateMismatch()
    {
        // Arrange — the authorized permission target is the only signing identity
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/fake-selector");
        job.Enqueue();
        job.StartProcessing();

        var permissions = new TestSigningPermissionAuthorization();
        var signingTool = new FakeSigningTool(success: true, timestampSucceeded: true);
        var verificationTool = new FakeVerificationTool(isSigned: true);
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            signingTool,
            verificationTool,
            new FakeArtifactStorage(),
            permissions);
        var keyAccessState = new KeyAccessState("key-selector", "Selector Test Key");

        // Act
        var result = await processor.ProcessAsync(job, keyAccessState, CancellationToken.None);

        // Assert — the exact authorized target is the signing target, success required
        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        Assert.Equal(SigningJobStatus.ReadyForDownload, job.Status);
        Assert.NotNull(job.OutputArtifactReference);
        Assert.Equal(permissions.Target, signingTool.LastTarget);
        Assert.Equal(
            permissions.Target.CertificateFingerprint,
            verificationTool.LastExpectedCertificateFingerprint);

        // A tool result that does not echo the authorized certificate must fail the job
        var mismatchJob = new SigningJob("test.exe", ArtifactType.Exe);
        mismatchJob.SetInputArtifactReference("input/fake-selector-mismatch");
        mismatchJob.Enqueue();
        mismatchJob.StartProcessing();
        var mismatchProcessor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            new FakeSigningTool(success: true, timestampSucceeded: true, certificateThumbprint: "FFFFFFFFFF"),
            new FakeVerificationTool(isSigned: true),
            new FakeArtifactStorage(),
            permissions);
        var mismatchResult = await mismatchProcessor.ProcessAsync(
            mismatchJob, new KeyAccessState("key-selector-2", "Selector Test Key 2"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, mismatchResult);
        Assert.Equal("SIGNING_TARGET_MISMATCH", mismatchJob.ErrorCode);
    }
}

// ──────────────────────────────────────────────────────────────
// 5. Queue lease — acquire once, heartbeat, recovery, next-job
// ──────────────────────────────────────────────────────────────

public class SigningJobQueueServiceTests
{
    private static async Task<SealForgeDbContext> CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"SigningJobQueueTests-{Guid.NewGuid()}")
            .Options;
        var context = new SealForgeDbContext(options);
        await context.Database.EnsureCreatedAsync();
        return context;
    }

    [Fact]
    public async Task AcquireLease_CanOnlyBeAcquiredOnce()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        // First acquire should succeed
        var acquired = await service.TryAcquireLeaseAsync(job.Id, "worker-1", TimeSpan.FromMinutes(5));
        Assert.True(acquired);

        // Second acquire by a different worker should fail
        var secondAcquire = await service.TryAcquireLeaseAsync(job.Id, "worker-2", TimeSpan.FromMinutes(5));
        Assert.False(secondAcquire);
    }

    [Fact]
    public async Task Heartbeat_UpdatesLeaseExpiry()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        var job = new SigningJob("test.dll", ArtifactType.Dll);
        job.Enqueue();
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        var acquired = await service.TryAcquireLeaseAsync(job.Id, "worker-1", TimeSpan.FromMinutes(5));
        Assert.True(acquired);

        // Original expiry
        var loadedJob = await context.SigningJobs.FindAsync(job.Id);
        var originalExpiry = loadedJob!.LeaseExpiresAt;

        // Heartbeat with extension
        await Task.Delay(10); // small delay to ensure time passage
        var renewed = await service.TryRenewLeaseAsync(job.Id, "worker-1", TimeSpan.FromMinutes(10));
        Assert.True(renewed);

        loadedJob = await context.SigningJobs.FindAsync(job.Id);
        Assert.NotNull(loadedJob!.LeaseExpiresAt);
        Assert.True(loadedJob.LeaseExpiresAt > originalExpiry);
    }

    [Fact]
    public async Task ExpiredLease_CanBeRecovered()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        var job = new SigningJob("test.msi", ArtifactType.Msi);
        job.Enqueue();
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        // Acquire with a very short lease
        var acquired = await service.TryAcquireLeaseAsync(job.Id, "worker-1", TimeSpan.FromMilliseconds(1));
        Assert.True(acquired);

        // Wait for lease to expire
        await Task.Delay(50);

        // Another worker should be able to recover/re-acquire the expired lease
        var recovered = await service.TryAcquireLeaseAsync(job.Id, "worker-2", TimeSpan.FromMinutes(5));
        Assert.True(recovered);
    }

    [Fact]
    public async Task AttemptCount_NotIncrementedByQueueService()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        // Acquire and check attempt count stays 0
        var acquired = await service.TryAcquireLeaseAsync(job.Id, "worker-1", TimeSpan.FromMinutes(5));
        Assert.True(acquired);

        var loadedJob = await context.SigningJobs.FindAsync(job.Id);
        Assert.Equal(0, loadedJob!.AttemptCount);

        // Heartbeat should not increment attempt count
        await service.TryRenewLeaseAsync(job.Id, "worker-1", TimeSpan.FromMinutes(5));
        loadedJob = await context.SigningJobs.FindAsync(job.Id);
        Assert.Equal(0, loadedJob!.AttemptCount);
    }

    [Fact]
    public async Task Heartbeat_RejectsWrongWorker()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.TryAcquireLeaseAsync(job.Id, "worker-1", TimeSpan.FromMinutes(5));

        // Wrong worker cannot heartbeat
        var renewed = await service.TryRenewLeaseAsync(job.Id, "worker-2", TimeSpan.FromMinutes(5));
        Assert.False(renewed);
    }

    [Fact]
    public async Task AcquireLease_OnlyAcceptsQueuedJobs()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        // A job in Created status (not enqueued) should not be leasable
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        context.SigningJobs.Add(job); // Not enqueued — status is Created
        await context.SaveChangesAsync();

        var acquired = await service.TryAcquireLeaseAsync(job.Id, "worker-1", TimeSpan.FromMinutes(5));
        Assert.False(acquired);
    }

    [Fact]
    public async Task AcquireNextQueuedJob_ReturnsNullWhenNoQueuedJobs()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        var result = await service.TryAcquireNextQueuedJobAsync("worker-1", TimeSpan.FromMinutes(5));
        Assert.Null(result);
    }

    [Fact]
    public async Task AcquireNextQueuedJob_LeasesAndReturnsJob()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        var result = await service.TryAcquireNextQueuedJobAsync("worker-1", TimeSpan.FromMinutes(5));
        Assert.NotNull(result);
        Assert.Equal(job.Id, result.Id);
        Assert.Equal("worker-1", result.LeasedBy);
        Assert.NotNull(result.LeaseExpiresAt);
    }

    [Fact]
    public async Task AcquireNextQueuedJob_DoesNotLeaseMoreThanOneJobPerCall()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        var job1 = new SigningJob("test.exe", ArtifactType.Exe);
        job1.Enqueue();
        context.SigningJobs.Add(job1);

        var job2 = new SigningJob("test.dll", ArtifactType.Dll);
        job2.Enqueue();
        context.SigningJobs.Add(job2);
        await context.SaveChangesAsync();

        var result = await service.TryAcquireNextQueuedJobAsync("worker-1", TimeSpan.FromMinutes(5));
        Assert.NotNull(result);
        Assert.Equal(job1.Id, result.Id);

        // Only one job leased, not both
        var loadedJob2 = await context.SigningJobs.FindAsync(job2.Id);
        Assert.Null(loadedJob2!.LeasedBy);
    }

    [Fact]
    public async Task AcquireNextQueuedJob_SkipsJobsLeasedByOtherWorkers()
    {
        await using var context = await CreateDbContext();
        var service = new SigningJobQueueService(context);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        // First worker acquires
        await service.TryAcquireLeaseAsync(job.Id, "worker-1", TimeSpan.FromMinutes(5));

        // Second worker cannot acquire it via next-queued
        var result = await service.TryAcquireNextQueuedJobAsync("worker-2", TimeSpan.FromMinutes(5));
        Assert.Null(result);
    }
}

// ──────────────────────────────────────────────────────────────
// 6. Local artifact storage — cleanup behavior, path traversal guard
// ──────────────────────────────────────────────────────────────

public class StaleProcessingJobRecoveryTests
{
    [Fact]
    public async Task Recovery_UsesTheAlreadySignedWorkerCopyAfterACrash()
    {
        var root = Directory.CreateTempSubdirectory("stale-signed-copy-");
        try
        {
            var options = new DbContextOptionsBuilder<SealForgeDbContext>()
                .UseSealForgeInMemoryDatabase($"stale-recovery-signed-{Guid.NewGuid():N}")
                .Options;
            await using var db = new SealForgeDbContext(options);
            var authorization = new TestSigningPermissionAuthorization();
            var storage = new LocalArtifactStorage(root.FullName);

            await using var input = new MemoryStream("unsigned-input"u8.ToArray());
            var inputReference = await storage.StoreInputAsync(input, "test.exe", CancellationToken.None);
            var job = new SigningJob("test.exe", ArtifactType.Exe, "stale-signed-copy");
            job.SetInputArtifactReference(inputReference);
            job.BindPermission(authorization.Permission, authorization.Certificate, authorization.Token);
            job.Enqueue();
            Assert.True(job.TryAcquireLease("worker-1", TimeSpan.FromMilliseconds(-1)));
            job.StartProcessing();
            db.SigningJobs.Add(job);
            await db.SaveChangesAsync();

            // Simulate a crash after signing the worker-private copy and
            // after the input was no longer available for a fresh copy.
            var copyPath = await storage.CreateProcessingCopyAsync(
                inputReference, job.Id.ToString("N"), CancellationToken.None);
            await File.WriteAllTextAsync(copyPath, "signed-output");
            File.Delete(Path.Combine(root.FullName, inputReference));

            var service = new StaleProcessingJobRecoveryService(
                db,
                storage,
                new FakeVerificationTool(true),
                authorization,
                new FakeLogger<StaleProcessingJobRecoveryService>(), new TestDatabaseLockService());

            var recovered = await service.RecoverAsync(CancellationToken.None);

            Assert.Equal(1, recovered);
            Assert.Equal(SigningJobStatus.ReadyForDownload, job.Status);
            Assert.False(File.Exists(copyPath));
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    [Fact]
    public async Task Recovery_FailsClosedForNupkgInnerSigningBecauseInnerSignaturesAreUnprovable()
    {
        var root = Directory.CreateTempSubdirectory("stale-inner-copy-");
        try
        {
            var options = new DbContextOptionsBuilder<SealForgeDbContext>()
                .UseSealForgeInMemoryDatabase($"stale-recovery-inner-{Guid.NewGuid():N}")
                .Options;
            await using var db = new SealForgeDbContext(options);
            var authorization = new TestSigningPermissionAuthorization();
            var storage = new LocalArtifactStorage(root.FullName);

            await using var input = new MemoryStream("unsigned-input"u8.ToArray());
            var inputReference = await storage.StoreInputAsync(input, "test.nupkg", CancellationToken.None);
            var job = new SigningJob("test.nupkg", ArtifactType.Nupkg, "stale-inner-copy");
            job.SetInputArtifactReference(inputReference);
            job.BindPermission(authorization.Permission, authorization.Certificate, authorization.Token);
            job.SelectNupkgInnerArtifacts(ArtifactType.Dll);
            job.Enqueue();
            Assert.True(job.TryAcquireLease("worker-1", TimeSpan.FromMilliseconds(-1)));
            job.StartProcessing();
            db.SigningJobs.Add(job);
            await db.SaveChangesAsync();

            var service = new StaleProcessingJobRecoveryService(
                db,
                storage,
                new FakeVerificationTool(true),
                authorization,
                new FakeLogger<StaleProcessingJobRecoveryService>(), new TestDatabaseLockService());

            var recovered = await service.RecoverAsync(CancellationToken.None);

            Assert.Equal(0, recovered);
            Assert.Equal(SigningJobStatus.Failed, job.Status);
            Assert.Contains("inner", job.FailureReason, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    [Fact]
    public async Task Recovery_FailsClosedForExactInnerSelection()
    {
        var root = Directory.CreateTempSubdirectory("stale-inner-exact-");
        try
        {
            var options = new DbContextOptionsBuilder<SealForgeDbContext>()
                .UseSealForgeInMemoryDatabase($"stale-recovery-inner-exact-{Guid.NewGuid():N}")
                .Options;
            await using var db = new SealForgeDbContext(options);
            var authorization = new TestSigningPermissionAuthorization();
            var storage = new LocalArtifactStorage(root.FullName);

            await using var input = new MemoryStream("unsigned-input"u8.ToArray());
            var inputReference = await storage.StoreInputAsync(input, "test.nupkg", CancellationToken.None);
            var job = new SigningJob("test.nupkg", ArtifactType.Nupkg, "stale-inner-exact");
            job.SetInputArtifactReference(inputReference);
            job.BindPermission(authorization.Permission, authorization.Certificate, authorization.Token);
            job.SelectNupkgInnerEntries(["lib/A.dll"]);
            job.Enqueue();
            Assert.True(job.TryAcquireLease("worker-1", TimeSpan.FromMilliseconds(-1)));
            job.StartProcessing();
            db.SigningJobs.Add(job);
            await db.SaveChangesAsync();

            var service = new StaleProcessingJobRecoveryService(
                db,
                storage,
                new FakeVerificationTool(true),
                authorization,
                new FakeLogger<StaleProcessingJobRecoveryService>(), new TestDatabaseLockService());

            var recovered = await service.RecoverAsync(CancellationToken.None);

            Assert.Equal(0, recovered);
            Assert.Equal(SigningJobStatus.Failed, job.Status);
            Assert.Contains("inner", job.FailureReason, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    [Fact]
    public async Task Recovery_DeletesTheProcessingCopyAndWorkspaceWhenInnerSigningFailsClosed()
    {
        var root = Directory.CreateTempSubdirectory("stale-inner-cleanup-");
        try
        {
            var options = new DbContextOptionsBuilder<SealForgeDbContext>()
                .UseSealForgeInMemoryDatabase($"stale-recovery-inner-cleanup-{Guid.NewGuid():N}")
                .Options;
            await using var db = new SealForgeDbContext(options);
            var authorization = new TestSigningPermissionAuthorization();
            var storage = new LocalArtifactStorage(root.FullName);
            var workspaceRoot = Path.Combine(root.FullName, "nupkg-work");

            await using var input = new MemoryStream("unsigned-input"u8.ToArray());
            var inputReference = await storage.StoreInputAsync(input, "test.nupkg", CancellationToken.None);
            var job = new SigningJob("test.nupkg", ArtifactType.Nupkg, "stale-inner-cleanup");
            job.SetInputArtifactReference(inputReference);
            job.BindPermission(authorization.Permission, authorization.Certificate, authorization.Token);
            job.SelectNupkgInnerArtifacts(ArtifactType.Dll);
            job.Enqueue();
            Assert.True(job.TryAcquireLease("worker-1", TimeSpan.FromMilliseconds(-1)));
            job.StartProcessing();
            db.SigningJobs.Add(job);
            await db.SaveChangesAsync();

            var copyPath = await storage.CreateProcessingCopyAsync(
                inputReference, job.Id.ToString("N"), CancellationToken.None);
            var jobWorkspace = Path.Combine(workspaceRoot, job.Id.ToString("N"), "leftover");
            Directory.CreateDirectory(jobWorkspace);
            await File.WriteAllTextAsync(Path.Combine(jobWorkspace, "signed.dll"), "leftover");

            var service = new StaleProcessingJobRecoveryService(
                db,
                storage,
                new FakeVerificationTool(true),
                authorization,
                new FakeLogger<StaleProcessingJobRecoveryService>(),
                new TestDatabaseLockService(),
                workspaceRoot);

            var recovered = await service.RecoverAsync(CancellationToken.None);

            Assert.Equal(0, recovered);
            Assert.Equal(SigningJobStatus.Failed, job.Status);
            Assert.False(File.Exists(copyPath));
            Assert.False(Directory.Exists(Path.Combine(workspaceRoot, job.Id.ToString("N"))));
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    [Fact]
    public async Task Recovery_KeepsTheCopyWhenTheTerminalStateCannotBePersisted()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"stale-recovery-unpersisted-{Guid.NewGuid():N}")
            .Options;
        await using var db = new SealForgeDbContext(options);
        var authorization = new TestSigningPermissionAuthorization();
        var job = new SigningJob("test.exe", ArtifactType.Exe, "stale-recovery-unpersisted");
        job.SetInputArtifactReference("input/test.exe");
        job.BindPermission(authorization.Permission, authorization.Certificate, authorization.Token);
        job.Enqueue();
        Assert.True(job.TryAcquireLease("worker-1", TimeSpan.FromMilliseconds(-1)));
        job.StartProcessing();
        db.SigningJobs.Add(job);
        await db.SaveChangesAsync();

        var storage = new FakeArtifactStorage();
        var service = new StaleProcessingJobRecoveryService(
            db,
            storage,
            new FakeVerificationTool(true),
            new ThrowingAuthorization(),
            new FakeLogger<StaleProcessingJobRecoveryService>(), new TestDatabaseLockService());

        var recovered = await service.RecoverAsync(CancellationToken.None);

        Assert.Equal(0, recovered);
        Assert.Empty(storage.DeletedProcessingCopies);
    }

    [Fact]
    public async Task Recovery_RechecksPermissionBeforePublishing()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"stale-recovery-{Guid.NewGuid():N}")
            .Options;
        await using var db = new SealForgeDbContext(options);

        var authorization = new TestSigningPermissionAuthorization();
        var job = new SigningJob("test.exe", ArtifactType.Exe, "stale-recovery");
        job.SetInputArtifactReference("input/test.exe");
        job.BindPermission(authorization.Permission, authorization.Certificate, authorization.Token);
        job.Enqueue();
        Assert.True(job.TryAcquireLease("worker-1", TimeSpan.FromMilliseconds(-1)));
        job.StartProcessing();
        db.SigningJobs.Add(job);
        await db.SaveChangesAsync();

        var storage = new FakeArtifactStorage();
        var service = new StaleProcessingJobRecoveryService(
            db,
            storage,
            new FakeVerificationTool(true),
            new DenyAfterCallsAuthorization(authorization, denyAtCall: 2),
            new FakeLogger<StaleProcessingJobRecoveryService>(), new TestDatabaseLockService());

        var recovered = await service.RecoverAsync(CancellationToken.None);

        Assert.Equal(0, recovered);
        Assert.Equal(SigningJobStatus.Failed, job.Status);
        Assert.Contains(storage.DeletedReferences,
            reference => reference.StartsWith("fake-ref/output/", StringComparison.Ordinal));
    }
}

public class LocalArtifactStorageTests
{
    [Fact]
    public async Task StoreAsync_CopiesFileAndReturnsReference()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            var sourcePath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
            await File.WriteAllTextAsync(sourcePath, "binary-content");

            var reference = await storage.StoreAsync(sourcePath, "output", CancellationToken.None);

            Assert.NotNull(reference);
            Assert.NotEmpty(reference);
            Assert.True(File.Exists(Path.Combine(baseDir, reference)));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task CleanupAbandonedOutputs_KeepsActiveReferencesAndOldFilesOnly()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        var sourcePath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            await File.WriteAllTextAsync(sourcePath, "binary-content");
            var active = await storage.StoreForJobAsync(
                sourcePath, "output", new string('a', 32), CancellationToken.None);
            var abandoned = await storage.StoreForJobAsync(
                sourcePath, "output", new string('b', 32), CancellationToken.None);

            var old = DateTime.UtcNow.AddHours(-48);
            File.SetLastWriteTimeUtc(Path.Combine(baseDir, active), old);
            File.SetLastWriteTimeUtc(Path.Combine(baseDir, abandoned), old);

            var removed = await storage.CleanupAbandonedOutputsAsync(
                new HashSet<string>(StringComparer.Ordinal) { active },
                TimeSpan.FromHours(24),
                CancellationToken.None);

            Assert.Equal(1, removed);
            Assert.True(File.Exists(Path.Combine(baseDir, active)));
            Assert.False(File.Exists(Path.Combine(baseDir, abandoned)));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
            File.Delete(sourcePath);
        }
    }

    [Fact]
    public async Task CleanupAbandonedInputs_KeepsActiveAndNewFilesOnly()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            await using var activeStream = new MemoryStream("active"u8.ToArray());
            await using var abandonedStream = new MemoryStream("abandoned"u8.ToArray());
            await using var freshStream = new MemoryStream("fresh"u8.ToArray());
            var active = await storage.StoreInputAsync(activeStream, "active.nupkg");
            var abandoned = await storage.StoreInputAsync(abandonedStream, "abandoned.nupkg");
            var fresh = await storage.StoreInputAsync(freshStream, "fresh.nupkg");

            var old = DateTime.UtcNow.AddHours(-48);
            File.SetLastWriteTimeUtc(Path.Combine(baseDir, active), old);
            File.SetLastWriteTimeUtc(Path.Combine(baseDir, abandoned), old);

            var removed = await storage.CleanupAbandonedInputsAsync(
                new HashSet<string>(StringComparer.Ordinal) { active },
                TimeSpan.FromHours(24),
                CancellationToken.None);

            Assert.Equal(1, removed);
            Assert.True(File.Exists(Path.Combine(baseDir, active)));
            Assert.False(File.Exists(Path.Combine(baseDir, abandoned)));
            Assert.True(File.Exists(Path.Combine(baseDir, fresh)));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task DeleteAsync_RemovesStoredArtifact()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            var sourcePath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
            await File.WriteAllTextAsync(sourcePath, "binary-content");

            var reference = await storage.StoreAsync(sourcePath, "output", CancellationToken.None);
            var storedPath = Path.Combine(baseDir, reference);
            Assert.True(File.Exists(storedPath));

            await storage.DeleteAsync(reference, CancellationToken.None);
            Assert.False(File.Exists(storedPath));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task RetrieveAsync_ReturnsStreamForStoredArtifact()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            var sourcePath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
            await File.WriteAllTextAsync(sourcePath, "hello-world");

            var reference = await storage.StoreAsync(sourcePath, "output", CancellationToken.None);
            await using var stream = await storage.RetrieveAsync(reference, CancellationToken.None);
            using var reader = new StreamReader(stream);
            var content = await reader.ReadToEndAsync();
            Assert.Equal("hello-world", content);
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task DeleteInputAsync_DeletesSourceFile()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            var sourcePath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
            await File.WriteAllTextAsync(sourcePath, "input-data");
            Assert.True(File.Exists(sourcePath));

            await storage.DeleteInputAsync(sourcePath, CancellationToken.None);
            Assert.False(File.Exists(sourcePath));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task StoreInputAsync_StoresStreamAndReturnsReference()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            await using var ms = new MemoryStream("input-data"u8.ToArray());
            var reference = await storage.StoreInputAsync(ms, "test.exe", CancellationToken.None);

            Assert.NotNull(reference);
            Assert.StartsWith("input/", reference);
            Assert.True(File.Exists(Path.Combine(baseDir, reference)));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task StoreInputAsync_DoesNotUseClientFileNameAsAPath()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            await using var stream = new MemoryStream("data"u8.ToArray());
            var reference = await storage.StoreInputAsync(stream, "../../evil.exe", CancellationToken.None);

            Assert.StartsWith("input/", reference, StringComparison.Ordinal);
            Assert.DoesNotContain("..", reference, StringComparison.Ordinal);
            Assert.True(File.Exists(Path.Combine(baseDir, reference)));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task StoreInputAsync_RemovesPartialFileWhenCopyFails()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            await using var stream = new FailingReadStream();

            await Assert.ThrowsAsync<IOException>(() =>
                storage.StoreInputAsync(stream, "test.exe", CancellationToken.None));

            Assert.Empty(Directory.EnumerateFiles(Path.Combine(baseDir, "input")));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task PrepareForProcessingAsync_ReturnsFullPath()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            await using var ms = new MemoryStream("data"u8.ToArray());
            var reference = await storage.StoreInputAsync(ms, "test.exe", CancellationToken.None);

            var fullPath = await storage.PrepareForProcessingAsync(reference, CancellationToken.None);
            Assert.True(File.Exists(fullPath));
            Assert.StartsWith(baseDir, fullPath);
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task CreateProcessingCopyAsync_CreatesAndDeletesAWorkerPrivateCopy()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        var processingDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir, processingDir);
            await using var ms = new MemoryStream("input-data"u8.ToArray());
            var reference = await storage.StoreInputAsync(ms, "test.exe", CancellationToken.None);

            var copyPath = await storage.CreateProcessingCopyAsync(reference, null, CancellationToken.None);

            Assert.StartsWith(Path.GetFullPath(processingDir), copyPath, StringComparison.Ordinal);
            Assert.NotEqual(
                Path.GetFullPath(Path.Combine(baseDir, reference)),
                Path.GetFullPath(copyPath));
            Assert.Equal("input-data", await File.ReadAllTextAsync(copyPath));

            await storage.DeleteProcessingCopyAsync(copyPath, CancellationToken.None);
            Assert.False(File.Exists(copyPath));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
            if (Directory.Exists(processingDir))
                Directory.Delete(processingDir, recursive: true);
        }
    }

    [Fact]
    public async Task DeleteProcessingCopyForJobAsync_RemovesTheJobKeyedCopy()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        var processingDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir, processingDir);
            await using var ms = new MemoryStream("input-data"u8.ToArray());
            var reference = await storage.StoreInputAsync(ms, "test.exe", CancellationToken.None);
            var key = Guid.NewGuid().ToString("N");
            var copyPath = await storage.CreateProcessingCopyAsync(
                reference, key, CancellationToken.None);

            await storage.DeleteProcessingCopyForJobAsync(
                reference, key, CancellationToken.None);

            Assert.False(File.Exists(copyPath));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
            if (Directory.Exists(processingDir))
                Directory.Delete(processingDir, recursive: true);
        }
    }

    [Fact]
    public async Task StoreForJobAsync_ReusesTheSameDeterministicReference()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);
            var first = Path.Combine(baseDir, "first.exe");
            var second = Path.Combine(baseDir, "second.exe");
            await File.WriteAllTextAsync(first, "first");
            await File.WriteAllTextAsync(second, "second");
            var key = Guid.NewGuid().ToString("N");

            var firstReference = await storage.StoreForJobAsync(
                first, "output", key, CancellationToken.None);
            var secondReference = await storage.StoreForJobAsync(
                second, "output", key, CancellationToken.None);

            Assert.Equal(firstReference, secondReference);
            var publishedPath = Path.Combine(baseDir, secondReference);
            Assert.Equal("second", await File.ReadAllTextAsync(publishedPath));

            await Assert.ThrowsAsync<FileNotFoundException>(() => storage.StoreForJobAsync(
                Path.Combine(baseDir, "missing.exe"), "output", key, CancellationToken.None));
            Assert.Equal("second", await File.ReadAllTextAsync(publishedPath));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task RetrieveAsync_RejectsPathTraversal()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                storage.RetrieveAsync("../etc/passwd", CancellationToken.None));

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                storage.RetrieveAsync("output/../../../etc/passwd", CancellationToken.None));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task RetrieveAsync_RejectsAbsolutePath()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                storage.RetrieveAsync("/etc/passwd", CancellationToken.None));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public async Task StoreAsync_RejectsPathTraversalCategory()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        var sourcePath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
        try
        {
            await File.WriteAllTextAsync(sourcePath, "data");
            var storage = new LocalArtifactStorage(baseDir);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                storage.StoreAsync(sourcePath, "../escape", CancellationToken.None));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
            if (File.Exists(sourcePath))
                File.Delete(sourcePath);
        }
    }

    [Fact]
    public async Task StoreAsync_RejectsSymlinkedCategoryDirectory()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        var outside = Path.Combine(Path.GetTempPath(), $"sealforge-outside-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(baseDir);
            Directory.CreateDirectory(outside);
            Directory.CreateSymbolicLink(Path.Combine(baseDir, "output"), outside);
            var sourcePath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
            await File.WriteAllTextAsync(sourcePath, "binary-content");
            var storage = new LocalArtifactStorage(baseDir);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                storage.StoreAsync(sourcePath, "output", CancellationToken.None));
            Assert.Empty(Directory.EnumerateFileSystemEntries(outside));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
            if (Directory.Exists(outside))
                Directory.Delete(outside, recursive: true);
        }
    }

    [Fact]
    public async Task RetrieveAsync_RejectsSymbolicLink()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        var outside = Path.Combine(Path.GetTempPath(), $"sealforge-outside-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(baseDir);
            await File.WriteAllTextAsync(outside, "outside");
            File.CreateSymbolicLink(Path.Combine(baseDir, "link"), outside);
            var storage = new LocalArtifactStorage(baseDir);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                storage.RetrieveAsync("link", CancellationToken.None));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
            if (File.Exists(outside))
                File.Delete(outside);
        }
    }

    [Fact]
    public async Task DeleteAsync_RejectsPathTraversal()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try
        {
            var storage = new LocalArtifactStorage(baseDir);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                storage.DeleteAsync("../etc/passwd", CancellationToken.None));
        }
        finally
        {
            if (Directory.Exists(baseDir))
                Directory.Delete(baseDir, recursive: true);
        }
    }

    private sealed class FailingReadStream : Stream
    {
        private bool _sentFirstByte;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
            => ReadChunk(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
            => ReadChunk(buffer);

        public override Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
        {
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                return Task.FromResult(ReadChunk(buffer.AsSpan(offset, count)));
            }
            catch (Exception ex)
            {
                return Task.FromException<int>(ex);
            }
        }

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                return ValueTask.FromResult(ReadChunk(buffer.Span));
            }
            catch (Exception ex)
            {
                return ValueTask.FromException<int>(ex);
            }
        }

        public override long Seek(long offset, SeekOrigin origin)
            => throw new NotSupportedException();

        public override void SetLength(long value)
            => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
            => throw new NotSupportedException();

        private int ReadChunk(Span<byte> buffer)
        {
            if (buffer.IsEmpty)
                return 0;
            if (!_sentFirstByte)
            {
                _sentFirstByte = true;
                buffer[0] = 0x4d;
                return 1;
            }

            throw new IOException("Synthetic input stream failure.");
        }
    }
}

// ──────────────────────────────────────────────────────────────
// 7. SigningJob domain — InputArtifactReference, ClientCorrelationId
// ──────────────────────────────────────────────────────────────

public class SigningJobArtifactReferenceTests
{
    [Fact]
    public void SigningJob_ConstructorAcceptsClientCorrelationId()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe, "my-correlation-id");
        Assert.Equal("my-correlation-id", job.ClientCorrelationId);
    }

    [Fact]
    public void SigningJob_ConstructorDefaultsClientCorrelationIdToNull()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        Assert.Null(job.ClientCorrelationId);
    }

    [Fact]
    public void SetInputArtifactReference_ThrowsOnEmpty()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        Assert.Throws<ArgumentException>(() => job.SetInputArtifactReference(""));
        Assert.Throws<ArgumentException>(() => job.SetInputArtifactReference(null!));
    }

    [Fact]
    public void SetInputArtifactReference_SetsReference()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/abc123");
        Assert.Equal("input/abc123", job.InputArtifactReference);
    }
}

// ──────────────────────────────────────────────────────────────
// 8. Retention cleanup — deletes failed/cancelled/verify-failed
// ──────────────────────────────────────────────────────────────

public class RetentionCleanupTests
{
    [Fact]
    public async Task RetentionSweep_DeletesOutputForFailedJobs()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Test failure");
        job.GetType().GetProperty("OutputArtifactReference")!
            .SetValue(job, "output/fake-ref");
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Contains("output/fake-ref", storage.DeletedReferences);
        Assert.Null(job.OutputArtifactReference);
    }

    [Fact]
    public async Task RetentionSweep_DeletesOutputForCancelledJobs()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.dll", ArtifactType.Dll);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.Cancel();
        job.GetType().GetProperty("OutputArtifactReference")!
            .SetValue(job, "output/cancelled-ref");
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Contains("output/cancelled-ref", storage.DeletedReferences);
    }

    [Fact]
    public async Task RetentionSweep_DeletesOutputForBlockedByTokenStateJobs()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.msi", ArtifactType.Msi);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.BlockByTokenState();
        job.GetType().GetProperty("OutputArtifactReference")!
            .SetValue(job, "output/blocked-ref");
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Contains("output/blocked-ref", storage.DeletedReferences);
    }

    [Fact]
    public async Task RetentionSweep_ExpiresAbandonedCreatedJobsAfterTtl()
    {
        var auditService = new RecordingAuditService();
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage, auditService);
        var job = new SigningJob("abandoned.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/abandoned-ref");
        typeof(SigningJob).GetProperty(nameof(SigningJob.CreatedAt))!
            .SetValue(job, DateTimeOffset.UtcNow.AddHours(-25));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Equal(SigningJobStatus.Expired, job.Status);
        Assert.Contains("input/abandoned-ref", storage.DeletedReferences);
        var completed = Assert.Single(auditService.AuditRecords,
            record => record.EventType == AuditEventTypes.RetentionSweepCompleted);
        Assert.Contains(completed.Metadata!, pair =>
            pair.Key == "CreatedExpiredCount" && pair.Value is int count && count >= 1);
    }

    [Fact]
    public async Task RetentionSweep_ExpiresAndDeletesReadyForDownloadPastExpiry()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/expired-ref");
        // Set expiry in the past
        job.SetArtifactExpiry(DateTimeOffset.UtcNow.AddMinutes(-5));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Equal(SigningJobStatus.Expired, job.Status);
        Assert.Contains("output/expired-ref", storage.DeletedReferences);
        Assert.Null(job.OutputArtifactReference);
    }

    [Fact]
    public async Task RetentionSweep_DoesNotDeleteReadyForDownloadWithinExpiry()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/fresh-ref");
        // Set expiry in the future
        job.SetArtifactExpiry(DateTimeOffset.UtcNow.AddHours(1));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Equal(SigningJobStatus.ReadyForDownload, job.Status);
        Assert.DoesNotContain("output/fresh-ref", storage.DeletedReferences);
    }

    [Fact]
    public async Task RetentionSweep_DoesNotDeleteFailedJobsWhenDebugRetentionEnabled()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        // Enable debug retention
        context.RuntimeConfigurations.Add(
            new RuntimeConfiguration("artifacts.debug_retention", "true"));
        await context.SaveChangesAsync();

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Test failure");
        job.GetType().GetProperty("OutputArtifactReference")!
            .SetValue(job, "output/debug-ref");
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Empty(storage.DeletedReferences);
    }

    private static async Task<SealForgeDbContext> CreateRetentionDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"RetentionTests-{Guid.NewGuid()}")
            .Options;
        var context = new SealForgeDbContext(options);
        await context.Database.EnsureCreatedAsync();
        return context;
    }

    [Fact]
    public async Task RetentionSweep_CreatesAuditEventsWithCounts()
    {
        // Arrange
        var auditService = new RecordingAuditService();
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage, auditService);

        // Add a failed job with output
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Test failure");
        job.GetType().GetProperty("OutputArtifactReference")!
            .SetValue(job, "output/fake-ref");
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        // Act
        await service.RunRetentionSweepAsync(CancellationToken.None);

        // Assert
        Assert.Contains(auditService.AuditRecords,
            r => r.EventType == AuditEventTypes.RetentionSweepStarted && r.Outcome == AuditOutcomes.Started);
        Assert.Contains(auditService.AuditRecords,
            r => r.EventType == AuditEventTypes.RetentionSweepCompleted && r.Outcome == AuditOutcomes.Success);
        var completed = Assert.Single(auditService.AuditRecords,
            r => r.EventType == AuditEventTypes.RetentionSweepCompleted);
        Assert.NotNull(completed.Metadata);
        Assert.Contains(completed.Metadata!, kv =>
            kv.Key == "DeletedCount" && kv.Value is int dc && dc >= 1);
    }

    [Fact]
    public async Task RetentionSweep_DeletesInputForFailedJobsAfterTtl()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/failed-ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Test failure");
        // Simulate job completed 25 hours ago (past 24h TTL)
        typeof(SigningJob).GetProperty("CompletedAt")!
            .SetValue(job, DateTimeOffset.UtcNow.AddHours(-25));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Contains("input/failed-ref", storage.DeletedReferences);
        Assert.Null(job.InputArtifactReference);
    }

    [Fact]
    public async Task RetentionSweep_DeletesInputForCancelledJobsAfterTtl()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.dll", ArtifactType.Dll);
        job.SetInputArtifactReference("input/cancelled-ref");
        job.Enqueue();
        job.Cancel();
        // Simulate job completed 25 hours ago (past 24h TTL)
        typeof(SigningJob).GetProperty("CompletedAt")!
            .SetValue(job, DateTimeOffset.UtcNow.AddHours(-25));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Contains("input/cancelled-ref", storage.DeletedReferences);
        Assert.Null(job.InputArtifactReference);
    }

    [Fact]
    public async Task RetentionSweep_DeletesInputForReadyForDownloadJobsAfterTtl()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/ready-ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/ready-ref");
        typeof(SigningJob).GetProperty("CompletedAt")!
            .SetValue(job, DateTimeOffset.UtcNow.AddHours(-25));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Contains("input/ready-ref", storage.DeletedReferences);
        Assert.Null(job.InputArtifactReference);
    }

    [Fact]
    public async Task RetentionSweep_DeletesInputForExpiredJobsAfterTtl()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.dll", ArtifactType.Dll);
        job.SetInputArtifactReference("input/expired-ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/expired-ref");
        job.Expire();
        typeof(SigningJob).GetProperty("CompletedAt")!
            .SetValue(job, DateTimeOffset.UtcNow.AddHours(-25));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Contains("input/expired-ref", storage.DeletedReferences);
        Assert.Null(job.InputArtifactReference);
    }

    [Fact]
    public async Task RetentionSweep_DeletesInputForProcessingJobWithNullLeaseAfterTtl()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/orphan-null-lease");
        job.Enqueue();
        job.StartProcessing();
        typeof(SigningJob).GetProperty("CreatedAt")!
            .SetValue(job, DateTimeOffset.UtcNow.AddHours(-25));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Contains("input/orphan-null-lease", storage.DeletedReferences);
        // The reference survives until stale recovery records a terminal state.
        Assert.NotNull(job.InputArtifactReference);
    }

    [Fact]
    public async Task RetentionSweep_DoesNotDeleteInputForFailedJobsWithinTtl()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/fresh-ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Test failure");
        // Job just completed (within 24h TTL)
        // CompletedAt defaults to UtcNow via Fail(), so it's within TTL
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.DoesNotContain("input/fresh-ref", storage.DeletedReferences);
        Assert.NotNull(job.InputArtifactReference);
    }

    [Fact]
    public async Task RetentionSweep_CreatesInputCleanupAuditEvents()
    {
        var auditService = new RecordingAuditService();
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage, auditService);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/audit-ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Test failure");
        // Completed 25 hours ago
        typeof(SigningJob).GetProperty("CompletedAt")!
            .SetValue(job, DateTimeOffset.UtcNow.AddHours(-25));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Contains(auditService.AuditRecords,
            r => r.EventType == AuditEventTypes.InputCleanupStarted && r.Outcome == AuditOutcomes.Started);
        Assert.Contains(auditService.AuditRecords,
            r => r.EventType == AuditEventTypes.InputCleanupCompleted && r.Outcome == AuditOutcomes.Success);
        var inputCompleted = Assert.Single(auditService.AuditRecords,
            r => r.EventType == AuditEventTypes.InputCleanupCompleted);
        Assert.NotNull(inputCompleted.Metadata);
        Assert.Contains(inputCompleted.Metadata!, kv =>
            kv.Key == "InputCleanedCount" && kv.Value is int ic && ic >= 1);
    }

    [Fact]
    public async Task RetentionSweep_InputCleanupBlockedByDebugRetention()
    {
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage);

        context.RuntimeConfigurations.Add(
            new RuntimeConfiguration("artifacts.debug_retention", "true"));
        await context.SaveChangesAsync();

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/debug-input-ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Test failure");
        typeof(SigningJob).GetProperty("CompletedAt")!
            .SetValue(job, DateTimeOffset.UtcNow.AddHours(-25));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.Empty(storage.DeletedReferences);
        Assert.NotNull(job.InputArtifactReference);
    }

    [Fact]
    public async Task RetentionSweep_IncludesInputCleanedCountInCompletionMetadata()
    {
        var auditService = new RecordingAuditService();
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage();
        var service = CreateRetentionService(context, storage, auditService);

        // Add a failed job with input past TTL
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/meta-ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Test failure");
        typeof(SigningJob).GetProperty("CompletedAt")!
            .SetValue(job, DateTimeOffset.UtcNow.AddHours(-25));
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        var completed = Assert.Single(auditService.AuditRecords,
            r => r.EventType == AuditEventTypes.RetentionSweepCompleted);
        Assert.NotNull(completed.Metadata);
        Assert.Contains(completed.Metadata!, kv =>
            kv.Key == "InputCleanedCount" && kv.Value is int ic && ic >= 1);
    }

    [Fact]
    public async Task RetentionSweep_CleansAbandonedPreparedInputsAndAuditsTheCount()
    {
        var auditService = new RecordingAuditService();
        await using var context = await CreateRetentionDbContext();
        var storage = new FakeArtifactStorage { AbandonedInputsRemoved = 2 };
        var service = CreateRetentionService(context, storage, auditService);

        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/referenced");
        job.Enqueue();
        context.SigningJobs.Add(job);
        await context.SaveChangesAsync();

        await service.RunRetentionSweepAsync(CancellationToken.None);

        Assert.NotNull(storage.LastActiveInputReferences);
        Assert.Contains("input/referenced", storage.LastActiveInputReferences!);
        var completed = Assert.Single(auditService.AuditRecords,
            r => r.EventType == AuditEventTypes.RetentionSweepCompleted);
        Assert.NotNull(completed.Metadata);
        Assert.Contains(completed.Metadata!, kv =>
            kv.Key == "AbandonedInputCleanedCount" && kv.Value is int count && count == 2);
    }

    private static ArtifactRetentionService CreateRetentionService(
        SealForgeDbContext context,
        FakeArtifactStorage storage,
        RecordingAuditService auditService)
    {
        var serviceProvider = new ServiceCollection()
            .AddSingleton<IArtifactStorage>(storage)
            .AddSingleton(context)
            .AddScoped<IAuditService>(_ => auditService)
            .BuildServiceProvider();
        var logger = new FakeLogger<ArtifactRetentionService>();
        return new ArtifactRetentionService(serviceProvider, logger);
    }

    private static ArtifactRetentionService CreateRetentionService(
        SealForgeDbContext context,
        FakeArtifactStorage storage)
    {
        var serviceProvider = new ServiceCollection()
            .AddSingleton<IArtifactStorage>(storage)
            .AddSingleton(context)
            .AddScoped<IAuditService>(_ => new RecordingAuditService())
            .BuildServiceProvider();

        var logger = new FakeLogger<ArtifactRetentionService>();
        return new ArtifactRetentionService(serviceProvider, logger);
    }
}

// ──────────────────────────────────────────────────────────────
// 9. Download tracking — MarkDownloaded, artifact TTL
// ──────────────────────────────────────────────────────────────

public class DownloadTrackingTests
{
    [Fact]
    public void MarkDownloaded_SetsDownloadedAtAndPostDownloadTtl()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/ref");

        job.MarkDownloaded(TimeSpan.FromMinutes(60));

        Assert.NotNull(job.DownloadedAt);
        Assert.NotNull(job.ArtifactExpiresAt);
        var expectedExpiry = job.DownloadedAt!.Value.AddMinutes(60);
        Assert.Equal(expectedExpiry, job.ArtifactExpiresAt.Value, precision: TimeSpan.FromSeconds(1));
    }

    [Fact]
    public void MarkDownloaded_ThrowsWhenNotReadyForDownload()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);

        var ex = Assert.Throws<InvalidOperationException>(() =>
            job.MarkDownloaded(TimeSpan.FromMinutes(60)));

        Assert.Contains("ReadyForDownload", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MarkDownloaded_RepeatedDownloadDoesNotExtendExpiry()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/ref");

        job.MarkDownloaded(TimeSpan.FromMinutes(30));
        var firstExpiry = job.ArtifactExpiresAt;
        var firstDownloadedAt = job.DownloadedAt;

        job.MarkDownloaded(TimeSpan.FromMinutes(120));

        Assert.Equal(firstExpiry, job.ArtifactExpiresAt);
        Assert.Equal(firstDownloadedAt, job.DownloadedAt);
    }

    [Fact]
    public void DownloadTracking_JobNotDownloadableAfterExpired()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/ref");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/ref");
        Assert.True(job.IsDownloadable);

        // Simulate download
        job.MarkDownloaded(TimeSpan.FromMinutes(60));
        Assert.True(job.IsDownloadable); // Still downloadable

        // Expire the job
        job.SetArtifactExpiry(DateTimeOffset.UtcNow.AddMinutes(-5));
        job.Expire();
        Assert.False(job.IsDownloadable);
    }
}

internal sealed class RecordingAuditService : IAuditService
{
    public List<AuditRecord> AuditRecords { get; } = new();
    public List<AccessRecord> AccessRecords { get; } = new();

    public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
    {
        AuditRecords.Add(record);
        return Task.CompletedTask;
    }

    public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
    {
        AccessRecords.Add(record);
        return Task.CompletedTask;
    }
}

// ──────────────────────────────────────────────────────────────
// Logging fake for retention tests
// ──────────────────────────────────────────────────────────────

internal class FakeLogger<T> : ILogger<T>
{
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) { }
}

internal class FakeArtifactScanner : IArtifactScanner
{
    private readonly ScannerStatus _status;

    public ArtifactType SupportedArtifacts => ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

    public FakeArtifactScanner(ScannerStatus status) => _status = status;

    public Task<ScannerResult> ScanAsync(string filePath, CancellationToken cancellationToken = default)
        => Task.FromResult(new ScannerResult(filePath, _status, "Fake scan result"));
}

internal class FakeKeyAccessProvider : IKeyAccessProvider
{
    private readonly bool _success;
    private readonly string? _errorMessage;

    public FakeKeyAccessProvider(bool success, string? errorMessage = null)
    {
        _success = success;
        _errorMessage = errorMessage;
    }

    public SigningTarget? LastTarget { get; private set; }

    public int CallCount { get; private set; }

    public Task<KeyAccessResult> SelectKeyAsync(SigningTarget target, CancellationToken cancellationToken = default)
    {
        LastTarget = target;
        CallCount++;
        return Task.FromResult(new KeyAccessResult(
            _success,
            _success ? target.KeyId : null,
            _success ? null : _errorMessage ?? "Fake key access error",
            _success ? target.CertificateLabel : null));
    }
}

internal class FakeSigningTool : ISigningTool
{
    private readonly bool _success;
    private readonly bool _timestampSucceeded;
    private readonly string? _certificateThumbprint;
    private readonly string? _timestampUrl;
    private readonly string? _errorMessage;
    private readonly SigningErrorCode? _errorCode;
    private readonly string? _detail;

    public ArtifactType SupportedArtifacts => ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

    public FakeSigningTool(
        bool success,
        bool timestampSucceeded,
        string? certificateThumbprint = null,
        string? timestampUrl = null,
        string? errorMessage = null,
        SigningErrorCode? errorCode = null,
        string? detail = null)
    {
        _success = success;
        _timestampSucceeded = timestampSucceeded;
        _certificateThumbprint = certificateThumbprint;
        _timestampUrl = timestampUrl;
        _errorMessage = errorMessage;
        _errorCode = errorCode;
        _detail = detail;
    }

    public SigningTarget? LastTarget { get; private set; }

    public int SignCallCount { get; private set; }

    public Task<SigningResult> SignAsync(string filePath, ArtifactType artifactType, SigningTarget target, CancellationToken cancellationToken = default)
    {
        LastTarget = target;
        SignCallCount++;
        return Task.FromResult(new SigningResult(
            filePath,
            _success,
            _success ? null : _errorMessage,
            CertificateThumbprint: _success ? _certificateThumbprint ?? target.CertificateThumbprint : _certificateThumbprint,
            TimestampUrl: _timestampUrl,
            ErrorCode: _errorCode,
            Detail: _detail,
            CertificateFingerprint: _success ? target.CertificateFingerprint : null,
            KeyId: _success ? target.KeyId : null));
    }

    public Task<TimestampResult> TimestampAsync(string filePath, CancellationToken cancellationToken = default)
        => Task.FromResult(new TimestampResult(filePath, _timestampSucceeded));
}

internal class FakeVerificationTool : IVerificationTool
{
    private readonly bool _isSigned;
    private readonly string? _message;
    private readonly SigningErrorCode? _errorCode;
    private readonly string? _detail;

    public ArtifactType SupportedArtifacts => ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

    public FakeVerificationTool(
        bool isSigned,
        string? message = null,
        SigningErrorCode? errorCode = null,
        string? detail = null)
    {
        _isSigned = isSigned;
        _message = message;
        _errorCode = errorCode;
        _detail = detail;
    }

    public string? LastExpectedCertificateFingerprint { get; private set; }

    public Task<VerificationResult> VerifyAsync(
        string filePath,
        ArtifactType artifactType,
        string expectedCertificateFingerprint,
        CancellationToken cancellationToken)
    {
        LastExpectedCertificateFingerprint = expectedCertificateFingerprint;
        return Task.FromResult(new VerificationResult(
            filePath,
            _isSigned,
            _isSigned ? null : _message ?? "Fake verification failure",
            ErrorCode: _errorCode,
            Detail: _detail));
    }
}

internal class FakeArtifactStorage : IArtifactStorage
{
    public List<string> DeletedInputPaths { get; } = new();
    public List<string> StoredPaths { get; } = new();
    public List<string> DeletedReferences { get; } = new();
    public List<string> PreparedPaths { get; } = new();
    public List<string> DeletedProcessingCopies { get; } = new();
    public int AbandonedInputsRemoved { get; set; }
    public IReadOnlySet<string>? LastActiveInputReferences { get; private set; }

    public Task<int> CleanupAbandonedInputsAsync(
        IReadOnlySet<string> activeReferences,
        TimeSpan minimumAge,
        CancellationToken cancellationToken = default,
        Func<string, CancellationToken, Task<bool>>? isReferenced = null)
    {
        LastActiveInputReferences = activeReferences;
        return Task.FromResult(AbandonedInputsRemoved);
    }

    public Task<string> StoreAsync(string sourcePath, string category, CancellationToken cancellationToken = default)
    {
        var reference = $"fake-ref/{category}/{Guid.NewGuid()}";
        StoredPaths.Add(reference);
        return Task.FromResult(reference);
    }

    public Task<string> StoreInputAsync(Stream stream, string fileName, CancellationToken cancellationToken = default)
    {
        var reference = $"input/{Guid.NewGuid():N}_{fileName}";
        StoredPaths.Add(reference);
        return Task.FromResult(reference);
    }

    public Task<string> PrepareForProcessingAsync(string artifactReference, CancellationToken cancellationToken = default)
    {
        var path = Path.GetTempFileName();
        PreparedPaths.Add(path);
        // Write some content so SHA256 computation succeeds
        File.WriteAllText(path, "fake-signed-content-" + Guid.NewGuid());
        return Task.FromResult(path);
    }

    public Task<Stream> RetrieveAsync(string artifactReference, CancellationToken cancellationToken = default)
    {
        return Task.FromResult<Stream>(new MemoryStream("fake-content"u8.ToArray()));
    }

    public Task DeleteAsync(string artifactReference, CancellationToken cancellationToken = default)
    {
        DeletedReferences.Add(artifactReference);
        return Task.CompletedTask;
    }

    public Task DeleteInputAsync(string inputPath, CancellationToken cancellationToken = default)
    {
        DeletedInputPaths.Add(inputPath);
        return Task.CompletedTask;
    }

    public Task DeleteProcessingCopyAsync(string processingPath, CancellationToken cancellationToken = default)
    {
        DeletedProcessingCopies.Add(processingPath);
        return Task.CompletedTask;
    }

    public Task<long> GetAvailableFreeSpaceAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(long.MaxValue);
}

internal class TrackingKeyAccessProvider : IKeyAccessProvider
{
    private readonly IKeyAccessProvider _inner;
    private readonly Action _onCall;

    public TrackingKeyAccessProvider(IKeyAccessProvider inner, Action onCall)
    {
        _inner = inner;
        _onCall = onCall;
    }

    public async Task<KeyAccessResult> SelectKeyAsync(SigningTarget target, CancellationToken cancellationToken = default)
    {
        _onCall();
        return await _inner.SelectKeyAsync(target, cancellationToken);
    }
}

internal sealed class SequencedKeyAccessProvider : IKeyAccessProvider
{
    private readonly Queue<KeyAccessResult> _results;

    public SequencedKeyAccessProvider(params KeyAccessResult[] results)
    {
        _results = new Queue<KeyAccessResult>(results);
    }

    public int CallCount { get; private set; }

    public Task<KeyAccessResult> SelectKeyAsync(SigningTarget target, CancellationToken cancellationToken = default)
    {
        CallCount++;
        return Task.FromResult(_results.Dequeue());
    }
}

/// <summary>
/// Test-only permission decision: a real permission, certificate and token pair
/// (real code-signing DER) whose exact target is the only authorized identity.
/// Pipeline unit tests isolate scanner/tool behaviour with this fake; security and
/// integration tests must use the real authorization service.
/// </summary>
internal sealed class ThrowingAuthorization : ISigningPermissionAuthorizationService
{
    public Task<SigningPermissionDecision> AuthorizeAsync(
        Guid assignmentId,
        Guid? userId,
        Guid? apiClientId,
        CancellationToken cancellationToken = default)
        => throw new IOException("Simulated authorization-store failure.");

    public Task<SigningPermissionDecision> AuthorizeJobAsync(
        SigningJob job,
        CancellationToken cancellationToken = default)
        => throw new IOException("Simulated authorization-store failure.");
}

internal sealed class DenyAfterCallsAuthorization(
    TestSigningPermissionAuthorization inner,
    int denyAtCall) : ISigningPermissionAuthorizationService
{
    private int _calls;

    public Task<SigningPermissionDecision> AuthorizeAsync(
        Guid assignmentId, Guid? userId, Guid? apiClientId, CancellationToken cancellationToken = default)
        => Task.FromResult(inner.AuthorizeAsync(assignmentId, userId, apiClientId, cancellationToken).Result);

    public Task<SigningPermissionDecision> AuthorizeJobAsync(
        SigningJob job, CancellationToken cancellationToken = default)
    {
        _calls++;
        return _calls >= denyAtCall
            ? Task.FromResult(SigningPermissionDecision.Denied())
            : inner.AuthorizeJobAsync(job, cancellationToken);
    }
}

internal sealed class TestSigningPermissionAuthorization : ISigningPermissionAuthorizationService
{
    private readonly SigningPermissionDecision _decision;

    public TestSigningPermissionAuthorization()
    {
        // Rehydrate through a real context so the certificate's RegisteredToken navigation is
        // populated exactly as the production authorization service returns it.
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"test-permission-{Guid.NewGuid():N}").Options;
        using var db = new SealForgeDbContext(options);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var permission = SigningTestInventory.Permission(certificate, Guid.NewGuid());
        db.AddRange(token, certificate, permission);
        db.SaveChanges();
        Token = token;
        Certificate = db.TokenCertificates.Include(c => c.RegisteredToken).Single();
        Permission = permission;
        _decision = new(Permission, Certificate);
    }

    public RegisteredToken Token { get; }
    public TokenCertificate Certificate { get; }
    public SigningAssignment Permission { get; }
    public SigningTarget Target => _decision.Target!;

    public Task<SigningPermissionDecision> AuthorizeAsync(Guid assignmentId, Guid? userId, Guid? apiClientId, CancellationToken cancellationToken = default)
        => Task.FromResult(_decision);

    public Task<SigningPermissionDecision> AuthorizeJobAsync(SigningJob job, CancellationToken cancellationToken = default)
        => Task.FromResult(_decision);
}
