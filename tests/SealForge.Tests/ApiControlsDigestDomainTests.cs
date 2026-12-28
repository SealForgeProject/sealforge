using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;
using SealForge.Infrastructure.Storage;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

public sealed class OutputDigestDomainTests
{
    private static readonly string ValidHash =
        Convert.ToHexStringLower(SHA256.HashData("signed-bytes"u8.ToArray()));

    [Fact]
    public void MarkReadyForDownload_StoresValidHashAndRejectsInvalidHash()
    {
        var job = ProcessingJob();

        job.MarkReadyForDownload("output/ref", ValidHash);

        Assert.Equal(ValidHash, job.OutputSha256);

        Assert.Throws<ArgumentException>(() => ProcessingJob().MarkReadyForDownload("output/ref", ValidHash.ToUpperInvariant()));
        Assert.Throws<ArgumentException>(() => ProcessingJob().MarkReadyForDownload("output/ref", "abc"));
    }

    [Fact]
    public void FailAfterPublishDenial_ClearsOutputReferenceAndDigest()
    {
        var job = ProcessingJob();
        job.MarkReadyForDownload("output/ref", ValidHash);

        job.FailAfterPublishDenial("Permission revoked", "PERMISSION_REVOKED");

        Assert.Null(job.OutputArtifactReference);
        Assert.Null(job.OutputSha256);
        Assert.False(job.IsDownloadable);
    }

    [Fact]
    public void ClearOutputArtifactReference_AlsoClearsDigest()
    {
        var job = ProcessingJob();
        job.MarkReadyForDownload("output/ref", ValidHash);

        job.ClearOutputArtifactReference();

        Assert.Null(job.OutputArtifactReference);
        Assert.Null(job.OutputSha256);
    }

    [Fact]
    public void RecoverVerifiedOutput_StoresDigestForReadyJob()
    {
        var job = ProcessingJob();

        job.RecoverVerifiedOutput("output/recovered", ValidHash);

        Assert.Equal(SigningJobStatus.ReadyForDownload, job.Status);
        Assert.Equal(ValidHash, job.OutputSha256);
    }

    [Fact]
    public void StatusResponse_ExposesOutputSha256OnlyWhenReadyUnexpiredAndValid()
    {
        var now = DateTimeOffset.UtcNow;
        var ready = ProcessingJob();
        ready.MarkReadyForDownload("output/ref", ValidHash);

        var status = SigningJobStatusResponse.FromStatus(ready, now);
        Assert.Equal(ValidHash, status.OutputSha256);

        var json = JsonSerializer.Serialize(status, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.Contains("\"outputSha256\":", json);

        ready.SetArtifactExpiry(now.AddSeconds(-1));
        var expiredStatus = SigningJobStatusResponse.FromStatus(ready, now);
        Assert.Null(expiredStatus.OutputSha256);
        Assert.DoesNotContain("outputSha256", JsonSerializer.Serialize(expiredStatus, new JsonSerializerOptions(JsonSerializerDefaults.Web)));

        ready.SetArtifactExpiry(now.AddMinutes(10));
        ready.ClearOutputArtifactReference();
        Assert.Null(SigningJobStatusResponse.FromStatus(ready, now).OutputSha256);

        var pending = new SigningJob("pending.exe", ArtifactType.Exe);
        pending.Enqueue();
        Assert.Null(SigningJobStatusResponse.FromStatus(pending, now).OutputSha256);
    }

    [Fact]
    public void SubmitAndCancelResponses_NeverExposeDigest()
    {
        var job = ProcessingJob();
        job.MarkReadyForDownload("output/ref", ValidHash);

        Assert.Null(SigningJobStatusResponse.FromJob(job).OutputSha256);
        Assert.Null(SigningJobStatusResponse.FromSubmission(job).OutputSha256);
    }

    [Fact]
    public void LegacyJobWithoutDigest_StatusOmitsTheField()
    {
        var job = ProcessingJob();
        job.MarkReadyForDownload("output/ref");

        var response = SigningJobStatusResponse.FromStatus(job, DateTimeOffset.UtcNow);

        Assert.Null(response.OutputSha256);
        var json = JsonSerializer.Serialize(response, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.DoesNotContain("outputSha256", json);
    }

    [Fact]
    public async Task ProcessorNormalFlow_RecordsDigestOfVerifiedOutputInCompletionMetadata()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/fake-ref");
        job.Enqueue();
        job.StartProcessing();
        var storage = new FakeArtifactStorage();
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            new FakeSigningTool(success: true, timestampSucceeded: true),
            new FakeVerificationTool(isSigned: true),
            storage,
            new TestSigningPermissionAuthorization());

        var result = await processor.ProcessAsync(
            job, new KeyAccessState("key-digest", "Digest Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        Assert.NotNull(job.OutputSha256);
        Assert.Equal(64, job.OutputSha256!.Length);
        var outputBytes = await File.ReadAllBytesAsync(storage.PreparedPaths[0]);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(outputBytes)), job.OutputSha256);
        Assert.Equal(job.OutputSha256, job.CompletionMetadata!["fileHash"]);
    }

    [Fact]
    public async Task Recovery_RecordsDigestOfPublishedRecoveredOutput()
    {
        var root = Directory.CreateTempSubdirectory("stale-digest-");
        try
        {
            var options = new DbContextOptionsBuilder<SealForgeDbContext>()
                .UseSealForgeInMemoryDatabase($"stale-recovery-digest-{Guid.NewGuid():N}").Options;
            await using var db = new SealForgeDbContext(options);
            var authorization = new TestSigningPermissionAuthorization();
            var storage = new LocalArtifactStorage(root.FullName);
            await using var input = new MemoryStream("unsigned-input"u8.ToArray());
            var inputReference = await storage.StoreInputAsync(input, "test.exe", CancellationToken.None);
            var job = new SigningJob("test.exe", ArtifactType.Exe);
            job.SetInputArtifactReference(inputReference);
            job.BindPermission(authorization.Permission, authorization.Certificate, authorization.Token);
            job.Enqueue();
            Assert.True(job.TryAcquireLease("worker-1", TimeSpan.FromMilliseconds(-1)));
            job.StartProcessing();
            db.SigningJobs.Add(job);
            await db.SaveChangesAsync();
            var copyPath = await storage.CreateProcessingCopyAsync(inputReference, job.Id.ToString("N"), CancellationToken.None);
            await File.WriteAllTextAsync(copyPath, "recovered-signed-output");
            File.Delete(Path.Combine(root.FullName, inputReference));

            var service = new StaleProcessingJobRecoveryService(
                db, storage, new FakeVerificationTool(true), authorization,
                new FakeLogger<StaleProcessingJobRecoveryService>(), new TestDatabaseLockService());

            Assert.Equal(1, await service.RecoverAsync(CancellationToken.None));
            Assert.Equal(SigningJobStatus.ReadyForDownload, job.Status);
            Assert.NotNull(job.OutputSha256);
            var outputPath = Path.Combine(root.FullName, job.OutputArtifactReference!);
            var bytes = await File.ReadAllBytesAsync(outputPath);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(bytes)), job.OutputSha256);
            var recoveryAudit = await db.AuditEvents.SingleAsync(e => e.EventType == AuditEventTypes.SigningRecovered);
            Assert.Contains(job.OutputSha256!, recoveryAudit.SanitizedData);
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    private static SigningJob ProcessingJob()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        return job;
    }
}

public sealed class NupkgAssignmentLimitTests
{
    [Fact]
    public void Resolver_UsesAssignmentPerFieldOverridesAndClampsToHardCeilings()
    {
        var runtime = RuntimeConfigurationSnapshot.Defaults with
        {
            NupkgInnerMaxEntries = 1000,
            NupkgInnerMaxTargets = 64,
            NupkgInnerMaxEntryMiB = 512,
            NupkgInnerMaxTotalMiB = 1024
        };
        var assignment = new SigningAssignment("p");
        assignment.Configure("p", Guid.NewGuid(), null, Guid.NewGuid(), true,
            nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 2, MaxTotalMiB: 2048));

        var resolution = NupkgInnerLimitResolution.Resolve(runtime, assignment);

        Assert.Equal(1000, resolution.MaxEntries.Value);
        Assert.Equal(NupkgInnerLimitSource.System, resolution.MaxEntries.Source);
        Assert.Equal(2, resolution.MaxTargets.Value);
        Assert.Equal(NupkgInnerLimitSource.Permission, resolution.MaxTargets.Source);
        Assert.Equal(512, resolution.MaxEntryMiB.Value);
        Assert.Equal(NupkgInnerLimitSource.System, resolution.MaxEntryMiB.Source);
        Assert.Equal(2048, resolution.MaxTotalMiB.Value);
        Assert.Equal(NupkgInnerLimitSource.Permission, resolution.MaxTotalMiB.Source);
        Assert.Equal(2, resolution.CustomizedCount);
    }

    [Fact]
    public void Assignment_NumericChangePreservesRevisionWhilePolicyChangeBumpsIt()
    {
        var assignment = new SigningAssignment("p");
        assignment.Configure("p", Guid.NewGuid(), null, Guid.NewGuid(), true);
        var initialRevision = assignment.Revision;
        var initialVersion = assignment.ConfigurationVersion;

        assignment.Configure("p", assignment.UserId, null, assignment.TokenCertificateId, true,
            nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 96));

        Assert.Equal(initialRevision, assignment.Revision);
        Assert.True(assignment.ConfigurationVersion > initialVersion);
        Assert.Equal(96, assignment.NupkgInnerMaxTargets);

        assignment.Configure("p", assignment.UserId, null, assignment.TokenCertificateId, true,
            requiresAdminApproval: false,
            nupkgInnerLimitPolicy: NupkgInnerLimitPolicy.RequireAdminApproval,
            nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 96));

        Assert.NotEqual(initialRevision, assignment.Revision);
        Assert.Equal(96, assignment.NupkgInnerMaxTargets);
    }

    [Fact]
    public void Assignment_TransferClearsOldPrincipalThresholds_ButDisableAndTokenChangePreserve()
    {
        var userId = Guid.NewGuid();
        var assignment = new SigningAssignment("p");
        assignment.Configure("p", userId, null, Guid.NewGuid(), true,
            nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxEntries: 500, MaxTargets: 96));
        var oldCertificate = assignment.TokenCertificateId;

        assignment.Configure("p", userId, null, Guid.NewGuid(), false, nupkgInnerLimitPolicy: NupkgInnerLimitPolicy.RequireAdminApproval);
        Assert.Equal(500, assignment.NupkgInnerMaxEntries);
        Assert.Equal(96, assignment.NupkgInnerMaxTargets);

        assignment.Configure("p", null, Guid.NewGuid(), oldCertificate, true,
            nupkgInnerLimitOverrides: assignment.GetNupkgInnerLimitOverrides());

        Assert.Null(assignment.NupkgInnerMaxEntries);
        Assert.Null(assignment.NupkgInnerMaxTargets);
    }

    [Fact]
    public void Assignment_RejectsOutOfRangeThresholds()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new SigningAssignment("p").Configure(
            "p", Guid.NewGuid(), null, Guid.NewGuid(), true,
            nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 257)));
    }
}
