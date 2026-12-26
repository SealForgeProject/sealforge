using Microsoft.EntityFrameworkCore;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Domain.Security;
using SealForge.Infrastructure.Persistence;
using Xunit;

namespace SealForge.Tests;

public sealed class VstoProcessorTests
{
    [Fact]
    public async Task ProcessAsync_VstoSuccess_UsesVstoPipelineAndMarksReady()
    {
        var authorization = CreateAuthorization(supportsVsto: true);
        var job = CreateJob(authorization);
        var storage = new FakeArtifactStorage();
        var audit = new RecordingAuditService();
        var jSign = new FakeSigningTool(success: true, timestampSucceeded: true);
        var jVerify = new FakeVerificationTool(isSigned: true);
        var vstoSign = new FakeVstoSigningTool(authorization.Target);
        var vstoVerify = new FakeVstoVerificationTool(isSigned: true);
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            jSign,
            jVerify,
            storage,
            authorization,
            audit,
            vstoSigningTool: vstoSign,
            vstoVerificationTool: vstoVerify);

        var result = await processor.ProcessAsync(
            job, new KeyAccessState("vsto-key", "VSTO Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        Assert.True(job.IsDownloadable);
        Assert.Equal(1, vstoSign.CallCount);
        Assert.Equal(1, vstoVerify.CallCount);
        Assert.Equal(0, jSign.SignCallCount);
        Assert.Contains(audit.AuditRecords, record => record.EventType == AuditEventTypes.SigningSucceeded);
        Assert.Contains(audit.AuditRecords, record => record.EventType == AuditEventTypes.TimestampSucceeded);
        Assert.Contains(audit.AuditRecords, record => record.EventType == AuditEventTypes.VerificationSucceeded);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MatchesJob_VstoRequiresSupportsVsto(bool supportsVsto)
    {
        var authorization = CreateAuthorization(supportsVsto);
        var job = CreateJob(authorization);

        Assert.Equal(supportsVsto, authorization.Decision.MatchesJob(job));
    }

    [Fact]
    public async Task ProcessAsync_VstoPreflightFailure_FailsWithoutTouchingTokenAgain()
    {
        var authorization = CreateAuthorization(supportsVsto: true);
        var job = CreateJob(authorization);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var audit = new RecordingAuditService();
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            keyAccess,
            new FakeSigningTool(success: true, timestampSucceeded: true),
            new FakeVerificationTool(isSigned: true),
            new FakeArtifactStorage(),
            authorization,
            audit,
            vstoSigningTool: new FakeVstoSigningTool(
                authorization.Target,
                success: false,
                stage: VstoSigningStage.Preflight,
                errorCode: SigningErrorCode.VSTO_BUNDLE_INVALID),
            vstoVerificationTool: new FakeVstoVerificationTool(isSigned: true));

        var result = await processor.ProcessAsync(
            job, new KeyAccessState("vsto-preflight", "VSTO Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal(SigningErrorCode.VSTO_BUNDLE_INVALID.ToString(), job.ErrorCode);
        Assert.Equal(0, keyAccess.CallCount);
        Assert.Contains(audit.AuditRecords, record => Convert.ToString(record.Metadata?["stage"]) == "VstoPreflight");
    }

    [Fact]
    public async Task ProcessAsync_VstoTimestampFailure_RecordsTimestampStage()
    {
        var authorization = CreateAuthorization(supportsVsto: true);
        var job = CreateJob(authorization);
        var audit = new RecordingAuditService();
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            new FakeSigningTool(success: true, timestampSucceeded: true),
            new FakeVerificationTool(isSigned: true),
            new FakeArtifactStorage(),
            authorization,
            audit,
            vstoSigningTool: new FakeVstoSigningTool(
                authorization.Target,
                success: false,
                stage: VstoSigningStage.Timestamp,
                errorCode: SigningErrorCode.VSTO_TIMESTAMP_FAILED),
            vstoVerificationTool: new FakeVstoVerificationTool(isSigned: true));

        var result = await processor.ProcessAsync(job, new KeyAccessState("vsto-tsa", "VSTO Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal(SigningErrorCode.VSTO_TIMESTAMP_FAILED.ToString(), job.ErrorCode);
        Assert.Contains(audit.AuditRecords, record =>
            record.EventType == AuditEventTypes.TimestampFailed && Convert.ToString(record.Metadata?["stage"]) == "VstoTimestamp");
    }

    [Fact]
    public async Task ProcessAsync_VstoVerificationFailure_NotDownloadable()
    {
        var authorization = CreateAuthorization(supportsVsto: true);
        var job = CreateJob(authorization);
        var audit = new RecordingAuditService();
        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            new FakeSigningTool(success: true, timestampSucceeded: true),
            new FakeVerificationTool(isSigned: true),
            new FakeArtifactStorage(),
            authorization,
            audit,
            vstoSigningTool: new FakeVstoSigningTool(authorization.Target),
            vstoVerificationTool: new FakeVstoVerificationTool(
                isSigned: false, message: "bad manifest", errorCode: SigningErrorCode.VSTO_VERIFICATION_FAILED));

        var result = await processor.ProcessAsync(job, new KeyAccessState("vsto-verify", "VSTO Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.False(job.IsDownloadable);
        Assert.Null(job.OutputArtifactReference);
        Assert.Contains(audit.AuditRecords, record =>
            record.EventType == AuditEventTypes.VerificationFailed && Convert.ToString(record.Metadata?["stage"]) == "VstoVerify");
    }

    private static SigningJob CreateJob(TestVstoAuthorization authorization)
    {
        var job = new SigningJob("TestAddin.vsto.zip", ArtifactType.Vsto);
        job.BindPermission(authorization.Permission, authorization.Certificate, authorization.Token);
        job.SetInputArtifactReference("input/fake-vsto");
        job.Enqueue();
        job.StartProcessing();
        return job;
    }

    private static TestVstoAuthorization CreateAuthorization(bool supportsVsto)
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseInMemoryDatabase($"vsto-permission-{Guid.NewGuid():N}").Options;
        using var db = new SealForgeDbContext(options);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var userId = Guid.NewGuid();
        var permission = new SigningAssignment("VSTO Release");
        permission.Configure(
            "VSTO Release", userId, null, certificate.Id, true,
            nupkgInnerLimitPolicy: NupkgInnerLimitPolicy.Reject,
            supportsVsto: supportsVsto);
        db.AddRange(token, certificate, permission);
        db.SaveChanges();
        var loadedCertificate = db.TokenCertificates.Include(item => item.RegisteredToken).Single();
        return new TestVstoAuthorization(token, loadedCertificate, permission);
    }

    private sealed class TestVstoAuthorization : ISigningPermissionAuthorizationService
    {
        public TestVstoAuthorization(RegisteredToken token, TokenCertificate certificate, SigningAssignment permission)
        {
            Token = token;
            Certificate = certificate;
            Permission = permission;
            Decision = new SigningPermissionDecision(permission, certificate);
        }

        public RegisteredToken Token { get; }
        public TokenCertificate Certificate { get; }
        public SigningAssignment Permission { get; }
        public SigningPermissionDecision Decision { get; }
        public SigningTarget Target => Decision.Target!;

        public Task<SigningPermissionDecision> AuthorizeAsync(
            Guid assignmentId, Guid? userId, Guid? apiClientId, CancellationToken cancellationToken = default)
            => Task.FromResult(Decision);

        public Task<SigningPermissionDecision> AuthorizeJobAsync(
            SigningJob job, CancellationToken cancellationToken = default)
            => Task.FromResult(Decision.MatchesJob(job) ? Decision : SigningPermissionDecision.Denied());
    }

    private sealed class FakeVstoSigningTool : IVstoSigningTool
    {
        private readonly SigningTarget _target;
        private readonly bool _success;
        private readonly VstoSigningStage _stage;
        private readonly SigningErrorCode? _errorCode;

        public FakeVstoSigningTool(
            SigningTarget target,
            bool success = true,
            VstoSigningStage stage = VstoSigningStage.Sign,
            SigningErrorCode? errorCode = null)
        {
            _target = target;
            _success = success;
            _stage = stage;
            _errorCode = errorCode;
        }

        public int CallCount { get; private set; }

        public Task<VstoSigningResult> SignAsync(
            string filePath, SigningTarget target, CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult(_success
                ? new VstoSigningResult(
                    filePath, true, CertificateThumbprint: _target.CertificateThumbprint,
                    CertificateFingerprint: _target.CertificateFingerprint, KeyId: _target.KeyId,
                    TimestampUrl: _target.TimestampUrl)
                : new VstoSigningResult(
                    filePath, false, _stage, "fake vsto failure", _errorCode));
        }
    }

    private sealed class FakeVstoVerificationTool : IVstoVerificationTool
    {
        private readonly bool _isSigned;
        private readonly string? _message;
        private readonly SigningErrorCode? _errorCode;

        public FakeVstoVerificationTool(
            bool isSigned, string? message = null, SigningErrorCode? errorCode = null)
        {
            _isSigned = isSigned;
            _message = message;
            _errorCode = errorCode;
        }

        public int CallCount { get; private set; }

        public Task<VerificationResult> VerifyAsync(
            string filePath, string expectedCertificateFingerprint, CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult(new VerificationResult(
                filePath, _isSigned, _isSigned ? null : _message, _errorCode));
        }
    }
}
