using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Tests;

/// <summary>
/// P4: the worker pipeline signs selected package-internal files, verifies them,
/// repacks, and only then signs the outer package. An already-signed input must
/// fail before any token access.
/// </summary>
public sealed class NupkgInnerSigningProcessorTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sf-nupkg-processor", Guid.NewGuid().ToString("N"));

    public NupkgInnerSigningProcessorTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
    }

    private static SigningJob NupkgJob(ArtifactType inner, TimeSpan? lease = null)
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerArtifacts(inner);
        job.SetInputArtifactReference("input/package.nupkg");
        job.Enqueue();
        if (lease is { } duration)
            job.TryAcquireLease("worker-test", duration);
        job.StartProcessing();
        return job;
    }

    private static SigningJob NupkgEntryJob(IReadOnlyList<string> entries, TimeSpan? lease = null)
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerEntries(entries);
        job.SetInputArtifactReference("input/package.nupkg");
        job.Enqueue();
        if (lease is { } duration)
            job.TryAcquireLease("worker-test", duration);
        job.StartProcessing();
        return job;
    }

    private SigningJobProcessor Processor(
        PackageStorage storage,
        FakeKeyAccessProvider keyAccess,
        ISigningTool signingTool,
        IVerificationTool verificationTool) =>
        new(new FakeArtifactScanner(ScannerStatus.Skipped),
            keyAccess,
            signingTool,
            verificationTool,
            storage,
            new TestSigningPermissionAuthorization(),
            new RecordingAuditService(),
            secretFileLeaseProvider: null,
            nupkgPreflight: new NupkgInnerSigningPreflight(),
            nupkgLimits: NupkgInnerSigningLimits.Default,
            nupkgWorkspaceRoot: Path.Combine(_root, "workspace"),
            availableFreeSpace: _ => 512L * 1024 * 1024);

    [Fact]
    public async Task InnerFiles_AreSignedAndVerifiedBeforeTheOuterPackage()
    {
        var package = NupkgFixture.WritePackage(_root,
            NupkgFixture.Nuspec(),
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: false)));
        var before = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(package)));

        var job = NupkgJob(ArtifactType.Exe | ArtifactType.Dll);
        var storage = new PackageStorage(package, storedCopyDirectory: Path.Combine(_root, "stored"));
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new RecordingSigningTool();
        var verificationTool = new RecordingVerificationTool();
        var keyAccessState = new KeyAccessState("key-nupkg", "Test Key");

        var result = await Processor(storage, keyAccess, signingTool, verificationTool)
            .ProcessAsync(job, keyAccessState, CancellationToken.None);

        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        Assert.Equal(
            [ArtifactType.Dll, ArtifactType.Exe, ArtifactType.Nupkg],
            signingTool.SignCalls.Select(call => call.Type).ToArray());
        Assert.EndsWith(".nupkg", signingTool.SignCalls[^1].Path, StringComparison.Ordinal);
        Assert.Equal(
            [ArtifactType.Dll, ArtifactType.Exe, ArtifactType.Nupkg],
            verificationTool.VerifyCalls.Select(call => call.Type).ToArray());
        // Key validation belongs to the ISigningTool contract; the processor
        // now re-authorizes permission only and does not open the token twice.
        Assert.Equal(0, keyAccess.CallCount);
        Assert.NotNull(storage.StoredCopyPath);
        Assert.NotEqual(package, storage.StoredCopyPath);
        Assert.NotNull(storage.LastProcessingPath);
        Assert.NotEqual(package, storage.LastProcessingPath);
        using (var stableCopy = ZipFile.OpenRead(storage.LastProcessingPath!))
        {
            Assert.True(ReadEntry(stableCopy, "lib/A.dll").AsSpan().EndsWith("-signed"u8));
            Assert.True(ReadEntry(stableCopy, "tools/wix.exe").AsSpan().EndsWith("-signed"u8));
        }

        // Selected entries carry the signed bytes; the uploaded package is untouched.
        using (var rebuilt = ZipFile.OpenRead(storage.StoredCopyPath!))
        {
            Assert.True(ReadEntry(rebuilt, "lib/A.dll").AsSpan().EndsWith("-signed"u8));
            Assert.True(ReadEntry(rebuilt, "tools/wix.exe").AsSpan().EndsWith("-signed"u8));
        }

        var after = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(package)));
        Assert.Equal(before, after);
    }

    [Fact]
    public async Task SnapshotLimits_OverrideRuntimeDefaultsAndEnforceCapturedThreshold()
    {
        var package = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("lib/B.dll", NupkgFixture.PortableExecutable(withSignature: false)));
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerEntries(["lib/A.dll", "lib/B.dll"]);
        job.RecordNupkgInnerLimits(100, 1, 512, 1024);
        job.SetInputArtifactReference("input/package.nupkg");
        job.Enqueue();
        job.StartProcessing();
        var storage = new PackageStorage(package, storedCopyDirectory: Path.Combine(_root, "stored-snapshot"));
        var signingTool = new RecordingSigningTool();

        var result = await Processor(storage, new FakeKeyAccessProvider(success: true),
                signingTool, new RecordingVerificationTool())
            .ProcessAsync(job, new KeyAccessState("key-snapshot", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal("NUPKG_INNER_LIMIT_EXCEEDED", job.ErrorCode);
        Assert.Empty(signingTool.SignCalls);
    }

    [Fact]
    public async Task UploadedInput_IsNotDeletedBeforeTheWorkerPersistsTheJob()
    {
        var package = NupkgFixture.WritePackage(_root,
            NupkgFixture.Nuspec(),
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var job = NupkgJob(ArtifactType.Dll);
        var storage = new PackageStorage(package, storedCopyDirectory: Path.Combine(_root, "stored-input"));

        var result = await Processor(storage, new FakeKeyAccessProvider(success: true),
                new RecordingSigningTool(), new RecordingVerificationTool())
            .ProcessAsync(job, new KeyAccessState("key-input-cleanup", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        Assert.DoesNotContain(package, storage.DeletedInputPaths);
        Assert.DoesNotContain(storage.StoredSourcePath!, storage.DeletedInputPaths);
    }

    [Fact]
    public async Task CancellationInsideTheInnerStage_RemovesTheWorkspace()
    {
        var package = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));
        var workspaceRoot = Path.Combine(_root, "workspace");
        var job = NupkgJob(ArtifactType.Dll);
        var storage = new PackageStorage(package);

        var processor = new SigningJobProcessor(
            new FakeArtifactScanner(ScannerStatus.Skipped),
            new FakeKeyAccessProvider(success: true),
            new ThrowingSigningTool(),
            new RecordingVerificationTool(),
            storage,
            new TestSigningPermissionAuthorization(),
            new RecordingAuditService(),
            secretFileLeaseProvider: null,
            nupkgPreflight: new NupkgInnerSigningPreflight(),
            nupkgLimits: NupkgInnerSigningLimits.Default,
            nupkgWorkspaceRoot: workspaceRoot,
            availableFreeSpace: _ => 512L * 1024 * 1024);

        var result = await processor.ProcessAsync(
            job, new KeyAccessState("key-cancel", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.False(Directory.Exists(workspaceRoot) &&
                     Directory.EnumerateDirectories(workspaceRoot).Any(),
            "The inner workspace must be removed when the stage aborts.");
    }

    [Fact]
    public async Task ExtensionMode_PreservesSignedFilesAndSignsUnsignedFiles()
    {
        var signedBytes = NupkgFixture.PortableExecutable(withSignature: true);
        var package = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/wix.exe", signedBytes));

        var job = NupkgJob(ArtifactType.Exe | ArtifactType.Dll);
        var storage = new PackageStorage(
            package, storedCopyDirectory: Path.Combine(_root, "stored-extension"));
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new RecordingSigningTool();

        var result = await Processor(storage, keyAccess, signingTool, new RecordingVerificationTool())
            .ProcessAsync(job, new KeyAccessState("key-signed-input", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        Assert.Equal([ArtifactType.Dll, ArtifactType.Nupkg],
            signingTool.SignCalls.Select(call => call.Type).ToArray());
        using var rebuilt = ZipFile.OpenRead(storage.StoredCopyPath!);
        Assert.True(ReadEntry(rebuilt, "lib/A.dll").AsSpan().EndsWith("-signed"u8));
        Assert.Equal(signedBytes, ReadEntry(rebuilt, "tools/wix.exe"));
    }

    [Fact]
    public async Task AllSignedInnerFiles_FailWithNoneUnsigned()
    {
        var package = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: true)),
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: true)));

        var job = NupkgJob(ArtifactType.Exe | ArtifactType.Dll);
        var storage = new PackageStorage(package);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new RecordingSigningTool();

        var result = await Processor(storage, keyAccess, signingTool, new RecordingVerificationTool())
            .ProcessAsync(job, new KeyAccessState("key-all-signed", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal("NUPKG_INNER_NONE_UNSIGNED", job.ErrorCode);
        Assert.Equal(0, keyAccess.CallCount);
        Assert.Empty(signingTool.SignCalls);
        Assert.False(job.IsDownloadable);
    }

    [Fact]
    public async Task ExactSelection_SignsOnlyTheSelectedFilesAndPreservesOthers()
    {
        var signedBytes = NupkgFixture.PortableExecutable(withSignature: true);
        var package = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("lib/B.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/wix.exe", signedBytes));

        var job = NupkgEntryJob(["lib/A.dll"]);
        var storage = new PackageStorage(
            package, storedCopyDirectory: Path.Combine(_root, "stored-exact"));
        var signingTool = new RecordingSigningTool();

        var result = await Processor(storage, new FakeKeyAccessProvider(success: true),
                signingTool, new RecordingVerificationTool())
            .ProcessAsync(job, new KeyAccessState("key-exact", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        Assert.Equal([ArtifactType.Dll, ArtifactType.Nupkg],
            signingTool.SignCalls.Select(call => call.Type).ToArray());
        using var rebuilt = ZipFile.OpenRead(storage.StoredCopyPath!);
        Assert.True(ReadEntry(rebuilt, "lib/A.dll").AsSpan().EndsWith("-signed"u8));
        Assert.False(ReadEntry(rebuilt, "lib/B.dll").AsSpan().EndsWith("-signed"u8));
        Assert.Equal(signedBytes, ReadEntry(rebuilt, "tools/wix.exe"));
    }

    [Fact]
    public async Task ExactSelectedSignedEntry_FailsBeforeKeyAccess()
    {
        var package = NupkgFixture.WritePackage(_root,
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: true)));

        var job = NupkgEntryJob(["tools/wix.exe"]);
        var storage = new PackageStorage(package);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new RecordingSigningTool();

        var result = await Processor(storage, keyAccess, signingTool, new RecordingVerificationTool())
            .ProcessAsync(job, new KeyAccessState("key-exact-signed", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal("NUPKG_INNER_ALREADY_SIGNED", job.ErrorCode);
        Assert.Equal(0, keyAccess.CallCount);
        Assert.Empty(signingTool.SignCalls);
    }

    [Fact]
    public async Task AlreadySignedPackage_FailsWithItsOwnCode()
    {
        var package = NupkgFixture.WritePackage(_root,
            (".signature.p7s", Encoding.ASCII.GetBytes("signature")),
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var job = NupkgJob(ArtifactType.Dll);
        var storage = new PackageStorage(package);
        var keyAccess = new FakeKeyAccessProvider(success: true);

        var result = await Processor(storage, keyAccess, new RecordingSigningTool(), new RecordingVerificationTool())
            .ProcessAsync(job, new KeyAccessState("key-signed-pkg", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal("NUPKG_ALREADY_SIGNED", job.ErrorCode);
        Assert.Equal(0, keyAccess.CallCount);
    }

    [Fact]
    public async Task InnerVerificationFailure_StopsBeforeTheOuterSignature()
    {
        var package = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var job = NupkgJob(ArtifactType.Dll);
        var storage = new PackageStorage(package);
        var signingTool = new RecordingSigningTool();
        var verificationTool = new RecordingVerificationTool(
            isSigned: type => type == ArtifactType.Nupkg);

        var result = await Processor(storage, new FakeKeyAccessProvider(success: true), signingTool, verificationTool)
            .ProcessAsync(job, new KeyAccessState("key-inner-verify", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Single(signingTool.SignCalls);
        Assert.Equal(ArtifactType.Dll, signingTool.SignCalls[0].Type);
        Assert.Null(storage.StoredSourcePath);
        Assert.False(job.IsDownloadable);
    }

    [Fact]
    public async Task ExpiredLease_FailsWithTimeoutWithoutTouchingThePackage()
    {
        var package = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        // TryAcquireLease with zero duration leaves an already expired lease.
        var job = NupkgJob(ArtifactType.Dll, lease: TimeSpan.Zero);
        var storage = new PackageStorage(package);
        var keyAccess = new FakeKeyAccessProvider(success: true);

        var result = await Processor(storage, keyAccess, new RecordingSigningTool(), new RecordingVerificationTool())
            .ProcessAsync(job, new KeyAccessState("key-lease", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.Failed, result);
        Assert.Equal("NUPKG_INNER_TIMEOUT", job.ErrorCode);
        Assert.Equal(0, keyAccess.CallCount);
    }

    [Fact]
    public async Task PackageOnlyJob_KeepsTheSingleOuterSignatureFlow()
    {
        var package = NupkgFixture.WritePackage(_root,
            NupkgFixture.Nuspec(),
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: true)));

        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SetInputArtifactReference("input/package.nupkg");
        job.Enqueue();
        job.StartProcessing();

        var storage = new PackageStorage(package, storeSource: true);
        var keyAccess = new FakeKeyAccessProvider(success: true);
        var signingTool = new RecordingSigningTool();

        var result = await Processor(storage, keyAccess, signingTool, new RecordingVerificationTool())
            .ProcessAsync(job, new KeyAccessState("key-package-only", "Test Key"), CancellationToken.None);

        Assert.Equal(SigningJobStatus.ReadyForDownload, result);
        var call = Assert.Single(signingTool.SignCalls);
        Assert.Equal(ArtifactType.Nupkg, call.Type);
        Assert.NotNull(storage.LastProcessingPath);
        Assert.Equal(storage.LastProcessingPath, call.Path);
        Assert.NotEqual(package, call.Path);
        Assert.Equal(0, keyAccess.CallCount);
    }

    private static byte[] ReadEntry(ZipArchive archive, string name)
    {
        using var stream = archive.GetEntry(name)!.Open();
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }

    private sealed class PackageStorage : IArtifactStorage
    {
        private readonly string _packagePath;
        private readonly string? _storedCopyDirectory;

        public PackageStorage(string packagePath, bool storeSource = false, string? storedCopyDirectory = null)
        {
            _packagePath = packagePath;
            _storedCopyDirectory = storedCopyDirectory;
        }

        public string? StoredSourcePath { get; private set; }

        public string? StoredCopyPath { get; private set; }

        public string? LastProcessingPath { get; private set; }

        public List<string> DeletedInputPaths { get; } = [];

        public Task<string> PrepareForProcessingAsync(string artifactReference, CancellationToken cancellationToken = default)
            => Task.FromResult(_packagePath);

        public Task<string> CreateProcessingCopyAsync(
            string artifactReference,
            string? processingKey = null,
            CancellationToken cancellationToken = default)
        {
            var directory = Path.Combine(Path.GetDirectoryName(_packagePath)!, "processing");
            Directory.CreateDirectory(directory);
            var name = (processingKey ?? Guid.NewGuid().ToString("N")) + Path.GetExtension(_packagePath);
            LastProcessingPath = Path.Combine(directory, name);
            File.Copy(_packagePath, LastProcessingPath, overwrite: true);
            return Task.FromResult(LastProcessingPath);
        }

        public Task DeleteProcessingCopyAsync(string processingPath, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task<string> StoreAsync(string sourcePath, string category, CancellationToken cancellationToken = default)
        {
            StoredSourcePath = sourcePath;
            if (_storedCopyDirectory is not null)
            {
                Directory.CreateDirectory(_storedCopyDirectory);
                StoredCopyPath = Path.Combine(_storedCopyDirectory, $"stored-{Guid.NewGuid():N}.nupkg");
                File.Copy(sourcePath, StoredCopyPath);
            }

            return Task.FromResult("output/repacked.nupkg");
        }

        public Task DeleteInputAsync(string inputPath, CancellationToken cancellationToken = default)
        {
            DeletedInputPaths.Add(inputPath);
            return Task.CompletedTask;
        }

        public Task DeleteAsync(string artifactReference, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task<Stream> RetrieveAsync(string artifactReference, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<string> StoreInputAsync(Stream stream, string fileName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<long> GetAvailableFreeSpaceAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(512L * 1024 * 1024);
    }

    private sealed class RecordingSigningTool : ISigningTool
    {
        public List<(string Path, ArtifactType Type)> SignCalls { get; } = [];

        public ArtifactType SupportedArtifacts => ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

        public Task<SigningResult> SignAsync(
            string filePath, ArtifactType artifactType, SigningTarget target,
            CancellationToken cancellationToken = default)
        {
            SignCalls.Add((filePath, artifactType));
            if (artifactType != ArtifactType.Nupkg)
                File.AppendAllText(filePath, "-signed");

            return Task.FromResult(new SigningResult(
                filePath,
                true,
                CertificateThumbprint: target.CertificateThumbprint,
                TimestampUrl: "http://tsa.example.test",
                CertificateFingerprint: target.CertificateFingerprint,
                KeyId: target.KeyId));
        }

        public Task<TimestampResult> TimestampAsync(string filePath, CancellationToken cancellationToken = default)
            => Task.FromResult(new TimestampResult(filePath, true));
    }

    private sealed class ThrowingSigningTool : ISigningTool
    {
        public ArtifactType SupportedArtifacts => ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

        public Task<SigningResult> SignAsync(
            string filePath, ArtifactType artifactType, SigningTarget target,
            CancellationToken cancellationToken = default)
            => throw new InvalidOperationException("simulated tool crash");

        public Task<TimestampResult> TimestampAsync(string filePath, CancellationToken cancellationToken = default)
            => throw new InvalidOperationException("simulated tool crash");
    }

    private sealed class RecordingVerificationTool : IVerificationTool
    {
        private readonly Func<ArtifactType, bool> _isSigned;

        public RecordingVerificationTool(Func<ArtifactType, bool>? isSigned = null)
            => _isSigned = isSigned ?? (_ => true);

        public List<(string Path, ArtifactType Type)> VerifyCalls { get; } = [];

        public ArtifactType SupportedArtifacts => ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

        public Task<VerificationResult> VerifyAsync(
            string filePath, ArtifactType artifactType, string expectedCertificateFingerprint,
            CancellationToken cancellationToken = default)
        {
            VerifyCalls.Add((filePath, artifactType));
            return Task.FromResult(new VerificationResult(
                filePath, _isSigned(artifactType), "Verification failed"));
        }
    }
}
