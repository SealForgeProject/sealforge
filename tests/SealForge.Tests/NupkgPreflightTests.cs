using System.Text;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Tests;

/// <summary>
/// P2: package content is inspected before any token access. A selected file
/// that is already signed, an already signed package, unsafe/duplicate entry
/// paths, non-PE content, and limit overruns are distinct failures.
/// </summary>
public sealed class NupkgPreflightTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sf-nupkg-preflight", Guid.NewGuid().ToString("N"));

    public NupkgPreflightTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
    }

    private static readonly NupkgInnerSigningLimits Defaults = NupkgInnerSigningLimits.Default;

    private Task<NupkgInnerSigningPreflightResult> InspectAsync(
        string path, ArtifactType types, NupkgInnerSigningLimits? limits = null) =>
        new NupkgInnerSigningPreflight().InspectAsync(path, types, limits ?? Defaults);

    private Task<NupkgInnerSigningPreflightResult> InspectEntriesAsync(
        string path, IReadOnlyList<string> entries, NupkgInnerSigningLimits? limits = null) =>
        new NupkgInnerSigningPreflight().InspectEntriesAsync(path, entries, limits ?? Defaults);

    [Fact]
    public async Task PackageOnly_IsNotApplicable()
    {
        var path = NupkgFixture.WritePackage(_root,
            NupkgFixture.Nuspec(),
            ("lib/net10.0/A.dll", NupkgFixture.PortableExecutable(withSignature: true)));

        var result = await InspectAsync(path, 0);

        Assert.Equal(NupkgInnerSigningError.NotApplicable, result.Error);
        Assert.Empty(result.SelectedEntries);
    }

    [Fact]
    public async Task CentralDirectoryEntryLimit_IsRejectedBeforePreflightEntries()
    {
        var path = NupkgFixture.WritePackage(_root,
            NupkgFixture.Nuspec(),
            ("a.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("b.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("c.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectAsync(path, ArtifactType.Dll,
            new NupkgInnerSigningLimits(MaxEntries: 2, MaxTargets: 16,
                MaxEntryBytes: 1024 * 1024, MaxTotalBytes: 4 * 1024 * 1024));

        Assert.False(result.Success);
        Assert.Equal(NupkgInnerSigningError.LimitExceeded, result.Error);
        Assert.Contains("metadata", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task UnsignedExeAndDll_AreSelectedAlongsideOtherEntries()
    {
        var path = NupkgFixture.WritePackage(_root,
            NupkgFixture.Nuspec(),
            NupkgFixture.ContentTypes(),
            ("lib/net10.0/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: false)),
            ("lib/net10.0/A.pdb", Encoding.UTF8.GetBytes("symbols")));

        var result = await InspectAsync(path, ArtifactType.Exe | ArtifactType.Dll);

        Assert.True(result.Success);
        Assert.Equal(NupkgInnerSigningError.None, result.Error);
        Assert.Equal(["lib/net10.0/A.dll", "tools/wix.exe"], result.SelectedEntries);
    }

    [Fact]
    public async Task ExtensionMatch_IsCaseInsensitive()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("TOOLS/WIX.EXE", NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectAsync(path, ArtifactType.Exe);

        Assert.True(result.Success);
        Assert.Equal(["TOOLS/WIX.EXE"], result.SelectedEntries);
    }

    [Fact]
    public async Task SelectionNarrows_WhichEntriesAreSigned()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: true)));

        var result = await InspectAsync(path, ArtifactType.Dll);

        Assert.True(result.Success);
        Assert.Equal(["lib/A.dll"], result.SelectedEntries);
    }

    [Fact]
    public async Task SignedInnerFile_IsPreservedAndUnsignedFilesAreSelected()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: true)));

        var result = await InspectAsync(path, ArtifactType.Exe | ArtifactType.Dll);

        Assert.True(result.Success);
        Assert.Equal(["lib/A.dll"], result.SelectedEntries);
        Assert.Equal(["tools/wix.exe"], result.PreservedEntries);
    }

    [Fact]
    public async Task OversizedSignedInnerFile_IsPreservedBeforeTheSizeLimit()
    {
        var signed = NupkgFixture.PortableExecutable(withSignature: true)
            .Concat(new byte[2048])
            .ToArray();
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/big-signed.exe", signed));
        var limits = new NupkgInnerSigningLimits(
            MaxEntries: 1024,
            MaxTargets: 16,
            MaxEntryBytes: 1100,
            MaxTotalBytes: 8 * 1024 * 1024);

        var result = await InspectAsync(path, ArtifactType.Exe | ArtifactType.Dll, limits);

        Assert.True(result.Success, result.Message);
        Assert.Equal(["lib/A.dll"], result.SelectedEntries);
        Assert.Equal(["tools/big-signed.exe"], result.PreservedEntries);
    }

    [Fact]
    public async Task CandidateInspection_MarksOversizedSignedFileSigned()
    {
        var signed = NupkgFixture.PortableExecutable(withSignature: true)
            .Concat(new byte[2048])
            .ToArray();
        var path = NupkgFixture.WritePackage(_root,
            ("tools/big-signed.exe", signed));
        var limits = new NupkgInnerSigningLimits(
            MaxEntries: 1024,
            MaxTargets: 16,
            MaxEntryBytes: 1100,
            MaxTotalBytes: 8 * 1024 * 1024);

        var result = await new NupkgInnerSigningPreflight()
            .InspectCandidatesAsync(path, limits);

        Assert.True(result.Success);
        Assert.Equal(NupkgInnerCandidateStatus.AlreadySigned,
            Assert.Single(result.Candidates).Status);
    }

    [Fact]
    public async Task AllSignedInnerFiles_FailAsNoneUnsigned()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: true)),
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: true)));

        var result = await InspectAsync(path, ArtifactType.Exe | ArtifactType.Dll);

        Assert.Equal(NupkgInnerSigningError.NoUnsignedFiles, result.Error);
        Assert.Equal(["lib/A.dll", "tools/wix.exe"], result.PreservedEntries);
        Assert.Empty(result.SelectedEntries);
    }

    [Fact]
    public async Task ExactEntries_SelectOnlyTheRequestedUnsignedFiles()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("lib/B.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: true)));

        var result = await InspectEntriesAsync(path, ["lib/B.dll"]);

        Assert.True(result.Success);
        Assert.Equal(["lib/B.dll"], result.SelectedEntries);
        Assert.Empty(result.PreservedEntries);
    }

    [Fact]
    public async Task ExactSignedEntry_FailsWithEntryPath()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: true)));

        var result = await InspectEntriesAsync(path, ["lib/A.dll"]);

        Assert.Equal(NupkgInnerSigningError.AlreadySigned, result.Error);
        Assert.Equal("lib/A.dll", result.Entry);
    }

    [Fact]
    public async Task ExactMissingEntry_Fails()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectEntriesAsync(path, ["lib/Missing.dll"]);

        Assert.Equal(NupkgInnerSigningError.MissingEntry, result.Error);
        Assert.Equal("lib/Missing.dll", result.Entry);
    }

    [Fact]
    public async Task ExactEntryMatch_IsCaseSensitive()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectEntriesAsync(path, ["lib/a.dll"]);

        Assert.Equal(NupkgInnerSigningError.MissingEntry, result.Error);
    }

    [Fact]
    public async Task ExactDirectoryEntry_IsRejected()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/", new byte[0]),
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectEntriesAsync(path, ["lib/"]);

        Assert.Equal(NupkgInnerSigningError.MissingEntry, result.Error);
    }

    [Fact]
    public async Task CandidateInspection_ClassifiesSignableSignedInvalidAndOversizedEntries()
    {
        var package = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: true)),
            ("tools/bad.exe", Encoding.UTF8.GetBytes("not a PE")),
            ("tools/large.dll",
                NupkgFixture.PortableExecutable(withSignature: false).Concat(new byte[2048]).ToArray()));
        var limits = new NupkgInnerSigningLimits(
            MaxEntries: 1024,
            MaxTargets: 16,
            MaxEntryBytes: 1100,
            MaxTotalBytes: 8 * 1024 * 1024);

        var result = await new NupkgInnerSigningPreflight()
            .InspectCandidatesAsync(package, limits);

        Assert.True(result.Success);
        Assert.Equal(4, result.Candidates.Count);
        Assert.Equal(NupkgInnerCandidateStatus.Signable,
            result.Candidates.Single(c => c.EntryName == "lib/A.dll").Status);
        Assert.Equal(NupkgInnerCandidateStatus.AlreadySigned,
            result.Candidates.Single(c => c.EntryName == "tools/wix.exe").Status);
        Assert.Equal(NupkgInnerCandidateStatus.InvalidPe,
            result.Candidates.Single(c => c.EntryName == "tools/bad.exe").Status);
        Assert.Equal(NupkgInnerCandidateStatus.TooLarge,
            result.Candidates.Single(c => c.EntryName == "tools/large.dll").Status);
    }

    [Fact]
    public async Task CandidateInspection_NoExecutables_ReturnsEmptySuccess()
    {
        var package = NupkgFixture.WritePackage(_root,
            ("content/readme.txt", Encoding.UTF8.GetBytes("text")));

        var result = await new NupkgInnerSigningPreflight()
            .InspectCandidatesAsync(package);

        Assert.True(result.Success);
        Assert.Empty(result.Candidates);
    }

    [Fact]
    public async Task CandidateInspection_ListsMoreCandidatesThanSelectableTargetThreshold()
    {
        var entries = Enumerable.Range(0, 3)
            .Select(index => ($"lib/F{index}.dll", NupkgFixture.PortableExecutable(withSignature: false)))
            .ToArray();
        var package = NupkgFixture.WritePackage(_root, entries);
        var limits = new NupkgInnerSigningLimits(
            MaxEntries: 1024,
            MaxTargets: 2,
            MaxEntryBytes: 1024 * 1024,
            MaxTotalBytes: 8 * 1024 * 1024);

        var result = await new NupkgInnerSigningPreflight()
            .InspectCandidatesAsync(package, limits);

        Assert.True(result.Success, result.Message);
        Assert.Equal(3, result.Candidates.Count);
        Assert.All(result.Candidates, candidate =>
            Assert.Equal(NupkgInnerCandidateStatus.Signable, candidate.Status));
    }

    [Fact]
    public async Task CandidateInspection_AboveHardTechnicalTargetCeiling_IsRejected()
    {
        var entries = Enumerable.Range(0, SigningJob.MaxNupkgInnerEntries + 1)
            .Select(index => ($"lib/F{index}.dll", NupkgFixture.PortableExecutable(withSignature: false)))
            .ToArray();
        var package = NupkgFixture.WritePackage(_root, entries);
        var limits = new NupkgInnerSigningLimits(
            MaxEntries: 1024,
            MaxTargets: SigningJob.MaxNupkgInnerEntries,
            MaxEntryBytes: 1024 * 1024,
            MaxTotalBytes: 64 * 1024 * 1024);

        var result = await new NupkgInnerSigningPreflight()
            .InspectCandidatesAsync(package, limits);

        Assert.False(result.Success);
        Assert.Equal(NupkgInnerSigningError.LimitExceeded, result.Error);
    }

    [Fact]
    public async Task AlreadySignedPackage_IsRejected()
    {
        var path = NupkgFixture.WritePackage(_root,
            NupkgFixture.Nuspec(),
            (".signature.p7s", Encoding.ASCII.GetBytes("signature")),
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectAsync(path, ArtifactType.Dll);

        Assert.Equal(NupkgInnerSigningError.PackageAlreadySigned, result.Error);
        Assert.Contains("already author-signed", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NoMatchingFiles_IsRejected()
    {
        var path = NupkgFixture.WritePackage(_root,
            NupkgFixture.Nuspec(),
            ("lib/A.pdb", Encoding.UTF8.GetBytes("symbols")));

        var result = await InspectAsync(path, ArtifactType.Exe | ArtifactType.Dll);

        Assert.Equal(NupkgInnerSigningError.NoMatchingFiles, result.Error);
        Assert.Contains("No .exe or .dll files", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CorruptPortableExecutable_IsRejected()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("tools/wix.exe", Encoding.UTF8.GetBytes("this is not a PE image")));

        var result = await InspectAsync(path, ArtifactType.Exe);

        Assert.Equal(NupkgInnerSigningError.InvalidPortableExecutable, result.Error);
        Assert.Equal("tools/wix.exe", result.Entry);
    }

    [Fact]
    public async Task UnsafeEntryPath_IsRejected()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("../escape.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectAsync(path, ArtifactType.Dll);

        Assert.Equal(NupkgInnerSigningError.UnsafeEntryPath, result.Error);
        Assert.Equal("../escape.dll", result.Entry);
    }

    [Theory]
    [InlineData("/absolute/A.dll")]
    [InlineData("C:\\windows\\A.dll")]
    [InlineData("tools\\A.dll")]
    public async Task UnsafePathShapes_AreRejected(string entryName)
    {
        var path = NupkgFixture.WritePackage(_root,
            (entryName, NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectAsync(path, ArtifactType.Dll);

        Assert.Equal(NupkgInnerSigningError.UnsafeEntryPath, result.Error);
    }

    [Fact]
    public async Task DuplicateEntryPath_IsRejected()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("lib/a.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectAsync(path, ArtifactType.Dll);

        Assert.Equal(NupkgInnerSigningError.DuplicateEntryPath, result.Error);
        Assert.Equal("lib/a.dll", result.Entry);
    }

    [Fact]
    public async Task FileAndImpliedDirectoryConflict_IsRejected()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib", Encoding.UTF8.GetBytes("not a directory")),
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var result = await InspectAsync(path, ArtifactType.Dll);

        Assert.Equal(NupkgInnerSigningError.DuplicateEntryPath, result.Error);
    }

    [Fact]
    public async Task EntryCountLimit_IsRejected()
    {
        var entries = Enumerable.Range(0, 4)
            .Select(i => ($"lib/F{i}.dll", NupkgFixture.PortableExecutable(withSignature: false)))
            .ToArray();
        var path = NupkgFixture.WritePackage(_root, entries);
        var limits = new NupkgInnerSigningLimits(MaxEntries: 3, MaxTargets: 16,
            MaxEntryBytes: 1024 * 1024, MaxTotalBytes: 8 * 1024 * 1024);

        var result = await InspectAsync(path, ArtifactType.Dll, limits);

        Assert.Equal(NupkgInnerSigningError.LimitExceeded, result.Error);
    }

    [Fact]
    public async Task DefaultTargetLimit_AllowsMoreThanSixteenSignableFiles()
    {
        var entries = Enumerable.Range(0, 17)
            .Select(i => ($"lib/F{i}.dll", NupkgFixture.PortableExecutable(withSignature: false)))
            .ToArray();
        var path = NupkgFixture.WritePackage(_root, entries);

        var result = await InspectAsync(path, ArtifactType.Dll);

        Assert.True(result.Success, result.Message);
        Assert.Equal(17, result.SelectedEntries.Count);
    }

    [Fact]
    public async Task TargetCountLimit_IsRejected()
    {
        var entries = Enumerable.Range(0, 3)
            .Select(i => ($"lib/F{i}.dll", NupkgFixture.PortableExecutable(withSignature: false)))
            .ToArray();
        var path = NupkgFixture.WritePackage(_root, entries);
        var limits = new NupkgInnerSigningLimits(MaxEntries: 1024, MaxTargets: 2,
            MaxEntryBytes: 1024 * 1024, MaxTotalBytes: 8 * 1024 * 1024);

        var result = await InspectAsync(path, ArtifactType.Dll, limits);

        Assert.Equal(NupkgInnerSigningError.LimitExceeded, result.Error);
        Assert.Contains("3 signable", result.Message);
        Assert.Contains("limit is 2", result.Message);
    }

    [Fact]
    public async Task PerEntrySizeLimit_IsRejected()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));
        var limits = new NupkgInnerSigningLimits(MaxEntries: 1024, MaxTargets: 16,
            MaxEntryBytes: 64, MaxTotalBytes: 8 * 1024 * 1024);

        var result = await InspectAsync(path, ArtifactType.Dll, limits);

        Assert.Equal(NupkgInnerSigningError.LimitExceeded, result.Error);
        Assert.Equal("lib/A.dll", result.Entry);
    }

    [Fact]
    public async Task TotalUncompressedLimit_IncludesUnselectedEntries()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("content/payload.bin", new byte[2048]));
        var limits = new NupkgInnerSigningLimits(MaxEntries: 1024, MaxTargets: 16,
            MaxEntryBytes: 1024 * 1024, MaxTotalBytes: 1500);

        var result = await InspectAsync(path, ArtifactType.Dll, limits);

        Assert.Equal(NupkgInnerSigningError.LimitExceeded, result.Error);
        Assert.Equal("content/payload.bin", result.Entry);
    }

    [Fact]
    public async Task TotalUncompressedLimit_IsRejected()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("lib/B.dll", NupkgFixture.PortableExecutable(withSignature: false)));
        var limits = new NupkgInnerSigningLimits(MaxEntries: 1024, MaxTargets: 16,
            MaxEntryBytes: 1024 * 1024, MaxTotalBytes: 1100);

        var result = await InspectAsync(path, ArtifactType.Dll, limits);

        Assert.Equal(NupkgInnerSigningError.LimitExceeded, result.Error);
        Assert.Equal("lib/B.dll", result.Entry);
    }

    [Fact]
    public async Task NonZipFile_IsRejected()
    {
        var path = Path.Combine(_root, "not-a-package.nupkg");
        await File.WriteAllTextAsync(path, "not a zip archive");

        var result = await InspectAsync(path, ArtifactType.Dll);

        Assert.Equal(NupkgInnerSigningError.InvalidArchive, result.Error);
    }

    [Fact]
    public async Task PayloadEntry_IsNotMistakenForAPeFile()
    {
        var path = NupkgFixture.WritePackage(_root,
            ("tools/payload.exe", Encoding.UTF8.GetBytes("downloaded at install time")));

        var result = await InspectAsync(path, ArtifactType.Exe);

        Assert.Equal(NupkgInnerSigningError.InvalidPortableExecutable, result.Error);
        Assert.Equal("tools/payload.exe", result.Entry);
    }
}
