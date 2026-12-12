using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using SealForge.Application.Services;
using SealForge.Domain.Enums;

namespace SealForge.Tests;

/// <summary>
/// P3: the repack works in an isolated directory, never mutates the uploaded
/// package, keeps unselected entries byte-identical, and only substitutes the
/// bytes of the entries that were signed.
/// </summary>
public sealed class NupkgRepackTests : IAsyncDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sf-nupkg-repack", Guid.NewGuid().ToString("N"));

    public NupkgRepackTests() => Directory.CreateDirectory(_root);

    public async ValueTask DisposeAsync()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
    }

    private static readonly NupkgInnerSigningLimits Defaults = NupkgInnerSigningLimits.Default;

    private string Package(params (string Name, byte[] Content)[] entries) =>
        NupkgFixture.WritePackage(_root, entries);

    private Task<NupkgInnerPackageWorkspace> PrepareAsync(
        string path, string[] selected, Func<string, long>? freeSpace = null, NupkgInnerSigningLimits? limits = null) =>
        NupkgInnerPackageWorkspace.PrepareAsync(
            path, selected, Path.Combine(_root, "work"), limits ?? Defaults,
            freeSpace ?? (_ => 512L * 1024 * 1024), CancellationToken.None);

    [Fact]
    public async Task Build_KeepsUnselectedEntriesByteIdentical()
    {
        var nuspec = NupkgFixture.Nuspec();
        var types = NupkgFixture.ContentTypes();
        var package = Package(
            nuspec,
            types,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("lib/net10.0/A.pdb", Encoding.UTF8.GetBytes("symbols")));

        await using var workspace = await PrepareAsync(package, ["lib/A.dll"]);
        var output = await workspace.BuildAsync(CancellationToken.None);

        using var outputArchive = ZipFile.OpenRead(output);
        Assert.Equal(nuspec.Content, ReadEntry(outputArchive, nuspec.Name));
        Assert.Equal(types.Content, ReadEntry(outputArchive, types.Name));
        Assert.Equal(Encoding.UTF8.GetBytes("symbols"), ReadEntry(outputArchive, "lib/net10.0/A.pdb"));
    }

    [Fact]
    public async Task Build_ReplacesTheStableWorkerCopyWhenRequested()
    {
        var nuspec = NupkgFixture.Nuspec();
        var package = Package(
            nuspec,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));
        var stableCopy = Path.Combine(_root, "stable", "job.nupkg");
        Directory.CreateDirectory(Path.GetDirectoryName(stableCopy)!);
        await File.WriteAllTextAsync(stableCopy, "unsigned-or-partial");

        await using var workspace = await PrepareAsync(package, ["lib/A.dll"]);
        var output = await workspace.BuildAsync(CancellationToken.None, stableCopy);

        Assert.Equal(stableCopy, output);
        using var rebuilt = ZipFile.OpenRead(stableCopy);
        Assert.Contains(rebuilt.Entries, e => e.FullName == nuspec.Name);
    }

    [Fact]
    public async Task Build_PreservesEntryNamesAndOrder()
    {
        var package = Package(
            NupkgFixture.Nuspec(),
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: false)));

        await using var workspace = await PrepareAsync(package, ["lib/A.dll", "tools/wix.exe"]);
        var output = await workspace.BuildAsync(CancellationToken.None);

        using var original = ZipFile.OpenRead(package);
        using var rebuilt = ZipFile.OpenRead(output);
        Assert.Equal(
            original.Entries.Select(e => e.FullName).ToArray(),
            rebuilt.Entries.Select(e => e.FullName).ToArray());
    }

    [Fact]
    public async Task Build_UsesTheBytesLeftInTheWorkspaceForSelectedEntries()
    {
        var original = NupkgFixture.PortableExecutable(withSignature: false);
        var package = Package(
            NupkgFixture.Nuspec(),
            ("lib/A.dll", original),
            ("lib/B.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        await using var workspace = await PrepareAsync(package, ["lib/A.dll"]);
        var signed = NupkgFixture.PortableExecutable(withSignature: true);
        await File.WriteAllBytesAsync(workspace.Files.Single().LocalPath, signed);

        var output = await workspace.BuildAsync(CancellationToken.None);

        using var rebuilt = ZipFile.OpenRead(output);
        Assert.Equal(signed, ReadEntry(rebuilt, "lib/A.dll"));
        Assert.NotEqual(signed, ReadEntry(rebuilt, "lib/B.dll"));
    }

    [Fact]
    public async Task Prepare_DoesNotModifyTheUploadedPackage()
    {
        var package = Package(
            NupkgFixture.Nuspec(),
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));
        var before = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(package)));

        await using var workspace = await PrepareAsync(package, ["lib/A.dll"]);
        await workspace.BuildAsync(CancellationToken.None);

        var after = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(package)));
        Assert.Equal(before, after);
    }

    [Fact]
    public async Task Prepare_DerivesLocalNamesOnlyFromGeneratedNames()
    {
        var package = Package(("lib/sub/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        await using var workspace = await PrepareAsync(package, ["lib/sub/A.dll"]);
        var file = Assert.Single(workspace.Files);

        Assert.Equal("lib/sub/A.dll", file.EntryName);
        Assert.Equal(workspace.RootDirectory, Path.GetDirectoryName(file.LocalPath));
        Assert.DoesNotContain("sub", Path.GetFileName(file.LocalPath), StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith(".dll", file.LocalPath, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Prepare_RejectsSelectedEntryWithUnsupportedExtension()
    {
        var package = Package(("lib/A.txt", Encoding.UTF8.GetBytes("not an executable")));

        var error = await Assert.ThrowsAsync<NupkgWorkspaceException>(
            () => PrepareAsync(package, ["lib/A.txt"]));

        Assert.Equal(NupkgInnerSigningError.NoMatchingFiles, error.Error);
    }

    [Fact]
    public async Task Prepare_RejectsEntryThatIsNotInThePackage()
    {
        var package = Package(("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var error = await Assert.ThrowsAsync<NupkgWorkspaceException>(
            () => PrepareAsync(package, ["lib/missing.dll"]));

        Assert.Equal(NupkgInnerSigningError.MissingEntry, error.Error);
    }

    [Fact]
    public async Task Prepare_RejectsDuplicateSelection()
    {
        var package = Package(("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var error = await Assert.ThrowsAsync<NupkgWorkspaceException>(
            () => PrepareAsync(package, ["lib/A.dll", "LIB/A.DLL"]));

        Assert.Equal(NupkgInnerSigningError.DuplicateEntryPath, error.Error);
    }

    [Fact]
    public async Task Prepare_RejectsInsufficientDiskBudget()
    {
        var package = Package(("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var error = await Assert.ThrowsAsync<NupkgWorkspaceException>(
            () => PrepareAsync(package, ["lib/A.dll"], freeSpace: _ => 1024));

        Assert.Equal(NupkgInnerSigningError.InsufficientDisk, error.Error);
    }

    [Fact]
    public async Task Prepare_RejectsSelectedEntryOverTheEntryLimit()
    {
        var package = Package(("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));
        var limits = new NupkgInnerSigningLimits(
            MaxEntries: 1024, MaxTargets: 16, MaxEntryBytes: 64, MaxTotalBytes: 1 << 20);

        var error = await Assert.ThrowsAsync<NupkgWorkspaceException>(
            () => PrepareAsync(package, ["lib/A.dll"], limits: limits));

        Assert.Equal(NupkgInnerSigningError.LimitExceeded, error.Error);
    }

    [Fact]
    public async Task Build_WhenWorkspaceFileDisappeared_FailsWithoutProducingOutput()
    {
        var package = Package(("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        await using var workspace = await PrepareAsync(package, ["lib/A.dll"]);
        File.Delete(workspace.Files.Single().LocalPath);

        await Assert.ThrowsAnyAsync<IOException>(() => workspace.BuildAsync(CancellationToken.None));
        Assert.Empty(Directory.GetFiles(Path.Combine(workspace.RootDirectory, "out")));
    }

    [Fact]
    public async Task Prepare_RejectsPackageAboveTheTotalLimit_IncludingUnselectedEntries()
    {
        var package = Package(
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
            ("content/payload.bin", new byte[64 * 1024]));
        var limits = new NupkgInnerSigningLimits(
            MaxEntries: 1024, MaxTargets: 16, MaxEntryBytes: 512 * 1024, MaxTotalBytes: 32 * 1024);

        var error = await Assert.ThrowsAsync<NupkgWorkspaceException>(
            () => PrepareAsync(package, ["lib/A.dll"], limits: limits));

        Assert.Equal(NupkgInnerSigningError.LimitExceeded, error.Error);
    }

    [Fact]
    public void EntryTimestamp_Before1980_IsClampedToTheZipEpoch()
    {
        Assert.Equal(
            new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero),
            NupkgInnerPackageWorkspace.ClampEntryTimestamp(DateTimeOffset.UnixEpoch));
        var valid = new DateTimeOffset(2024, 5, 6, 7, 8, 10, TimeSpan.Zero);
        Assert.Equal(valid, NupkgInnerPackageWorkspace.ClampEntryTimestamp(valid));
    }

    [Fact]
    public async Task Dispose_RemovesTheWorkspace()
    {
        var package = Package(("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        var workspace = await PrepareAsync(package, ["lib/A.dll"]);
        var root = workspace.RootDirectory;
        await workspace.DisposeAsync();

        Assert.False(Directory.Exists(root));
    }

    [Fact]
    public async Task Build_EmitsAZipWithNuspecSoNuGetStillAcceptsTheShape()
    {
        var nuspec = NupkgFixture.Nuspec();
        var package = Package(
            nuspec,
            ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));

        await using var workspace = await PrepareAsync(package, ["lib/A.dll"]);
        var output = await workspace.BuildAsync(CancellationToken.None);

        Assert.EndsWith(".nupkg", output, StringComparison.Ordinal);
        using var rebuilt = ZipFile.OpenRead(output);
        Assert.Contains(rebuilt.Entries, e => e.FullName == nuspec.Name);
        Assert.DoesNotContain(rebuilt.Entries, e => e.FullName == ".signature.p7s");
    }

    private static byte[] ReadEntry(ZipArchive archive, string name)
    {
        var entry = archive.GetEntry(name) ?? throw new InvalidOperationException($"Missing entry {name}");
        using var stream = entry.Open();
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }
}
