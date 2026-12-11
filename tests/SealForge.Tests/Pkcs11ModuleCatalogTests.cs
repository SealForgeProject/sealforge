using System.Runtime.InteropServices;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

public sealed class Pkcs11ModuleCatalogTests
{
    [Fact]
    public void DefaultModulePath_MatchesHostArchitecture()
    {
        var expected = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so"
            : "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so";

        Assert.Equal(expected, Pkcs11ModuleCatalog.DefaultModulePath);
    }

    [Fact]
    public void DiscoverCandidates_ListsOnlyTopLevelSoFiles_AndSortsThem()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pkcs11-catalog-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "vendor-b.so"), "fixture");
        File.WriteAllText(Path.Combine(root, "vendor-a.so"), "fixture");
        File.WriteAllText(Path.Combine(root, "notes.txt"), "fixture");
        Directory.CreateDirectory(Path.Combine(root, "nested"));
        File.WriteAllText(Path.Combine(root, "nested", "hidden.so"), "fixture");

        try
        {
            var candidates = Pkcs11ModuleCatalog.DiscoverCandidates(root);

            Assert.Equal(
                [Path.Combine(root, "vendor-a.so"), Path.Combine(root, "vendor-b.so")],
                candidates);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void DiscoverCandidates_MissingDirectory_ReturnsEmpty()
        => Assert.Empty(Pkcs11ModuleCatalog.DiscoverCandidates(
            Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}")));

    [Fact]
    public void SoftHsmDistributionSymlink_IsTrustedForTests()
    {
        if (!File.Exists("/usr/lib/softhsm/libsofthsm2.so"))
            return;

        Assert.True(Pkcs11ModuleCatalog.IsTrustedModulePath("/usr/lib/softhsm/libsofthsm2.so"));
    }

    [Fact]
    public void TrustedPath_RejectsIntermediateSymlinkOutsideAllowedRoot()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pkcs11-link-{Guid.NewGuid():N}");
        var trusted = Path.Combine(root, "trusted");
        var outside = Path.Combine(root, "outside");
        Directory.CreateDirectory(trusted);
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "module.so"), "fixture");
        var link = Path.Combine(trusted, "linked");
        Directory.CreateSymbolicLink(link, outside);

        try
        {
            Assert.False(Pkcs11ModuleCatalog.IsTrustedModulePath(
                Path.Combine(link, "module.so"), [trusted]));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void TrustedPath_ResolvesParentSymlinkToPhysicalPath()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pkcs11-link-{Guid.NewGuid():N}");
        var trusted = Path.Combine(root, "trusted");
        var real = Path.Combine(trusted, "real");
        Directory.CreateDirectory(real);
        File.WriteAllText(Path.Combine(real, "module.so"), "fixture");
        var link = Path.Combine(trusted, "linked");
        Directory.CreateSymbolicLink(link, real);

        try
        {
            Assert.True(Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                Path.Combine(link, "module.so"), out var resolved, [trusted]));
            Assert.Equal(Path.GetFullPath(Path.Combine(real, "module.so")), resolved);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void DiscoverBundledCandidates_ReturnsOnlyExistingPaths()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pkcs11-bundled-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var present = Path.Combine(root, "opensc-pkcs11.so");
        var missing = Path.Combine(root, "missing-opensc.so");
        File.WriteAllText(present, "fixture");

        try
        {
            var candidates = Pkcs11ModuleCatalog.DiscoverBundledCandidates([present, missing]);

            Assert.Equal([Path.GetFullPath(present)], candidates);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
