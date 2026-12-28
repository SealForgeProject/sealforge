using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Tests;

/// <summary>
/// P1: a job records which artifact types inside a .nupkg must be signed.
/// Zero means package-only (the existing behavior).
/// </summary>
public class NupkgInnerSelectionTests
{
    private static SigningJob NupkgJob() =>
        new("package.nupkg", ArtifactType.Nupkg);

    [Fact]
    public void Default_IsPackageOnly()
    {
        var job = NupkgJob();

        Assert.Equal(0, (int)job.NupkgInnerArtifactTypes);
    }

    [Fact]
    public void Select_ExeAndDll_IsPreserved()
    {
        var job = NupkgJob();

        job.SelectNupkgInnerArtifacts(ArtifactType.Exe | ArtifactType.Dll);

        Assert.Equal(ArtifactType.Exe | ArtifactType.Dll, job.NupkgInnerArtifactTypes);
    }

    [Fact]
    public void Select_OnNonNupkgJob_IsRejected()
    {
        var job = new SigningJob("tool.exe", ArtifactType.Exe);

        Assert.Throws<InvalidOperationException>(
            () => job.SelectNupkgInnerArtifacts(ArtifactType.Exe));
    }

    [Fact]
    public void Select_RejectsTypesOutsideExeAndDll()
    {
        var job = NupkgJob();

        Assert.Throws<ArgumentException>(
            () => job.SelectNupkgInnerArtifacts(ArtifactType.Exe | ArtifactType.Msi));
        Assert.Throws<ArgumentException>(
            () => job.SelectNupkgInnerArtifacts(ArtifactType.Nupkg));
    }

    [Fact]
    public void Select_IsImmutableAfterEnqueue()
    {
        var job = NupkgJob();
        job.Enqueue();

        Assert.Throws<InvalidOperationException>(
            () => job.SelectNupkgInnerArtifacts(ArtifactType.Exe));
    }

    [Fact]
    public void ExactSelection_IsPreservedAndClearsExtensionSelection()
    {
        var job = NupkgJob();
        job.SelectNupkgInnerArtifacts(ArtifactType.Dll);

        job.SelectNupkgInnerEntries(["lib/net8.0/MyCompany.Tool.dll"]);

        Assert.Equal(["lib/net8.0/MyCompany.Tool.dll"], job.NupkgInnerEntries);
        Assert.Equal(0, (int)job.NupkgInnerArtifactTypes);
        Assert.True(job.HasNupkgInnerSelection);
    }

    [Fact]
    public void ExtensionSelection_ClearsExactEntries()
    {
        var job = NupkgJob();
        job.SelectNupkgInnerEntries(["lib/net8.0/MyCompany.Tool.dll"]);

        job.SelectNupkgInnerArtifacts(ArtifactType.Exe);

        Assert.Empty(job.NupkgInnerEntries);
        Assert.Equal(ArtifactType.Exe, job.NupkgInnerArtifactTypes);
        Assert.True(job.HasNupkgInnerSelection);
    }

    [Fact]
    public void ExactSelection_OnNonNupkgJob_IsRejected()
    {
        var job = new SigningJob("tool.exe", ArtifactType.Exe);

        Assert.Throws<InvalidOperationException>(
            () => job.SelectNupkgInnerEntries(["lib/tool.dll"]));
    }

    [Fact]
    public void ExactSelection_IsImmutableAfterEnqueue()
    {
        var job = NupkgJob();
        job.Enqueue();

        Assert.Throws<InvalidOperationException>(
            () => job.SelectNupkgInnerEntries(["lib/tool.dll"]));
    }

    [Fact]
    public void ExactSelection_RejectsEmptyAndAboveHardTechnicalCeiling()
    {
        var job = NupkgJob();

        Assert.Throws<ArgumentException>(() => job.SelectNupkgInnerEntries([]));
        Assert.Throws<ArgumentException>(() => job.SelectNupkgInnerEntries(
            Enumerable.Range(0, SigningJob.MaxNupkgInnerEntries + 1)
                .Select(index => $"lib/{index}.dll").ToArray()));
    }

    [Fact]
    public void ExactSelection_AllowsMoreThanDefaultThresholdUpToHardTechnicalCeiling()
    {
        var job = NupkgJob();

        job.SelectNupkgInnerEntries(Enumerable.Range(0, 65)
            .Select(index => $"lib/{index}.dll").ToArray());
        Assert.Equal(65, job.NupkgInnerEntries.Count);

        var maximumJob = NupkgJob();
        maximumJob.SelectNupkgInnerEntries(Enumerable.Range(0, SigningJob.MaxNupkgInnerEntries)
            .Select(index => $"lib/{index}.dll").ToArray());
        Assert.Equal(256, maximumJob.NupkgInnerEntries.Count);
    }

    [Theory]
    [InlineData("/absolute.dll")]
    [InlineData("lib\\tool.dll")]
    [InlineData("../tool.dll")]
    [InlineData("lib/./tool.dll")]
    [InlineData("lib//tool.dll")]
    [InlineData("lib/tool.txt")]
    [InlineData("lib/tool.dll\u0001")]
    [InlineData(" ")]
    public void ExactSelection_RejectsInvalidPaths(string path)
    {
        var job = NupkgJob();

        Assert.Throws<ArgumentException>(() => job.SelectNupkgInnerEntries([path]));
    }

    [Fact]
    public void Default_HasNoInnerSelection()
    {
        Assert.False(NupkgJob().HasNupkgInnerSelection);
    }
}
