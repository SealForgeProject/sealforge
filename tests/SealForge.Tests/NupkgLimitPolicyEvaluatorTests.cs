using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Tests;

public sealed class NupkgLimitPolicyEvaluatorTests : IDisposable
{
    private readonly string _root = Path.Combine(
        Path.GetTempPath(),
        $"sf-nupkg-policy-{Guid.NewGuid():N}");

    public NupkgLimitPolicyEvaluatorTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { }
    }

    [Fact]
    public async Task Reject_ReturnsTheLimitError()
    {
        var path = WritePackageWithTwoDlls();
        var evaluator = CreateEvaluator(maxTargets: 1);

        var decision = await evaluator.EvaluateAsync(
            path, ArtifactType.Dll, NupkgInnerLimitPolicy.Reject);

        Assert.False(decision.AllowHardMaximums);
        Assert.False(decision.RequireAdminApproval);
        Assert.Contains("limit is 1", decision.Error);
    }

    [Fact]
    public async Task RequireAdminApproval_AllowsHardMaximumsAndHoldsTheJob()
    {
        var path = WritePackageWithTwoDlls();
        var evaluator = CreateEvaluator(maxTargets: 1);

        var decision = await evaluator.EvaluateAsync(
            path, ArtifactType.Dll, NupkgInnerLimitPolicy.RequireAdminApproval);

        Assert.True(decision.AllowHardMaximums);
        Assert.True(decision.RequireAdminApproval);
        Assert.Null(decision.Error);
    }

    [Fact]
    public async Task ExactSelection_IsMeasuredInsteadOfEveryPackageBinary()
    {
        var path = WritePackageWithTwoDlls();
        var evaluator = CreateEvaluator(maxTargets: 1);

        var decision = await evaluator.EvaluateAsync(
            path,
            ArtifactType.Dll,
            NupkgInnerLimitPolicy.Reject,
            innerEntries: ["lib/A.dll"]);

        Assert.False(decision.AllowHardMaximums);
        Assert.Null(decision.Error);
    }

    [Fact]
    public async Task Allow_SkipsInspectionAndUsesHardMaximums()
    {
        var evaluator = CreateEvaluator(maxTargets: 1);

        var decision = await evaluator.EvaluateAsync(
            Path.Combine(_root, "missing.nupkg"),
            ArtifactType.Dll,
            NupkgInnerLimitPolicy.Allow);

        Assert.True(decision.AllowHardMaximums);
        Assert.False(decision.RequireAdminApproval);
        Assert.Null(decision.Error);
    }

    [Fact]
    public async Task AssignmentThresholdOverridesRuntimeDefault()
    {
        var path = WritePackageWithTwoDlls();
        var runtime = new StubRuntimeConfiguration(
            RuntimeConfigurationSnapshot.Defaults with { NupkgInnerMaxTargets = 1 });
        var evaluator = new NupkgInnerLimitPolicyEvaluator(
            new NupkgInnerSigningPreflight(), runtime);
        var assignment = new SigningAssignment("p");
        assignment.Configure("p", Guid.NewGuid(), null, Guid.NewGuid(), true,
            nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 2));

        var decision = await evaluator.EvaluateAsync(
            path, ArtifactType.Dll, NupkgInnerLimitPolicy.Reject,
            assignment: assignment);

        Assert.Null(decision.Error);
        Assert.False(decision.AllowHardMaximums);
        Assert.NotNull(decision.AppliedLimits);
        Assert.Equal(2, decision.AppliedLimits!.MaxTargets);
    }

    [Fact]
    public async Task RequireAdminApproval_RejectsExceedanceAboveHardCeilingWithoutApprovalJob()
    {
        var evaluator = CreateEvaluator(maxTargets: 64);
        var entries = Enumerable.Range(0, SigningJob.MaxNupkgInnerEntries + 1)
            .Select(index => $"lib/{index}.dll")
            .ToArray();

        var decision = await evaluator.EvaluateAsync(
            Path.Combine(_root, "missing.nupkg"),
            0,
            NupkgInnerLimitPolicy.RequireAdminApproval,
            innerEntries: entries);

        Assert.NotNull(decision.Error);
        Assert.False(decision.AllowHardMaximums);
        Assert.False(decision.RequireAdminApproval);
        Assert.Null(decision.AppliedLimits);
    }

    [Fact]
    public async Task Allow_ReportsHardCeilingLimitsAsApplied()
    {
        var evaluator = CreateEvaluator(maxTargets: 1);

        var decision = await evaluator.EvaluateAsync(
            Path.Combine(_root, "missing.nupkg"),
            ArtifactType.Dll,
            NupkgInnerLimitPolicy.Allow);

        Assert.True(decision.AllowHardMaximums);
        Assert.Equal(SigningJob.MaxNupkgInnerEntries, decision.AppliedLimits!.MaxTargets);
        Assert.Equal(RuntimeConfigurationDefaults.NupkgInnerMaxEntriesMaximum, decision.AppliedLimits!.MaxEntries);
    }

    [Fact]
    public async Task Allow_WithRequiredApprovalChecksExtensionTargetsAgainstHardCeiling()
    {
        var path = WritePackageWithDllCount(SigningJob.MaxNupkgInnerEntries + 1);
        var evaluator = CreateEvaluator(maxTargets: 1);
        var assignment = new SigningAssignment("approval override");
        assignment.Configure("approval override", Guid.NewGuid(), null, Guid.NewGuid(), true,
            requiresAdminApproval: true,
            nupkgInnerLimitPolicy: NupkgInnerLimitPolicy.Allow);

        var decision = await evaluator.EvaluateAsync(
            path, ArtifactType.Dll, NupkgInnerLimitPolicy.Allow, assignment: assignment);

        Assert.NotNull(decision.Error);
        Assert.False(decision.AllowHardMaximums);
        Assert.False(decision.RequireAdminApproval);
        Assert.Null(decision.AppliedLimits);
    }

    [Fact]
    public async Task RequireAdminApproval_AllowsPerFileSizeBetweenEffectiveAndHardCeilings()
    {
        var path = WritePackageWithOversizedDll();
        var runtime = new StubRuntimeConfiguration(
            RuntimeConfigurationSnapshot.Defaults with { NupkgInnerMaxEntryMiB = 1 });
        var evaluator = new NupkgInnerLimitPolicyEvaluator(
            new NupkgInnerSigningPreflight(), runtime);
        var assignment = new SigningAssignment("size approval");
        assignment.Configure("size approval", Guid.NewGuid(), null, Guid.NewGuid(), true,
            nupkgInnerLimitPolicy: NupkgInnerLimitPolicy.RequireAdminApproval);

        var decision = await evaluator.EvaluateAsync(
            path, ArtifactType.Dll, NupkgInnerLimitPolicy.RequireAdminApproval, assignment: assignment);

        Assert.Null(decision.Error);
        Assert.True(decision.AllowHardMaximums);
        Assert.True(decision.RequireAdminApproval);
        Assert.Equal(SigningJob.MaxNupkgInnerEntries, decision.AppliedLimits!.MaxTargets);
    }

    private string WritePackageWithTwoDlls()
    {
        var path = Path.Combine(_root, "package.nupkg");
        using var stream = File.Create(path);
        using var archive = new System.IO.Compression.ZipArchive(
            stream, System.IO.Compression.ZipArchiveMode.Create);
        foreach (var name in new[] { "lib/A.dll", "lib/B.dll" })
        {
            var entry = archive.CreateEntry(name);
            using var entryStream = entry.Open();
            entryStream.Write(NupkgFixture.PortableExecutable(withSignature: false));
        }

        return path;
    }

    private string WritePackageWithDllCount(int count)
    {
        var path = Path.Combine(_root, $"many-{count}.nupkg");
        using var stream = File.Create(path);
        using var archive = new System.IO.Compression.ZipArchive(
            stream, System.IO.Compression.ZipArchiveMode.Create);
        var bytes = NupkgFixture.PortableExecutable(withSignature: false);
        for (var index = 0; index < count; index++)
        {
            var entry = archive.CreateEntry($"lib/{index}.dll");
            using var entryStream = entry.Open();
            entryStream.Write(bytes);
        }

        return path;
    }

    private string WritePackageWithOversizedDll()
    {
        var path = Path.Combine(_root, "oversized-entry.nupkg");
        using var stream = File.Create(path);
        using var archive = new System.IO.Compression.ZipArchive(
            stream, System.IO.Compression.ZipArchiveMode.Create);
        var entry = archive.CreateEntry("lib/Large.dll");
        using var entryStream = entry.Open();
        var bytes = new byte[(2 * 1024 * 1024) + 1024];
        NupkgFixture.PortableExecutable(withSignature: false).CopyTo(bytes, 0);
        entryStream.Write(bytes);
        return path;
    }

    private static NupkgInnerLimitPolicyEvaluator CreateEvaluator(int maxTargets) =>
        new(
            new NupkgInnerSigningPreflight(),
            new StubRuntimeConfiguration(
                RuntimeConfigurationSnapshot.Defaults with
                {
                    NupkgInnerMaxTargets = maxTargets
                }));

    private sealed class StubRuntimeConfiguration(RuntimeConfigurationSnapshot snapshot)
        : IRuntimeConfigurationService
    {
        public RuntimeConfigurationSnapshot Current => snapshot;

        public Task<RuntimeConfigurationSnapshot> RefreshAsync(
            CancellationToken cancellationToken = default) => Task.FromResult(snapshot);

        public Task<RuntimeConfigurationChange> SetValueAsync(
            string key,
            string value,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }
}
