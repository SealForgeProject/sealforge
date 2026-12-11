using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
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
