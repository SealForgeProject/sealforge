using System.Text;
using SealForge.Worker.Jsign;
using Xunit;

namespace SealForge.Tests;

/// <summary>
/// Produces a signed VSTO bundle for the Windows mage.exe validation workflow.
/// The test still runs as a normal round-trip test when no output path is set.
/// </summary>
public sealed class VstoWindowsArtifactTests
{
    [Fact]
    public async Task GenerateSignedFixtureForWindowsMageVerification()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();
        var tool = new VstoSigningTool(
            fixture.CreateKeyOpener(),
            new VstoTimestampClient(fixture.CreateTimestampHttpClient()));
        var target = fixture.CreateTarget();
        var result = await tool.SignAsync(zipPath, target);
        Assert.True(result.Success, result.Message + " " + result.Detail);
        var verifier = new VstoBundleVerifier(new AuthenticodeVerificationOptions
        {
            TrustedCertificateBundlePath = fixture.CodeSigningRootPath,
            TimestampCertificateBundlePath = fixture.TimestampRootPath
        });
        var verification = await verifier.VerifyAsync(zipPath, target.CertificateFingerprint);
        Assert.True(verification.IsSigned, verification.Message + " " + verification.Detail);

        var outputDirectory = Environment.GetEnvironmentVariable("SEALFORGE_VSTO_CI_OUTPUT");
        if (string.IsNullOrWhiteSpace(outputDirectory))
            return;

        Directory.CreateDirectory(outputDirectory);
        var destination = Path.Combine(outputDirectory, "VstoFixture.vsto.zip");
        File.Copy(zipPath, destination, overwrite: true);
        await File.WriteAllTextAsync(
            Path.Combine(outputDirectory, "fixture.txt"),
            $"zip={Path.GetFileName(destination)}\n" +
            $"certificateThumbprint={target.CertificateThumbprint}\n" +
            $"certificateFingerprint={target.CertificateFingerprint}\n" +
            $"manifest1=TestAddin.dll.manifest\n" +
            $"manifest2=TestAddin.vsto\n",
            Encoding.UTF8);
    }
}
