using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SealForge.Application.Dtos;
using SealForge.Application.Services;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Services;
using Xunit;

namespace SealForge.Tests;

public sealed class VstoBundlePreflightTests
{
    private const string Deployment = """
        <?xml version="1.0" encoding="utf-8"?>
        <asmv1:assembly xmlns:asmv1="urn:schemas-microsoft-com:asm.v1" xmlns="urn:schemas-microsoft-com:asm.v2" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" manifestVersion="1.0">
          <asmv1:assemblyIdentity name="TestAddin.vsto" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" />
          <deployment install="false" />
          <dependency>
            <dependentAssembly dependencyType="install" codebase="TestAddin.dll.manifest" size="1">
              <assemblyIdentity name="TestAddin.dll" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" type="win32" />
              <hash><dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" /><dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue></hash>
            </dependentAssembly>
          </dependency>
        </asmv1:assembly>
        """;

    private const string Application = """
        <?xml version="1.0" encoding="utf-8"?>
        <asmv1:assembly xmlns:asmv1="urn:schemas-microsoft-com:asm.v1" xmlns="urn:schemas-microsoft-com:asm.v2" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" manifestVersion="1.0">
          <asmv1:assemblyIdentity name="TestAddin.dll" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" type="win32" />
          <dependency>
            <dependentAssembly dependencyType="install" codebase="TestAddin.dll" size="1">
              <assemblyIdentity name="TestAddin.dll" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" type="win32" />
              <hash><dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" /><dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue></hash>
            </dependentAssembly>
          </dependency>
          <file name="TestAddin.dll.config" size="1">
            <hash><dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" /><dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue></hash>
          </file>
          <file name="tr\TestAddin.resources.dll" size="1">
            <hash><dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" /><dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue></hash>
          </file>
        </asmv1:assembly>
        """;

    [Fact]
    public async Task Inspect_AcceptsLocalLayoutAndListsReferences()
    {
        var stream = BuildArchive(new Dictionary<string, string>
        {
            ["TestAddin.vsto"] = Deployment,
            ["TestAddin.dll.manifest"] = Application,
            ["TestAddin.dll"] = "dll",
            ["TestAddin.dll.config"] = "config",
            ["tr/TestAddin.resources.dll"] = "resources",
            ["unreferenced.txt"] = "extra"
        });

        var result = await new VstoBundlePreflight().InspectAsync(stream);

        Assert.True(result.Success, result.Message);
        var layout = result.Layout!;
        Assert.Equal("TestAddin.vsto", layout.DeploymentManifestEntry);
        Assert.Equal("TestAddin.dll.manifest", layout.ApplicationManifestEntry);
        Assert.Equal(3, layout.PayloadReferences.Count);
        Assert.Contains(layout.PayloadReferences, reference => reference.EntryName == "TestAddin.dll");
        Assert.Contains(layout.PayloadReferences, reference => reference.EntryName == "TestAddin.dll.config");
        Assert.Contains(layout.PayloadReferences, reference => reference.EntryName == "tr/TestAddin.resources.dll");
    }

    [Fact]
    public async Task Inspect_RejectsUnsafeEntryPath()
    {
        var stream = BuildArchive(new Dictionary<string, string>
        {
            ["../escape.txt"] = "bad",
            ["TestAddin.vsto"] = Deployment,
            ["TestAddin.dll.manifest"] = Application,
            ["TestAddin.dll"] = "dll"
        });

        var result = await new VstoBundlePreflight().InspectAsync(stream);

        Assert.False(result.Success);
        Assert.Equal(VstoBundleError.UnsafeEntryPath, result.Error);
    }

    [Fact]
    public async Task Inspect_RejectsCaseCollidingEntries()
    {
        var stream = BuildArchive(new Dictionary<string, string>
        {
            ["TestAddin.vsto"] = Deployment,
            ["TestAddin.dll.manifest"] = Application,
            ["TestAddin.dll"] = "dll",
            ["testaddin.dll"] = "dll"
        });

        var result = await new VstoBundlePreflight().InspectAsync(stream);

        Assert.False(result.Success);
        Assert.Equal(VstoBundleError.DuplicateEntryPath, result.Error);
    }

    [Fact]
    public async Task Inspect_RejectsMultipleRootDeploymentManifests()
    {
        var stream = BuildArchive(new Dictionary<string, string>
        {
            ["TestAddin.vsto"] = Deployment,
            ["Other.vsto"] = Deployment,
            ["TestAddin.dll.manifest"] = Application,
            ["TestAddin.dll"] = "dll"
        });

        var result = await new VstoBundlePreflight().InspectAsync(stream);

        Assert.False(result.Success);
        Assert.Equal(VstoBundleError.AmbiguousDeploymentManifest, result.Error);
    }

    [Fact]
    public async Task Inspect_RejectsMissingReferencedPayload()
    {
        var stream = BuildArchive(new Dictionary<string, string>
        {
            ["TestAddin.vsto"] = Deployment,
            ["TestAddin.dll.manifest"] = Application
        });

        var result = await new VstoBundlePreflight().InspectAsync(stream);

        Assert.False(result.Success);
        Assert.Equal(VstoBundleError.MissingReference, result.Error);
    }

    [Fact]
    public void ManifestXml_RejectsDtd()
    {
        const string manifest = """
            <?xml version="1.0"?>
            <!DOCTYPE assembly [<!ENTITY x "boom">]>
            <assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity name="a" version="1.0.0.0" /></assembly>
            """;

        Assert.Throws<VstoManifestFormatException>(() =>
            VstoManifestXml.Load(Encoding.UTF8.GetBytes(manifest), 1024 * 1024));
    }

    [Fact]
    public async Task Detector_AcceptsVstoZipCompoundExtensionAndRejectsPlainZip()
    {
        var detector = new ArtifactTypeDetector();
        await using var stream = BuildArchive(new Dictionary<string, string>
        {
            ["TestAddin.vsto"] = Deployment,
            ["TestAddin.dll.manifest"] = Application,
            ["TestAddin.dll"] = "dll",
            ["TestAddin.dll.config"] = "config",
            ["tr/TestAddin.resources.dll"] = "resources"
        });
        stream.Position = 0;
        var accepted = await detector.DetectAsync("TestAddin.vsto.zip", stream, CancellationToken.None);
        Assert.True(accepted.IsSuccess, accepted.ErrorDetail);
        Assert.Equal(ArtifactType.Vsto, accepted.DetectedType);

        stream.Position = 0;
        var plainZip = await detector.DetectAsync("TestAddin.zip", stream, CancellationToken.None);
        Assert.False(plainZip.IsSuccess);
        Assert.Equal(DetectionErrorKind.UnsupportedType, plainZip.ErrorKind);

        var invalid = new MemoryStream(Encoding.UTF8.GetBytes("<not-a-zip />"));
        var mismatch = await detector.DetectAsync("TestAddin.vsto.zip", invalid, CancellationToken.None);
        Assert.False(mismatch.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, mismatch.ErrorKind);
    }


    [Fact]
    public void CodeSigningCertificatePolicy_SupportsVsto_RequiresRsa()
    {
        using var rsa = RSA.Create(2048);
        var rsaRequest = new CertificateRequest("CN=RSA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var rsaCertificate = rsaRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddYears(1));
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecdsaRequest = new CertificateRequest("CN=ECDSA", ecdsa, HashAlgorithmName.SHA256);
        using var ecdsaCertificate = ecdsaRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddYears(1));

        Assert.True(CodeSigningCertificatePolicy.SupportsVsto(rsaCertificate.RawData));
        Assert.False(CodeSigningCertificatePolicy.SupportsVsto(ecdsaCertificate.RawData));
    }

    private static MemoryStream BuildArchive(IReadOnlyDictionary<string, string> entries)
    {
        var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var pair in entries)
            {
                var entry = archive.CreateEntry(pair.Key);
                using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
                writer.Write(pair.Value);
            }
        }

        stream.Position = 0;
        return stream;
    }
}
