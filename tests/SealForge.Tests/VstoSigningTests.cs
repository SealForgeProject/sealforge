using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Enums;
using SealForge.Worker.Jsign;
using Xunit;

namespace SealForge.Tests;

public sealed class VstoSigningTests
{
    [Fact]
    public async Task SignAsync_LocalBundle_SignsBothManifestsAndVerifierAccepts()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();
        var tool = new VstoSigningTool(
            fixture.CreateKeyOpener(),
            new VstoTimestampClient(fixture.CreateTimestampHttpClient()));
        var target = fixture.CreateTarget();

        var result = await tool.SignAsync(zipPath, target);

        Assert.True(result.Success, result.Message + " " + result.Detail);
        Assert.Equal(2, result.Manifests!.Count);
        var verifier = new VstoBundleVerifier(new AuthenticodeVerificationOptions
        {
            TrustedCertificateBundlePath = fixture.CodeSigningRootPath,
            TimestampCertificateBundlePath = fixture.TimestampRootPath
        });
        var verification = await verifier.VerifyAsync(zipPath, target.CertificateFingerprint);
        Assert.True(verification.IsSigned, verification.Message + " " + verification.Detail);

        using var archive = ZipFile.OpenRead(zipPath);
        var deployment = ReadEntryText(archive, "TestAddin.vsto");
        var application = ReadEntryText(archive, "TestAddin.dll.manifest");
        var deploymentDocument = new XmlDocument { PreserveWhitespace = true };
        deploymentDocument.LoadXml(deployment);
        var applicationDocument = new XmlDocument { PreserveWhitespace = true };
        applicationDocument.LoadXml(application);
        var namespaces = new XmlNamespaceManager(deploymentDocument.NameTable);
        namespaces.AddNamespace("as", "http://schemas.microsoft.com/windows/pki/2005/Authenticode");
        namespaces.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
        Assert.Single(deploymentDocument.SelectNodes("//as:Timestamp", namespaces)!);
        Assert.Single(applicationDocument.SelectNodes("//as:Timestamp", namespaces)!);
        Assert.Single(deploymentDocument.SelectNodes("//ds:Signature[@Id='StrongNameSignature']", namespaces)!);
        Assert.Single(deploymentDocument.SelectNodes("//ds:Signature[@Id='AuthenticodeSignature']", namespaces)!);
    }

    private static string ReadEntryText(ZipArchive archive, string name)
    {
        using var reader = new StreamReader(archive.GetEntry(name)!.Open(), Encoding.UTF8);
        return reader.ReadToEnd();
    }

    [Fact]
    public async Task SignAsync_ClickOnceMappedLayout_UpdatesPhysicalManifestAndPreservesUnreferencedFiles()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        const string versionDir = "Application Files/TestAddin_1_0_0_1";
        var deployment = """
            <?xml version="1.0" encoding="utf-8"?>
            <asmv1:assembly xmlns:asmv1="urn:schemas-microsoft-com:asm.v1" xmlns="urn:schemas-microsoft-com:asm.v2" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" manifestVersion="1.0">
              <asmv1:assemblyIdentity name="TestAddin.vsto" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" />
              <description xmlns="urn:schemas-microsoft-com:asm.v1" />
              <deployment install="false" mapFileExtensions="true" />
              <dependency>
                <dependentAssembly dependencyType="install" codebase="Application Files\TestAddin_1_0_0_1\TestAddin.dll.manifest" size="1">
                  <assemblyIdentity name="TestAddin.dll" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" type="win32" />
                  <hash><dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" /><dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue></hash>
                </dependentAssembly>
              </dependency>
            </asmv1:assembly>
            """;
        var application = """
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
            </asmv1:assembly>
            """;
        var payload = Encoding.UTF8.GetBytes("final addin payload");
        var config = Encoding.UTF8.GetBytes("<configuration />");
        var extra = Encoding.UTF8.GetBytes("unreferenced runtime file");
        var zipPath = fixture.CreateBundleFromEntries(new Dictionary<string, byte[]>
        {
            ["TestAddin.vsto"] = Encoding.UTF8.GetBytes(deployment),
            [versionDir + "/TestAddin.vsto"] = Encoding.UTF8.GetBytes(deployment),
            [versionDir + "/TestAddin.dll.manifest.deploy"] = Encoding.UTF8.GetBytes(application),
            [versionDir + "/TestAddin.dll.deploy"] = payload,
            [versionDir + "/TestAddin.dll.config.deploy"] = config,
            [versionDir + "/readme.txt.deploy"] = extra
        });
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
        using var archive = ZipFile.OpenRead(zipPath);
        Assert.NotNull(archive.GetEntry(versionDir + "/TestAddin.dll.manifest.deploy"));
        Assert.Null(archive.GetEntry(versionDir + "/TestAddin.dll.manifest"));
        Assert.Equal(payload, ReadEntryBytes(archive, versionDir + "/TestAddin.dll.deploy"));
        Assert.Equal(extra, ReadEntryBytes(archive, versionDir + "/readme.txt.deploy"));
        Assert.Equal(
            ReadEntryText(archive, "TestAddin.vsto"),
            ReadEntryText(archive, versionDir + "/TestAddin.vsto"));
        var signedApplicationBytes = ReadEntryBytes(archive, versionDir + "/TestAddin.dll.manifest.deploy");
        var signedDeployment = ReadEntryText(archive, "TestAddin.vsto");
        var expectedHash = Convert.ToBase64String(SHA256.HashData(signedApplicationBytes));
        Assert.Contains(expectedHash, signedDeployment);
        Assert.Contains($"size=\"{signedApplicationBytes.Length}\"", signedDeployment);
    }

    [Fact]
    public async Task SignAsync_WhenPayloadIsModifiedAfterSigning_VerifierRejects()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();
        var tool = new VstoSigningTool(
            fixture.CreateKeyOpener(),
            new VstoTimestampClient(fixture.CreateTimestampHttpClient()));
        var target = fixture.CreateTarget();
        var signed = await tool.SignAsync(zipPath, target);
        Assert.True(signed.Success, signed.Detail);
        RewriteEntry(zipPath, "TestAddin.dll", Encoding.UTF8.GetBytes("tampered payload"));
        var verifier = new VstoBundleVerifier(new AuthenticodeVerificationOptions
        {
            TrustedCertificateBundlePath = fixture.CodeSigningRootPath,
            TimestampCertificateBundlePath = fixture.TimestampRootPath
        });

        var verification = await verifier.VerifyAsync(zipPath, target.CertificateFingerprint);

        Assert.False(verification.IsSigned);
        Assert.Equal(SigningErrorCode.VSTO_VERIFICATION_FAILED, verification.ErrorCode);
    }

    [Fact]
    public async Task SignAsync_WhenCertificateIsEcdsa_RejectsWithCertificateNotRsa()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=ECDSA Publisher", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, false));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddYears(1));
        var opener = new FixedKeyOpener(certificate.RawData, data => ecdsa.SignData(data, HashAlgorithmName.SHA256));
        var tool = new VstoSigningTool(opener, new VstoTimestampClient(fixture.CreateTimestampHttpClient()));
        var target = fixture.CreateTarget() with
        {
            CertificateFingerprint = Convert.ToHexStringLower(SHA256.HashData(certificate.RawData)),
            CertificateThumbprint = certificate.Thumbprint.ToLowerInvariant()
        };

        var result = await tool.SignAsync(zipPath, target);

        Assert.False(result.Success);
        Assert.Equal(SigningErrorCode.VSTO_CERTIFICATE_NOT_RSA, result.ErrorCode);
        Assert.Equal(VstoSigningStage.Sign, result.FailedStage);
    }

    private static byte[] ReadEntryBytes(ZipArchive archive, string name)
    {
        using var stream = archive.GetEntry(name)!.Open();
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }

    private static void RewriteEntry(string zipPath, string entryName, byte[] replacement)
    {
        var tempPath = zipPath + ".tamper";
        using (var input = ZipFile.OpenRead(zipPath))
        using (var outputStream = File.Create(tempPath))
        using (var output = new ZipArchive(outputStream, ZipArchiveMode.Create))
        {
            foreach (var entry in input.Entries)
            {
                var target = output.CreateEntry(entry.FullName, CompressionLevel.Optimal);
                using var destination = target.Open();
                if (entry.FullName == entryName)
                    destination.Write(replacement);
                else
                    using (var source = entry.Open())
                        source.CopyTo(destination);
            }
        }
        File.Move(tempPath, zipPath, overwrite: true);
    }

    [Fact]
    public async Task Verifier_RejectsManifestWhenRfc3161TimestampIsRemoved()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();
        var tool = new VstoSigningTool(
            fixture.CreateKeyOpener(),
            new VstoTimestampClient(fixture.CreateTimestampHttpClient()));
        var target = fixture.CreateTarget();
        var signed = await tool.SignAsync(zipPath, target);
        Assert.True(signed.Success, signed.Detail);

        using (var archive = ZipFile.OpenRead(zipPath))
        {
            var bytes = ReadEntryBytes(archive, "TestAddin.dll.manifest");
            var document = new XmlDocument { PreserveWhitespace = true };
            document.Load(new MemoryStream(bytes));
            var namespaces = new XmlNamespaceManager(document.NameTable);
            namespaces.AddNamespace("ds", "http://www.w3.org/2000/09/xmldsig#");
            namespaces.AddNamespace("as", "http://schemas.microsoft.com/windows/pki/2005/Authenticode");
            var timestamp = document.SelectSingleNode("//ds:Object[as:Timestamp]", namespaces);
            Assert.NotNull(timestamp);
            timestamp!.ParentNode!.RemoveChild(timestamp);
            RewriteEntry(zipPath, "TestAddin.dll.manifest", Encoding.UTF8.GetBytes(document.OuterXml));
        }

        var verifier = new VstoBundleVerifier(new AuthenticodeVerificationOptions
        {
            TrustedCertificateBundlePath = fixture.CodeSigningRootPath,
            TimestampCertificateBundlePath = fixture.TimestampRootPath
        });
        var verification = await verifier.VerifyAsync(zipPath, target.CertificateFingerprint);
        Assert.False(verification.IsSigned);
        Assert.Equal(SigningErrorCode.TIMESTAMP_UNTRUSTED, verification.ErrorCode);
    }

    [Fact]
    public async Task Verifier_RejectsLineEndingChangeInSignedManifest()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();
        var tool = new VstoSigningTool(
            fixture.CreateKeyOpener(),
            new VstoTimestampClient(fixture.CreateTimestampHttpClient()));
        var target = fixture.CreateTarget();
        var signed = await tool.SignAsync(zipPath, target);
        Assert.True(signed.Success, signed.Detail);
        using (var archive = ZipFile.OpenRead(zipPath))
        {
            var bytes = ReadEntryBytes(archive, "TestAddin.dll.manifest");
            var text = Encoding.UTF8.GetString(bytes).Replace("\n", "\r\n", StringComparison.Ordinal);
            RewriteEntry(zipPath, "TestAddin.dll.manifest", Encoding.UTF8.GetBytes(text));
        }

        var verifier = new VstoBundleVerifier(new AuthenticodeVerificationOptions
        {
            TrustedCertificateBundlePath = fixture.CodeSigningRootPath,
            TimestampCertificateBundlePath = fixture.TimestampRootPath
        });
        var verification = await verifier.VerifyAsync(zipPath, target.CertificateFingerprint);
        Assert.False(verification.IsSigned);
        Assert.Equal(SigningErrorCode.VSTO_VERIFICATION_FAILED, verification.ErrorCode);
    }

    [Fact]
    public async Task SignAsync_ResigningRemovesPreviousPublisherCertificate()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();
        var firstTool = new VstoSigningTool(
            fixture.CreateKeyOpener(),
            new VstoTimestampClient(fixture.CreateTimestampHttpClient()));
        var firstTarget = fixture.CreateTarget();
        var first = await firstTool.SignAsync(zipPath, firstTarget);
        Assert.True(first.Success, first.Detail);

        using var secondKey = RSA.Create(3072);
        var secondRequest = new CertificateRequest(
            "CN=Second Publisher", secondKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        secondRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        secondRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        secondRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, false));
        using var secondCertificate = secondRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddYears(1));
        var secondRootPath = Path.Combine(fixture.RootDirectory, "second-publisher.pem");
        await File.WriteAllTextAsync(secondRootPath, secondCertificate.ExportCertificatePem());
        var secondTool = new VstoSigningTool(
            new FixedKeyOpener(secondCertificate.RawData,
                data => secondKey.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)),
            new VstoTimestampClient(fixture.CreateTimestampHttpClient()));
        var secondTarget = fixture.CreateTarget() with
        {
            CertificateThumbprint = secondCertificate.Thumbprint.ToLowerInvariant(),
            CertificateFingerprint = Convert.ToHexStringLower(SHA256.HashData(secondCertificate.RawData))
        };

        var second = await secondTool.SignAsync(zipPath, secondTarget);

        Assert.True(second.Success, second.Message + " " + second.Detail);
        var verifier = new VstoBundleVerifier(new AuthenticodeVerificationOptions
        {
            TrustedCertificateBundlePath = secondRootPath,
            TimestampCertificateBundlePath = fixture.TimestampRootPath
        });
        var verification = await verifier.VerifyAsync(zipPath, secondTarget.CertificateFingerprint);
        Assert.True(verification.IsSigned, verification.Message + " " + verification.Detail);
        using var archive = ZipFile.OpenRead(zipPath);
        var manifests = ReadEntryText(archive, "TestAddin.vsto") + ReadEntryText(archive, "TestAddin.dll.manifest");
        Assert.Contains("CN=Second Publisher", manifests);
        Assert.DoesNotContain("CN=SealForge Test Publisher", manifests);
    }
}

internal sealed class VstoTestFixture : IAsyncDisposable
{
    private readonly string _root;
    private readonly RSA _leafKey;
    private readonly X509Certificate2 _leafCertificate;
    private readonly X509Certificate2 _codeRootCertificate;
    private readonly RSA _codeRootKey;
    private readonly string _tsaCertPath;
    private readonly string _tsaKeyPath;

    private VstoTestFixture(
        string root,
        RSA leafKey,
        X509Certificate2 leafCertificate,
        X509Certificate2 codeRootCertificate,
        RSA codeRootKey,
        string tsaCertPath,
        string tsaKeyPath,
        string codeRootPath,
        string timestampRootPath)
    {
        _root = root;
        _leafKey = leafKey;
        _leafCertificate = leafCertificate;
        _codeRootCertificate = codeRootCertificate;
        _codeRootKey = codeRootKey;
        _tsaCertPath = tsaCertPath;
        _tsaKeyPath = tsaKeyPath;
        CodeSigningRootPath = codeRootPath;
        TimestampRootPath = timestampRootPath;
    }

    public string RootDirectory => _root;
    public string CodeSigningRootPath { get; }
    public string TimestampRootPath { get; }

    public static async Task<VstoTestFixture> CreateAsync()
    {
        var root = Path.Combine(Path.GetTempPath(), "sealforge-vsto-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var now = DateTimeOffset.UtcNow;

        using var codeRootKey = RSA.Create(2048);
        var codeRootRequest = new CertificateRequest(
            "CN=SealForge Test Code Signing Root", codeRootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        codeRootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        codeRootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        codeRootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(codeRootRequest.PublicKey, false));
        using var codeRoot = codeRootRequest.CreateSelfSigned(now.AddHours(-1), now.AddYears(2));
        var codeRootPath = Path.Combine(root, "code-root.pem");
        await File.WriteAllTextAsync(codeRootPath, codeRoot.ExportCertificatePem());

        var leafKey = RSA.Create(3072);
        var leafRequest = new CertificateRequest(
            "CN=SealForge Test Publisher", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.3") }, false));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        using var leafPublic = leafRequest.Create(codeRoot, now.AddHours(-1), now.AddYears(1), RandomNumberGenerator.GetBytes(16));
        var leafCertificate = leafPublic.CopyWithPrivateKey(leafKey);

        using var tsaRootKey = RSA.Create(2048);
        var tsaRootRequest = new CertificateRequest(
            "CN=SealForge Test TSA Root", tsaRootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        tsaRootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        tsaRootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using var tsaRoot = tsaRootRequest.CreateSelfSigned(now.AddHours(-1), now.AddYears(2));
        var timestampRootPath = Path.Combine(root, "tsa-root.pem");
        await File.WriteAllTextAsync(timestampRootPath, tsaRoot.ExportCertificatePem());

        var tsaKey = RSA.Create(2048);
        var tsaRequest = new CertificateRequest(
            "CN=SealForge Test TSA", tsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        tsaRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        tsaRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        tsaRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, true));
        using var tsaPublic = tsaRequest.Create(tsaRoot, now.AddHours(-1), now.AddYears(1), RandomNumberGenerator.GetBytes(16));
        using var tsaCertificate = tsaPublic.CopyWithPrivateKey(tsaKey);
        var tsaCertPath = Path.Combine(root, "tsa.pem");
        var tsaKeyPath = Path.Combine(root, "tsa-key.pem");
        await File.WriteAllTextAsync(tsaCertPath, tsaCertificate.ExportCertificatePem());
        await File.WriteAllTextAsync(tsaKeyPath, tsaKey.ExportPkcs8PrivateKeyPem());

        return new VstoTestFixture(
            root, leafKey, leafCertificate, codeRoot, codeRootKey,
            tsaCertPath, tsaKeyPath, codeRootPath, timestampRootPath);
    }

    public string CertificateFingerprint =>
        Convert.ToHexStringLower(SHA256.HashData(_leafCertificate.RawData));

    public string CertificateThumbprint =>
        _leafCertificate.Thumbprint.ToLowerInvariant();

    public SigningTarget CreateTarget() => new(
        Guid.NewGuid(),
        Guid.NewGuid(),
        "test-module",
        0,
        "serial",
        "manufacturer",
        CertificateThumbprint,
        CertificateFingerprint,
        "Test Label",
        "01",
        "http://tsa.test/rfc3161");

    public IVstoKeyOpener CreateKeyOpener() => new TestKeyOpener(_leafKey, _leafCertificate.RawData);

    public HttpClient CreateTimestampHttpClient() =>
        new(new TestTimestampHandler(_tsaCertPath, _tsaKeyPath));

    public string CreateBundleFromEntries(IReadOnlyDictionary<string, byte[]> entries, string fileName = "bundle.vsto.zip")
    {
        var zipPath = Path.Combine(_root, fileName);
        using var stream = File.Create(zipPath);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Create);
        foreach (var pair in entries)
            Write(archive, pair.Key, pair.Value);
        return zipPath;
    }

    public string CreateBundle()
    {
        var zipPath = Path.Combine(_root, "bundle.vsto.zip");
        using var stream = File.Create(zipPath);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Create);
        Write(archive, "TestAddin.vsto", DeploymentManifest);
        Write(archive, "TestAddin.dll.manifest", ApplicationManifest);
        Write(archive, "TestAddin.dll", Encoding.UTF8.GetBytes("dummy addin"));
        Write(archive, "TestAddin.dll.config", Encoding.UTF8.GetBytes("<configuration />"));
        return zipPath;
    }

    private static string DeploymentManifest => """
        <?xml version="1.0" encoding="utf-8"?>
        <asmv1:assembly xmlns:asmv1="urn:schemas-microsoft-com:asm.v1" xmlns="urn:schemas-microsoft-com:asm.v2" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" xmlns:asmv2="urn:schemas-microsoft-com:asm.v2" manifestVersion="1.0">
          <asmv1:assemblyIdentity name="TestAddin.vsto" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" />
          <description xmlns="urn:schemas-microsoft-com:asm.v1" asmv2:publisher="Test" asmv2:product="Test" />
          <deployment install="false" />
          <dependency>
            <dependentAssembly dependencyType="install" codebase="TestAddin.dll.manifest" size="1">
              <assemblyIdentity name="TestAddin.dll" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" type="win32" />
              <hash>
                <dsig:Transforms><dsig:Transform Algorithm="urn:schemas-microsoft-com:HashTransforms.Identity" /></dsig:Transforms>
                <dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" />
                <dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue>
              </hash>
            </dependentAssembly>
          </dependency>
        </asmv1:assembly>
        """;

    private static string ApplicationManifest => """
        <?xml version="1.0" encoding="utf-8"?>
        <asmv1:assembly xmlns:asmv1="urn:schemas-microsoft-com:asm.v1" xmlns="urn:schemas-microsoft-com:asm.v2" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" xmlns:asmv2="urn:schemas-microsoft-com:asm.v2" manifestVersion="1.0">
          <asmv1:assemblyIdentity name="TestAddin.dll" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" type="win32" />
          <description xmlns="urn:schemas-microsoft-com:asm.v1">Test</description>
          <dependency>
            <dependentAssembly dependencyType="install" codebase="TestAddin.dll" size="1">
              <assemblyIdentity name="TestAddin.dll" version="1.0.0.0" publicKeyToken="0000000000000000" language="neutral" processorArchitecture="msil" type="win32" />
              <hash>
                <dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" />
                <dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue>
              </hash>
            </dependentAssembly>
          </dependency>
          <file name="TestAddin.dll.config" size="1">
            <hash>
              <dsig:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" />
              <dsig:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</dsig:DigestValue>
            </hash>
          </file>
        </asmv1:assembly>
        """;

    private static void Write(ZipArchive archive, string name, byte[] bytes)
    {
        var entry = archive.CreateEntry(name);
        using var stream = entry.Open();
        stream.Write(bytes);
    }

    private static void Write(ZipArchive archive, string name, string text) =>
        Write(archive, name, Encoding.UTF8.GetBytes(text));

    public ValueTask DisposeAsync()
    {
        _leafCertificate.Dispose();
        _leafKey.Dispose();
        _codeRootKey.Dispose();
        _codeRootCertificate.Dispose();
        try
        {
            if (Directory.Exists(_root))
                Directory.Delete(_root, recursive: true);
        }
        catch (IOException) { }
        return ValueTask.CompletedTask;
    }

    private sealed class TestKeyOpener(RSA key, byte[] certDer) : IVstoKeyOpener
    {
        public Task<VstoKeyOpenOutcome> OpenAsync(SigningTarget target, CancellationToken cancellationToken)
        {
            var handle = new VstoKeyHandle(
                certDer,
                "Test Label",
                0,
                data => key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                () => ValueTask.CompletedTask);
            return Task.FromResult(VstoKeyOpenOutcome.Ok(handle));
        }
    }

    private sealed class TestTimestampHandler(string tsaCertPath, string tsaKeyPath) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var query = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            var dir = Path.Combine(Path.GetTempPath(), "sealforge-vsto-tsa-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                var queryPath = Path.Combine(dir, "request.tsq");
                var replyPath = Path.Combine(dir, "response.tsr");
                await File.WriteAllBytesAsync(queryPath, query, cancellationToken);
                var startInfo = new ProcessStartInfo("openssl")
                {
                    RedirectStandardError = true,
                    RedirectStandardOutput = true
                };
                foreach (var argument in new[]
                         {
                             "ts", "-reply", "-queryfile", queryPath,
                             "-signer", tsaCertPath, "-inkey", tsaKeyPath,
                             "-chain", tsaCertPath, "-out", replyPath
                         })
                    startInfo.ArgumentList.Add(argument);
                using var process = Process.Start(startInfo)
                    ?? throw new InvalidOperationException("openssl not found");
                var stderr = await process.StandardError.ReadToEndAsync(cancellationToken);
                await process.WaitForExitAsync(cancellationToken);
                if (process.ExitCode != 0)
                    throw new InvalidOperationException("openssl ts failed: " + stderr);
                var reply = await File.ReadAllBytesAsync(replyPath, cancellationToken);
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(reply)
                    {
                        Headers = { ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/timestamp-reply") }
                    }
                };
            }
            finally
            {
                try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
            }
        }
    }
}


internal sealed class FixedKeyOpener(byte[] certDer, Func<byte[], byte[]> sign) : IVstoKeyOpener
{
    public Task<VstoKeyOpenOutcome> OpenAsync(SigningTarget target, CancellationToken cancellationToken)
        => Task.FromResult(VstoKeyOpenOutcome.Ok(new VstoKeyHandle(
            certDer, "Test Label", 0, sign, () => ValueTask.CompletedTask)));
}
