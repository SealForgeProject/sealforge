using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using SealForge.Domain.Enums;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>Unit tests for the verifier's authorized-leaf boundary, not real signatures.</summary>
[SupportedOSPlatform("linux")]
public sealed class AuthorizedSignerVerificationTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sealforge-authorized-signer-" + Guid.NewGuid().ToString("N"));
    private const string Fingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    public AuthorizedSignerVerificationTests() => Directory.CreateDirectory(_root);

    [Fact]
    public async Task Authenticode_RequiresExactPermissionLeafHash()
    {
        var artifact = Path.Combine(_root, "sample.exe");
        var ca = Path.Combine(_root, "ca.pem");
        var executable = Path.Combine(_root, "verify");
        await File.WriteAllTextAsync(artifact, "unit test artifact");
        await File.WriteAllTextAsync(ca, "unit test trust bundle");
        await File.WriteAllTextAsync(executable, """
            #!/bin/sh
            found=no
            while [ "$#" -gt 0 ]; do
              if [ "$1" = "-require-leaf-hash" ]; then
                shift
                [ "$1" = "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" ] || exit 12
                found=yes
              fi
              shift
            done
            [ "$found" = yes ] || exit 11
            printf 'Signature verification: ok\nTimestamp Server Signature verification: ok\n'
            """);
        File.SetUnixFileMode(executable, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = executable,
            TrustedCertificateBundlePath = ca,
            TimestampCertificateBundlePath = ca
        });
        var result = await tool.VerifyAsync(artifact, ArtifactType.Exe, Fingerprint, CancellationToken.None);
        Assert.True(result.IsSigned, result.Detail ?? result.Message);
    }

    [Fact]
    public async Task Nuget_RequiresExactPermissionCertificateFingerprint()
    {
        var artifact = Path.Combine(_root, "sample.nupkg");
        var ca = Path.Combine(_root, "ca.pem");
        var executable = Path.Combine(_root, "dotnet-verify");
        var timestampBundle = await WriteTimestampedPackageAsync(artifact);
        await File.WriteAllTextAsync(ca, "unit test trust bundle");
        await File.WriteAllTextAsync(executable, """
            #!/bin/sh
            found=no
            while [ "$#" -gt 0 ]; do
              if [ "$1" = "--certificate-fingerprint" ]; then
                shift
                [ "$1" = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" ] || exit 12
                found=yes
              fi
              shift
            done
            [ "$found" = yes ] || exit 11
            """);
        File.SetUnixFileMode(executable, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            DotnetExecutablePath = executable,
            TrustedCertificateBundlePath = ca,
            TimestampCertificateBundlePath = timestampBundle
        });
        var nugetResult = await tool.VerifyAsync(artifact, ArtifactType.Nupkg, Fingerprint, CancellationToken.None);
        Assert.True(nugetResult.IsSigned, nugetResult.Detail ?? nugetResult.Message);
    }

    [Fact]
    public async Task Nuget_TimestampAuthorityOutsideTheConfiguredBundle_IsRejected()
    {
        var artifact = Path.Combine(_root, "sample.nupkg");
        var ca = Path.Combine(_root, "ca.pem");
        var wrongTimestampBundle = Path.Combine(_root, "wrong-timestamp.pem");
        var executable = Path.Combine(_root, "dotnet-verify-ok");
        await WriteTimestampedPackageAsync(artifact);
        await File.WriteAllTextAsync(ca, "unit test trust bundle");
        var unrelatedRoot = await NuGetTestPackageFactory.CreateUnrelatedAuthorityAsync(
            Path.Combine(_root, "unrelated"));
        await File.WriteAllTextAsync(
            wrongTimestampBundle,
            await File.ReadAllTextAsync(unrelatedRoot));
        await File.WriteAllTextAsync(executable, """
            #!/bin/sh
            exit 0
            """);
        File.SetUnixFileMode(executable, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            DotnetExecutablePath = executable,
            TrustedCertificateBundlePath = ca,
            TimestampCertificateBundlePath = wrongTimestampBundle
        });

        var result = await tool.VerifyAsync(artifact, ArtifactType.Nupkg, Fingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.Equal(SigningErrorCode.TIMESTAMP_UNTRUSTED, result.ErrorCode);
    }

    [RealSignedNuGetFact]
    public async Task Nuget_RealSignedPackageWithSdkTimestampBundle_IsAcceptedByRealCli()
    {
        var fixture = RealSignedNuGetFixture.Find(out var reason);
        Assert.NotNull(fixture);
        var ca = Path.Combine(_root, "ca.pem");
        await File.WriteAllTextAsync(ca, "unit test trust bundle");
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            DotnetExecutablePath = fixture!.DotnetPath,
            TrustedCertificateBundlePath = ca,
            TimestampCertificateBundlePath = fixture.TimestampBundlePath
        });

        var result = await tool.VerifyAsync(
            fixture.PackagePath,
            ArtifactType.Nupkg,
            fixture.SignerFingerprint,
            CancellationToken.None);

        Assert.True(result.IsSigned, result.Detail ?? result.Message ?? reason);
    }

    [RealSignedNuGetFact]
    public async Task Nuget_RealSignedPackageWithWrongPermissionFingerprint_IsRejectedByRealCli()
    {
        var fixture = RealSignedNuGetFixture.Find(out var reason);
        Assert.NotNull(fixture);
        var ca = Path.Combine(_root, "ca.pem");
        await File.WriteAllTextAsync(ca, "unit test trust bundle");
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            DotnetExecutablePath = fixture!.DotnetPath,
            TrustedCertificateBundlePath = ca,
            TimestampCertificateBundlePath = fixture.TimestampBundlePath
        });

        var result = await tool.VerifyAsync(
            fixture.PackagePath,
            ArtifactType.Nupkg,
            new string('B', 64),
            CancellationToken.None);

        Assert.False(result.IsSigned, result.Detail ?? result.Message ?? reason);
    }

    [Theory]
    [InlineData("")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA::")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ")]
    public async Task MalformedExpectedIdentity_IsDeniedBeforeCommand(string expected)
    {
        var artifact = Path.Combine(_root, "sample.exe");
        var marker = Path.Combine(_root, "executed");
        var ca = Path.Combine(_root, "ca.pem");
        var executable = Path.Combine(_root, "verify-malformed");
        await File.WriteAllTextAsync(artifact, "unit test artifact");
        await File.WriteAllTextAsync(ca, "unit test trust bundle");
        await File.WriteAllTextAsync(executable, $"#!/bin/sh\ntouch '{marker}'\nexit 0\n");
        File.SetUnixFileMode(executable, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = executable,
            TrustedCertificateBundlePath = ca,
            TimestampCertificateBundlePath = ca
        });
        var result = await tool.VerifyAsync(artifact, ArtifactType.Exe, expected, CancellationToken.None);
        Assert.False(result.IsSigned);
        Assert.False(File.Exists(marker));
    }

    [Fact]
    public async Task NestedSignerFailureOutput_IsDeniedEvenWhenCommandExitsZero()
    {
        var artifact = Path.Combine(_root, "nested.exe");
        var ca = Path.Combine(_root, "ca.pem");
        var executable = Path.Combine(_root, "verify-nested");
        await File.WriteAllTextAsync(artifact, "unit test artifact");
        await File.WriteAllTextAsync(ca, "unit test trust bundle");
        await File.WriteAllTextAsync(executable, """
            #!/bin/sh
            printf 'Leaf hash match: ok\nSignature verification: ok\nTimestamp Server Signature verification: ok\n'
            printf 'Leaf hash match: failed\nSignature verification: failed\nNumber of verified signatures: 2\n'
            exit 0
            """);
        File.SetUnixFileMode(executable, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = executable,
            TrustedCertificateBundlePath = ca,
            TimestampCertificateBundlePath = ca
        });
        var result = await tool.VerifyAsync(artifact, ArtifactType.Exe, Fingerprint, CancellationToken.None);
        Assert.False(result.IsSigned);
        Assert.Equal(SigningErrorCode.CHAIN_BROKEN, result.ErrorCode);
    }

    private async Task<string> WriteTimestampedPackageAsync(string path)
    {
        var rootKey = Path.Combine(_root, "tsa-root.key");
        var rootCert = Path.Combine(_root, "tsa-root.crt");
        var tsaKey = Path.Combine(_root, "tsa.key");
        var tsaRequest = Path.Combine(_root, "tsa.csr");
        var tsaCert = Path.Combine(_root, "tsa.crt");
        var extensions = Path.Combine(_root, "tsa-ext.cnf");
        await RunAsync("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", rootKey, "-out", rootCert, "-days", "2",
            "-subj", "/CN=SealForge Test TSA Root",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign");
        await File.WriteAllTextAsync(extensions, """
            basicConstraints=critical,CA:FALSE
            keyUsage=critical,digitalSignature
            extendedKeyUsage=critical,timeStamping
            """);
        await RunAsync("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", tsaKey, "-out", tsaRequest, "-subj", "/CN=SealForge Test TSA");
        await RunAsync("openssl", "x509", "-req", "-in", tsaRequest,
            "-CA", rootCert, "-CAkey", rootKey, "-CAcreateserial",
            "-out", tsaCert, "-days", "2", "-extfile", extensions);

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=SealForge Test Signer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(5));
        var content = new ContentInfo(new byte[] { 0x01 });

        // The signature does not cover unsigned attributes, so the timestamp
        // requested for this signature stays valid after it is attached.
        var unsignedCms = new SignedCms(content);
        unsignedCms.ComputeSignature(new CmsSigner(certificate));
        var signaturePath = Path.Combine(_root, "signer.sig");
        await File.WriteAllBytesAsync(signaturePath, unsignedCms.SignerInfos[0].GetSignature());

        var queryPath = Path.Combine(_root, "request.tsq");
        var responsePath = Path.Combine(_root, "response.tsr");
        await RunAsync("openssl", "ts", "-query", "-data", signaturePath, "-sha256", "-cert",
            "-out", queryPath);
        await RunAsync("openssl", "ts", "-reply", "-queryfile", queryPath,
            "-signer", tsaCert, "-inkey", tsaKey, "-chain", tsaCert,
            "-token_out", "-out", responsePath);

        var cms = new SignedCms(content);
        var signer = new CmsSigner(certificate);
        signer.UnsignedAttributes.Add(new AsnEncodedData(
            new Oid("1.2.840.113549.1.9.16.2.14", "RFC 3161 timestamp"),
            await File.ReadAllBytesAsync(responsePath)));
        cms.ComputeSignature(signer);

        await using var stream = File.Create(path);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Create);
        var entry = archive.CreateEntry(".signature.p7s");
        await using var entryStream = entry.Open();
        await entryStream.WriteAsync(cms.Encode());

        return rootCert;
    }

    private static async Task RunAsync(string fileName, params string[] arguments)
    {
        var startInfo = new ProcessStartInfo(fileName)
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };
        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"Could not start {fileName}.");
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
            throw new InvalidOperationException(
                $"{fileName} failed: {await process.StandardError.ReadToEndAsync()}");
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
