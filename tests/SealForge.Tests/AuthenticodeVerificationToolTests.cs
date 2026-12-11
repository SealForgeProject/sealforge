#pragma warning disable CA1416 // The test is guarded by UnixFact.

using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Domain.Enums;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

public sealed class AuthenticodeVerificationToolTests : IDisposable
{
    private readonly string _tempDirectory = Path.Combine(
        Path.GetTempPath(),
        $"sealforge-authenticode-verifier-{Guid.NewGuid():N}");

    private const string ExpectedLeafFingerprint =
        "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";

    public AuthenticodeVerificationToolTests()
    {
        Directory.CreateDirectory(_tempDirectory);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDirectory))
            Directory.Delete(_tempDirectory, recursive: true);
    }

    [UnixFact]
    public async Task VerifyAsync_AuthenticodeSignatureWithTrustedChainAndTimestamp_ReturnsSuccess()
    {
        var artifactPath = await WriteFileAsync("signed.exe", "fixture");
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var verifierPath = await WriteExecutableAsync(
            "osslsigncode-success.sh",
            """
            #!/bin/sh
            printf '%s\n' 'Signature verification: ok'
            printf '%s\n' 'Timestamp Server Signature verification: ok'
            """);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = verifierPath,
            DotnetExecutablePath = "/unused/dotnet",
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(artifactPath, ArtifactType.Exe, ExpectedLeafFingerprint, CancellationToken.None);

        Assert.True(result.IsSigned);
    }

    [UnixFact]
    public async Task VerifyAsync_AuthenticodeSignatureWithoutValidTimestamp_ReturnsFailure()
    {
        var artifactPath = await WriteFileAsync("signed.dll", "fixture");
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var verifierPath = await WriteExecutableAsync(
            "osslsigncode-missing-timestamp.sh",
            """
            #!/bin/sh
            printf '%s\n' 'Signature verification: ok'
            printf '%s\n' 'Timestamp Server Signature verification: failed'
            """);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = verifierPath,
            DotnetExecutablePath = "/unused/dotnet",
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(artifactPath, ArtifactType.Dll, ExpectedLeafFingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.Equal("TIMESTAMP_UNTRUSTED", ReadContractValue(result, "ErrorCode"));
        Assert.Equal("Authenticode timestamp verification failed.", result.Message);
        Assert.Contains(
            "Timestamp Server Signature verification: failed",
            ReadRequiredContractValue(result, "Detail"),
            StringComparison.Ordinal);
    }

    [UnixFact]
    public async Task VerifyAsync_AuthenticodeSignatureWithoutTrustAnchor_ReturnsErrorCodeAndSanitizedDetail()
    {
        var artifactPath = await WriteFileAsync("signed.msi", "fixture");
        var trustStorePath = await WriteFileAsync(
            "trusted-ca.pem",
            """
            -----BEGIN CERTIFICATE-----
            ca-one
            -----END CERTIFICATE-----
            -----BEGIN CERTIFICATE-----
            ca-two
            -----END CERTIFICATE-----
            """);
        var verifierPath = await WriteExecutableAsync(
            "osslsigncode-rejected-chain.sh",
            """
            #!/bin/sh
            printf '%s\n' 'Signature verification: failed'
            printf '%s\n' 'error 20 at 0 depth lookup: unable to get local issuer certificate'
            printf '%s\n' 'artifact=/var/lib/sealforge/artifacts/customer-signed.msi'
            printf '%s\n' 'password=should-never-leak'
            printf '%s\n' 'Timestamp Server Signature verification: ok'
            """);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = verifierPath,
            DotnetExecutablePath = "/unused/dotnet",
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(artifactPath, ArtifactType.Msi, ExpectedLeafFingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.Equal("TRUST_ANCHOR_NOT_FOUND", ReadContractValue(result, "ErrorCode"));
        Assert.Equal("Authenticode signer certificate-chain verification failed.", result.Message);
        var detail = ReadRequiredContractValue(result, "Detail");
        Assert.Contains(
            "Signer certificate has no trusted anchor in bundle (2 CAs).",
            detail,
            StringComparison.Ordinal);
        Assert.Contains("unable to get local issuer certificate", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("/var/lib/sealforge/artifacts/customer-signed.msi", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("should-never-leak", detail, StringComparison.Ordinal);
    }

    [UnixFact]
    public async Task VerifyAsync_AuthenticodeSignatureWithBrokenChain_ReturnsChainBrokenCode()
    {
        var artifactPath = await WriteFileAsync("signed.exe", "fixture");
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var verifierPath = await WriteExecutableAsync(
            "osslsigncode-broken-chain.sh",
            """
            #!/bin/sh
            printf '%s\n' 'Signature verification: failed'
            printf '%s\n' 'certificate chain contains an invalid intermediate certificate'
            printf '%s\n' 'Timestamp Server Signature verification: ok'
            """);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = verifierPath,
            DotnetExecutablePath = "/unused/dotnet",
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        });

        var result = await tool.VerifyAsync(artifactPath, ArtifactType.Exe, ExpectedLeafFingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.Equal("CHAIN_BROKEN", ReadContractValue(result, "ErrorCode"));
        Assert.Equal("Authenticode signer certificate-chain verification failed.", result.Message);
    }

    [UnixFact]
    public async Task VerifyAsync_WhenAuthenticodeToolIsUnavailable_ReturnsToolUnavailableCode()
    {
        var artifactPath = await WriteFileAsync("signed.exe", "fixture");
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = "/opt/private/osslsigncode",
            DotnetExecutablePath = "/unused/dotnet",
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        });

        var result = await tool.VerifyAsync(artifactPath, ArtifactType.Exe, ExpectedLeafFingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.Equal("TOOL_UNAVAILABLE", ReadContractValue(result, "ErrorCode"));
        Assert.Equal("Authenticode verification tool is unavailable.", result.Message);
    }

    [UnixFact]
    public async Task VerifyAsync_AuthenticodePassesConfiguredTrustBundleForSignerAndTimestampAuthority()
    {
        var artifactPath = await WriteFileAsync("signed.exe", "fixture");
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var argumentsPath = Path.Combine(_tempDirectory, "osslsigncode-arguments.txt");
        var verifierPath = await WriteExecutableAsync(
            "osslsigncode-arguments.sh",
            $"""
            #!/bin/sh
            printf '%s\n' "$@" > "{argumentsPath}"
            printf '%s\n' 'Signature verification: ok'
            printf '%s\n' 'Timestamp Server Signature verification: ok'
            """);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = verifierPath,
            DotnetExecutablePath = "/unused/dotnet",
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(artifactPath, ArtifactType.Exe, ExpectedLeafFingerprint, CancellationToken.None);
        var arguments = await File.ReadAllLinesAsync(argumentsPath);

        Assert.True(result.IsSigned);
        Assert.Equal("verify", arguments[0]);
        Assert.Contains("-in", arguments);
        Assert.Equal(artifactPath, arguments[Array.IndexOf(arguments, "-in") + 1]);
        Assert.Contains("-CAfile", arguments);
        Assert.Contains("-TSA-CAfile", arguments);
        var leafFlag = Array.IndexOf(arguments, "-require-leaf-hash");
        Assert.True(leafFlag >= 0, "osslsigncode must be invoked with -require-leaf-hash.");
        Assert.Equal($"sha256:{ExpectedLeafFingerprint}", arguments[leafFlag + 1]);
        Assert.DoesNotContain(arguments, argument =>
            argument.Contains("ignore-timestamp", StringComparison.OrdinalIgnoreCase));
    }

    [UnixFact]
    public async Task VerifyAsync_NuGetPackageUsesDotnetNugetVerifyAll()
    {
        var packagePath = Path.Combine(_tempDirectory, "signed.nupkg");
        var timestampBundle = await NuGetTestPackageFactory.CreateTimestampedAsync(
            Path.Combine(_tempDirectory, "tsa"), packagePath);
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var argumentsPath = Path.Combine(_tempDirectory, "dotnet-arguments.txt");
        var dotnetPath = await WriteExecutableAsync(
            "dotnet-arguments.sh",
            $"""
            #!/bin/sh
            printf '%s\n' "$@" > "{argumentsPath}"
            """);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = "/unused/osslsigncode",
            DotnetExecutablePath = dotnetPath,
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = timestampBundle
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(packagePath, ArtifactType.Nupkg, ExpectedLeafFingerprint, CancellationToken.None);
        var arguments = await File.ReadAllLinesAsync(argumentsPath);

        Assert.True(result.IsSigned, result.Detail ?? result.Message);
        Assert.Equal("nuget", arguments[0]);
        Assert.Equal("verify", arguments[1]);
        Assert.Equal(packagePath, arguments[2]);
        Assert.Contains("--all", arguments);
        var fingerprintFlag = Array.IndexOf(arguments, "--certificate-fingerprint");
        Assert.True(fingerprintFlag >= 0, "dotnet nuget verify must be invoked with --certificate-fingerprint.");
        Assert.Equal(ExpectedLeafFingerprint, arguments[fingerprintFlag + 1]);
    }

    [UnixFact]
    public async Task VerifyAsync_NuGetPackageWithoutRfc3161Timestamp_IsRejected()
    {
        var packagePath = await WriteNupkgAsync("unsigned-timestamp.nupkg", timestamped: false);
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var dotnetPath = await WriteExecutableAsync("dotnet-success.sh", "#!/bin/sh\nexit 0\n");
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = "/unused/osslsigncode",
            DotnetExecutablePath = dotnetPath,
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(packagePath, ArtifactType.Nupkg, ExpectedLeafFingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.Equal("TIMESTAMP_UNTRUSTED", ReadContractValue(result, "ErrorCode"));
    }

    [UnixFact]
    public async Task VerifyAsync_NuGetPackageWithOversizedSignatureEntry_IsRejected()
    {
        var packagePath = Path.Combine(_tempDirectory, "oversized-signature.nupkg");
        await using (var stream = File.Create(packagePath))
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create))
        {
            var entry = archive.CreateEntry(".signature.p7s");
            await using var entryStream = entry.Open();
            await entryStream.WriteAsync(new byte[2 * 1024 * 1024]);
        }
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var dotnetPath = await WriteExecutableAsync("dotnet-success.sh", "#!/bin/sh\nexit 0\n");
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = "/unused/osslsigncode",
            DotnetExecutablePath = dotnetPath,
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(packagePath, ArtifactType.Nupkg, ExpectedLeafFingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.Equal("TIMESTAMP_UNTRUSTED", ReadContractValue(result, "ErrorCode"));
    }

    [UnixFact]
    public async Task VerifyAsync_MissingTimestampBundle_DoesNotFallBackToSignerBundle()
    {
        var artifactPath = await WriteFileAsync("signed.exe", "fixture");
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = "/bin/sh",
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = null
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(
            artifactPath, ArtifactType.Exe, ExpectedLeafFingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.Equal("TRUST_BUNDLE_UNAVAILABLE", ReadContractValue(result, "ErrorCode"));
    }

    [UnixFact]
    public async Task VerifyAsync_AuthenticodeUsesSeparateTimestampTrustBundle()
    {
        var artifactPath = await WriteFileAsync("signed.exe", "fixture");
        var signerBundlePath = await WriteFileAsync("signer-ca.pem", "signer-ca");
        var timestampBundlePath = await WriteFileAsync("timestamp-ca.pem", "timestamp-ca");
        var argumentsPath = Path.Combine(_tempDirectory, "osslsigncode-arguments.txt");
        var verifierPath = await WriteExecutableAsync(
            "osslsigncode-timestamp-bundle.sh",
            $"""
            #!/bin/sh
            printf '%s\n' "$@" > "{argumentsPath}"
            printf '%s\n' 'Signature verification: ok'
            printf '%s\n' 'Timestamp Server Signature verification: ok'
            """);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = verifierPath,
            DotnetExecutablePath = "/unused/dotnet",
            TrustedCertificateBundlePath = signerBundlePath,
            TimestampCertificateBundlePath = timestampBundlePath
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(artifactPath, ArtifactType.Exe, ExpectedLeafFingerprint, CancellationToken.None);
        var arguments = await File.ReadAllLinesAsync(argumentsPath);

        Assert.True(result.IsSigned);
        Assert.Equal(signerBundlePath, arguments[Array.IndexOf(arguments, "-CAfile") + 1]);
        Assert.Equal(timestampBundlePath, arguments[Array.IndexOf(arguments, "-TSA-CAfile") + 1]);
        Assert.NotEqual(
            arguments[Array.IndexOf(arguments, "-CAfile") + 1],
            arguments[Array.IndexOf(arguments, "-TSA-CAfile") + 1]);
    }


    [Theory]
    [InlineData("")]                     // empty fingerprint
    [InlineData("ABC123")]               // truncated / non-strict hex
    [InlineData("AABBCCDDEEFF00112233445566778899AABBCCDDEEFF001122334455667788")] // only 62 hex chars
    [InlineData("GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG")] // non-hex characters
    public async Task VerifyAsync_NonStrictFingerprint_IsRejectedWithoutRunningTheVerifier(string fingerprint)
    {
        var artifactPath = await WriteFileAsync("signed.exe", "fixture");
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        var argumentsPath = Path.Combine(_tempDirectory, "must-not-run.txt");
        var verifierPath = await WriteExecutableAsync(
            "osslsigncode-must-not-run.sh",
            $"""
            #!/bin/sh
            printf '%s\n' "$@" > "{argumentsPath}"
            printf '%s\n' 'Signature verification: ok'
            printf '%s\n' 'Timestamp Server Signature verification: ok'
            """);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = verifierPath,
            DotnetExecutablePath = "/unused/dotnet",
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(artifactPath, ArtifactType.Exe, fingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.NotNull(result.ErrorCode);
        Assert.False(File.Exists(argumentsPath),
            "A non-strict expected certificate fingerprint must be rejected before the verifier runs.");
    }

    [UnixFact]
    public async Task VerifyAsync_Authenticode_WrongCertificateIsRejectedEvenWithTrustedChain()
    {
        var artifactPath = await WriteFileAsync("signed.exe", "fixture");
        var trustStorePath = await WriteFileAsync("trusted-ca.pem", "fixture-ca");
        // Simulates osslsigncode refusing the artifact because the actual signing leaf
        // hash does not match the required -require-leaf-hash value, while the signer
        // chain itself is otherwise trusted.
        var verifierPath = await WriteExecutableAsync(
            "osslsigncode-wrong-leaf.sh",
            $"""
            #!/bin/sh
            printf '%s\n' 'Signature verification: failed'
            printf '%s\n' 'leaf certificate hash mismatch: required sha256:{ExpectedLeafFingerprint}'
            exit 1
            """);
        var tool = new AuthenticodeVerificationTool(new AuthenticodeVerificationOptions
        {
            OsslsigncodeExecutablePath = verifierPath,
            DotnetExecutablePath = "/unused/dotnet",
            TrustedCertificateBundlePath = trustStorePath,
            TimestampCertificateBundlePath = trustStorePath
        }, NullLogger<AuthenticodeVerificationTool>.Instance);

        var result = await tool.VerifyAsync(artifactPath, ArtifactType.Exe, ExpectedLeafFingerprint, CancellationToken.None);

        Assert.False(result.IsSigned);
        Assert.NotNull(result.ErrorCode);
        Assert.Contains("certificate", ReadRequiredContractValue(result, "Detail"), StringComparison.OrdinalIgnoreCase);
    }

    private async Task<string> WriteNupkgAsync(string fileName, bool timestamped)
    {
        var path = Path.Combine(_tempDirectory, fileName);
        var signature = CreatePackageSignature(timestamped);
        await using (var stream = File.Create(path))
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create))
        {
            var entry = archive.CreateEntry(".signature.p7s");
            await using var entryStream = entry.Open();
            await entryStream.WriteAsync(signature);
        }
        return path;
    }

    private static byte[] CreatePackageSignature(bool timestamped)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=SealForge Test Signer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(5));

        // .NET 10 rejects an empty CMS content value; the worker only reads the
        // signature entry, so a one-byte payload keeps the fixture valid.
        var cms = new SignedCms(new ContentInfo(new byte[] { 0x01 }));
        var signer = new CmsSigner(certificate);
        if (timestamped)
        {
            signer.UnsignedAttributes.Add(new AsnEncodedData(
                new Oid("1.2.840.113549.1.9.16.2.14", "RFC 3161 timestamp"),
                new byte[] { 0x05, 0x00 }));
        }
        cms.ComputeSignature(signer);
        return cms.Encode();
    }

    private async Task<string> WriteFileAsync(string fileName, string content)
    {
        var path = Path.Combine(_tempDirectory, fileName);
        await File.WriteAllTextAsync(path, content);
        return path;
    }

    private async Task<string> WriteExecutableAsync(string fileName, string content)
    {
        var path = await WriteFileAsync(fileName, content);
        File.SetUnixFileMode(
            path,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return path;
    }

    private static string? ReadContractValue(object result, string propertyName)
    {
        var property = result.GetType().GetProperty(propertyName);
        Assert.True(property is not null, $"{result.GetType().Name} must expose {propertyName}.");
        return property!.GetValue(result)?.ToString();
    }

    private static string ReadRequiredContractValue(object result, string propertyName)
    {
        var value = ReadContractValue(result, propertyName);
        Assert.True(!string.IsNullOrWhiteSpace(value), $"{result.GetType().Name}.{propertyName} must be populated.");
        return value!;
    }
}
