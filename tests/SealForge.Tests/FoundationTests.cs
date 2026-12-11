#pragma warning disable CA1416 // SetUnixFileMode is guarded by [UnixFact]

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Scanners;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

public class NoOpScannerTests
{
    [Fact]
    public async Task NoOpScanner_ScanAsync_ReturnsSkipped()
    {
        var scanner = new NoOpScanner();
        var result = await scanner.ScanAsync("/path/to/file.exe");

        Assert.Equal(ScannerStatus.Skipped, result.Status);
    }

    [Fact]
    public async Task NoOpScanner_ScanAsync_NeverReturnsClean()
    {
        var scanner = new NoOpScanner();
        var result = await scanner.ScanAsync("/path/to/file.dll");

        Assert.NotEqual(ScannerStatus.Clean, result.Status);
    }
}

public class JsignSigningToolTests
{
    private static JsignOptions DefaultOptions => new()
    {
        ExecutablePath = "/usr/local/bin/jsign",
        Pkcs11ModulePath = TestModulePaths.Existing,
        TimestampUrl = "http://timestamp.digicert.com"
    };

    private static EncryptedPinBlob EncryptForStore(PinPublicKeyResponse publicKey, string pin)
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(
            Convert.FromBase64String(publicKey.PublicKeySpkiBase64),
            out _);

        var aesKey = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = Encoding.UTF8.GetBytes(pin);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        try
        {
            using var aes = new AesGcm(aesKey, 16);
            aes.Encrypt(nonce, plaintext, ciphertext, tag);
            var authenticatedCiphertext = new byte[ciphertext.Length + tag.Length];
            Buffer.BlockCopy(ciphertext, 0, authenticatedCiphertext, 0, ciphertext.Length);
            Buffer.BlockCopy(tag, 0, authenticatedCiphertext, ciphertext.Length, tag.Length);
            return new EncryptedPinBlob(
                publicKey.KeyId,
                Convert.ToBase64String(rsa.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256)),
                Convert.ToBase64String(nonce),
                Convert.ToBase64String(authenticatedCiphertext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aesKey);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(ciphertext);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    [Fact]
    public void JsignSigningTool_SupportedArtifacts_IncludesAllV1Capabilities()
    {
        var tool = new JsignSigningTool(DefaultOptions, new JsignCommandBuilder());
        var expected = ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

        Assert.Equal(expected, tool.SupportedArtifacts);
    }

    [Fact]
    public void JsignSigningTool_SupportedArtifacts_DoesNotIncludeExtraTypes()
    {
        var tool = new JsignSigningTool(DefaultOptions, new JsignCommandBuilder());

        // V1 only supports these four artifact types
        var v1Only = ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;
        var extra = tool.SupportedArtifacts & ~v1Only;

        Assert.Equal((ArtifactType)0, extra);
    }

    [Fact]
    public async Task JsignSigningTool_PassesArtifactTypeToCommandBuilder()
    {
        // Arrange — use a spy builder that records the artifact type
        var spy = new SpyCommandBuilder();
        // Use an executable path that actually exists so validation passes
        var options = new JsignOptions
        {
            ExecutablePath = "/bin/ls",
            Pkcs11ModulePath = TestModulePaths.Existing,
            TimestampUrl = "http://timestamp.digicert.com"
        };
        using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
        {
            BlobPath = Path.Combine(Path.GetTempPath(), "sealforge-jsign-spy", "pin", "encrypted-pin.blob"),
            LeaseDirectory = Path.Combine(Path.GetTempPath(), "sealforge-jsign-spy", "leases")
        });
        await store.StoreEncryptedBlobAsync(EncryptForStore(store.PublicKey, "spy-test-pin"));
        var tool = new JsignSigningTool(
            options,
            spy,
            keyAccessProvider: new AllowingKeyAccessProviderForSpy(),
            secretFileLeaseProvider: store);

        // Act — sign with a non-Exe artifact type
        // The spy returns a no-op process so the tool won't actually run Jsign
        await tool.SignAsync("test.dll", ArtifactType.Dll, SpyTarget);

        // Assert — the spy should have received ArtifactType.Dll, not Exe
        Assert.NotNull(spy.LastArtifactType);
        Assert.Equal(ArtifactType.Dll, spy.LastArtifactType.Value);
    }

    /// <summary>
    /// Spy that records the last artifact type passed to BuildSignProcess.
    /// </summary>
    private class SpyCommandBuilder : JsignCommandBuilder
    {
        public ArtifactType? LastArtifactType { get; private set; }

        public override ProcessStartInfo BuildSignProcess(
            string filePath,
            ArtifactType artifactType,
            SealForge.Application.Dtos.SigningTarget target,
            string certificateAlias,
            JsignOptions options)
        {
            LastArtifactType = artifactType;
            // Return a minimal ProcessStartInfo — the test won't actually run it
            return new ProcessStartInfo
            {
                FileName = "/bin/false",
                Arguments = "",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
        }
    }

    private static SealForge.Application.Dtos.SigningTarget SpyTarget => new(
        RegisteredTokenId: Guid.NewGuid(),
        TokenCertificateId: Guid.NewGuid(),
        ModulePath: TestModulePaths.Existing,
        SlotId: 7,
        TokenSerial: "TOKEN-SERIAL-1",
        TokenManufacturer: "Vendor",
        CertificateThumbprint: new string('A', 40),
        CertificateFingerprint: new string('B', 64),
        CertificateLabel: "token-label",
        KeyId: "A1B2",
        TimestampUrl: "http://timestamp.digicert.com");

    private sealed class AllowingKeyAccessProviderForSpy : SealForge.Application.Interfaces.IKeyAccessProvider
    {
        public Task<SealForge.Application.Interfaces.KeyAccessResult> SelectKeyAsync(
            SealForge.Application.Dtos.SigningTarget target,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new SealForge.Application.Interfaces.KeyAccessResult(
                true, target.KeyId, "validated for test", target.CertificateLabel, target.SlotId));
    }
}

public class AuthenticodeVerificationToolCapabilityTests
{
    private static AuthenticodeVerificationOptions DefaultOptions => new()
    {
        OsslsigncodeExecutablePath = "/usr/bin/osslsigncode",
        DotnetExecutablePath = "/usr/bin/dotnet",
        TrustedCertificateBundlePath = "/etc/ssl/certs/ca-certificates.crt",
        TimestampCertificateBundlePath = "/etc/ssl/certs/ca-certificates.crt"
    };

    [Fact]
    public void AuthenticodeVerificationTool_SupportedArtifacts_IncludesAllV1Capabilities()
    {
        var tool = new AuthenticodeVerificationTool(DefaultOptions, NullLogger<AuthenticodeVerificationTool>.Instance);
        var expected = ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

        Assert.Equal(expected, tool.SupportedArtifacts);
    }

    [Fact]
    public void AuthenticodeVerificationTool_SupportedArtifacts_DoesNotIncludeExtraTypes()
    {
        var tool = new AuthenticodeVerificationTool(DefaultOptions, NullLogger<AuthenticodeVerificationTool>.Instance);

        var v1Only = ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;
        var extra = tool.SupportedArtifacts & ~v1Only;

        Assert.Equal((ArtifactType)0, extra);
    }
}
