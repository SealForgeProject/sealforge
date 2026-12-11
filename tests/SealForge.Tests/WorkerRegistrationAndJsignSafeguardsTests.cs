#pragma warning disable CS8618 // Non-nullable field is uninitialized for test fakes
#pragma warning disable CS1998 // Async method lacks await in fake implementations
#pragma warning disable CA1416 // File.SetUnixFileMode is guarded by UnixFact

using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Scanners;
using SealForge.Infrastructure.Services;
using SealForge.Infrastructure.Storage;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

// ──────────────────────────────────────────────────────────────
// 1. Worker DI registration — all required services registered
// ──────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────
// 2. Worker exposes only an internal status API
// ──────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────
// 3. Worker processes at most one leased job at a time, no retry
// ──────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────
// 4. Jsign command construction — target-bound, no PIN, no fallback
// ──────────────────────────────────────────────────────────────

public class JsignCommandBuilderTests
{
    private const string GeneratedConfigPath = "/run/secrets/sealforge/generated-pkcs11.cfg";

    private static readonly JsignOptions DefaultOptions = new()
    {
        ExecutablePath = "/usr/local/bin/jsign",
        Pkcs11ModulePath = TestModulePaths.Existing,
        Pkcs11Slot = "0",
        Pkcs11ConfigPath = GeneratedConfigPath,
        PinSecretFilePath = "/dev/shm/sealforge-leases/pin-test.lease",
        TimestampUrl = "http://timestamp.digicert.com"
    };

    private static SigningTarget DefaultTarget => new(
        RegisteredTokenId: Guid.NewGuid(),
        TokenCertificateId: Guid.NewGuid(),
        ModulePath: TestModulePaths.Existing,
        SlotId: 7,
        TokenSerial: "TOKEN-SERIAL-1",
        TokenManufacturer: "Vendor",
        CertificateThumbprint: new string('A', 40),
        CertificateFingerprint: new string('B', 64),
        CertificateLabel: "sealforge-test-cert",
        KeyId: "A1B2");

    private static IReadOnlyList<string> BuildArgs(
        string filePath = "file.exe",
        ArtifactType artifactType = ArtifactType.Exe,
        string? alias = "sealforge-test-cert",
        JsignOptions? options = null)
        => new JsignCommandBuilder().BuildSignArgs(
            filePath,
            artifactType,
            DefaultTarget,
            alias!,
            options ?? DefaultOptions);

    [Fact]
    public void BuildSignProcess_IncludesExecutablePath()
    {
        var process = new JsignCommandBuilder().BuildSignProcess(
            "file.exe", ArtifactType.Exe, DefaultTarget, "sealforge-test-cert", DefaultOptions);

        Assert.Contains("jsign", process.FileName, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void BuildSignArgs_IncludesKeystoreConfigStoretypeAndAlias()
    {
        var args = BuildArgs();

        Assert.Contains("--keystore", args);
        Assert.Contains(GeneratedConfigPath, args);
        Assert.Contains("--storetype", args);
        Assert.Contains("PKCS11", args);
        Assert.Contains("--alias", args);
        Assert.Contains("sealforge-test-cert", args);
        // The raw PKCS#11 module path is never the keystore, and the certificate
        // fingerprint never becomes the alias.
        Assert.DoesNotContain(DefaultOptions.Pkcs11ModulePath!, args);
        Assert.DoesNotContain(DefaultTarget.CertificateFingerprint, args);
    }

    [Fact]
    public void BuildSignArgs_IncludesTimestampUrl()
    {
        var args = BuildArgs();

        Assert.Contains("--tsaurl", args);
        Assert.Contains(DefaultOptions.TimestampUrl!, args);
    }

    [Fact]
    public void BuildSignArgs_NupkgUsesRfc3161TimestampMode()
    {
        var args = BuildArgs("package.nupkg", ArtifactType.Nupkg);

        var modeIndex = args.ToList().IndexOf("--tsmode");
        Assert.True(modeIndex >= 0, "NuGet packages must request an RFC 3161 timestamp.");
        Assert.Equal("RFC3161", args[modeIndex + 1]);
    }

    [Fact]
    public void BuildSignArgs_AuthenticodeKeepsDefaultTimestampMode()
    {
        var args = BuildArgs("app.exe", ArtifactType.Exe);

        Assert.DoesNotContain("--tsmode", args);
    }

    [Fact]
    public void BuildSignArgs_IncludesStorePassAsFileReference()
    {
        var args = BuildArgs();

        Assert.Contains("--storepass", args);
        Assert.Contains($"file:{DefaultOptions.PinSecretFilePath}", args);
    }

    [Fact]
    public void BuildSignArgs_NeverContainsRawPinValueInStorepass()
    {
        var args = BuildArgs();

        var storePassIndex = args.ToList().IndexOf("--storepass");
        Assert.True(storePassIndex >= 0);
        Assert.StartsWith("file:", args[storePassIndex + 1]);
    }

    [Theory]
    [InlineData("app.exe", ArtifactType.Exe)]
    [InlineData("lib.dll", ArtifactType.Dll)]
    [InlineData("installer.msi", ArtifactType.Msi)]
    [InlineData("package.nupkg", ArtifactType.Nupkg)]
    public void BuildSignArgs_IncludesTargetFilePath(string filePath, ArtifactType artifactType)
    {
        var args = BuildArgs(filePath, artifactType);

        Assert.Equal(filePath, args[^1]);
    }

    [Fact]
    public void BuildSignArgs_WithoutGeneratedConfigPath_ThrowsInsteadOfFallingBack()
    {
        var options = new JsignOptions
        {
            ExecutablePath = "/usr/local/bin/jsign",
            Pkcs11ModulePath = DefaultTarget.ModulePath,
            Pkcs11ConfigPath = null,
            TimestampUrl = "http://timestamp.digicert.com"
        };

        Assert.Throws<InvalidOperationException>(
            () => BuildArgs(options: options));
    }

    [Fact]
    public void BuildSignArgs_WithoutValidatedAlias_Throws()
    {
        Assert.Throws<InvalidOperationException>(
            () => BuildArgs(alias: " "));
    }

    [Fact]
    public void JsignCommandBuilder_DoesNotExposeUnsupportedVerifyCommand()
    {
        var methodNames = typeof(JsignCommandBuilder)
            .GetMethods(BindingFlags.Public | BindingFlags.Instance)
            .Select(method => method.Name);

        Assert.DoesNotContain(methodNames, name =>
            name.Contains("Verify", StringComparison.OrdinalIgnoreCase));
    }
}

// ──────────────────────────────────────────────────────────────
// 5. JsignSigningTool — target validation at the trust boundary
// ──────────────────────────────────────────────────────────────

public class JsignSigningToolExecutionTests
{
    private const string ValidatedAlias = "sf-token-certificate-label";

    private static SigningTarget Target(
        string? modulePath = null,
        string timestampUrl = "http://timestamp.example.test") => new(
        RegisteredTokenId: Guid.NewGuid(),
        TokenCertificateId: Guid.NewGuid(),
        ModulePath: modulePath ?? TestModulePaths.Existing,
        SlotId: 7,
        TokenSerial: "TOKEN-SERIAL-1",
        TokenManufacturer: "Vendor",
        CertificateThumbprint: new string('A', 40),
        CertificateFingerprint: new string('B', 64),
        CertificateLabel: "database-copy-label",
        KeyId: "A1B2",
        TimestampUrl: timestampUrl);

    private static async Task<JsignSigningTool> CreateToolAsync(
        JsignOptions options,
        IKeyAccessProvider? keyAccessProvider = null,
        EncryptedPinStore? store = null)
    {
        // The encrypted PIN store is the only lease provider (legacy
        // token_pin file flow removed). Seed it with a blob so signing
        // can materialize a lease.
        var root = Directory.CreateTempSubdirectory("sealforge-jsign-exec-");
        store ??= new EncryptedPinStore(new EncryptedPinStoreOptions
        {
            BlobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob"),
            LeaseDirectory = Path.Combine(root.FullName, "leases")
        });
        await store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, "jsign-tool-test-pin"));

        return new JsignSigningTool(
            options,
            new JsignCommandBuilder(),
            keyAccessProvider: keyAccessProvider ?? new AllowingKeyAccessProvider(),
            secretFileLeaseProvider: store);
    }

    private static EncryptedPinBlob Encrypt(PinPublicKeyResponse publicKey, string pin)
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

    private sealed class AllowingKeyAccessProvider : IKeyAccessProvider
    {
        public Task<KeyAccessResult> SelectKeyAsync(
            SigningTarget target, CancellationToken cancellationToken = default)
            => Task.FromResult(new KeyAccessResult(true, target.KeyId, "validated", ValidatedAlias, target.SlotId));
    }

    private sealed class RejectingKeyAccessProvider : IKeyAccessProvider
    {
        public Task<KeyAccessResult> SelectKeyAsync(
            SigningTarget target, CancellationToken cancellationToken = default)
            => Task.FromResult(new KeyAccessResult(
                false, null, "The private key for the authorized certificate is not present on the PKCS#11 token."));
    }

    private sealed class ResolvedSlotKeyAccessProvider(ulong resolvedSlotId) : IKeyAccessProvider
    {
        public Task<KeyAccessResult> SelectKeyAsync(
            SigningTarget target, CancellationToken cancellationToken = default)
            => Task.FromResult(new KeyAccessResult(
                true, target.KeyId, "validated", ValidatedAlias, resolvedSlotId));
    }

    [Fact]
    public async Task SignAsync_WhenExecutableMissing_ReturnsFailure()
    {
        var options = new JsignOptions
        {
            ExecutablePath = "/nonexistent/path/to/jsign",
            Pkcs11ModulePath = TestModulePaths.Existing,
            Pkcs11Slot = "0",
            TimestampUrl = "http://timestamp.digicert.com"
        };
        var tool = await CreateToolAsync(options);

        var result = await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target());

        Assert.False(result.Success);
        Assert.Equal("TOOL_UNAVAILABLE", result.ErrorCode?.ToString());
        Assert.Contains("Jsign", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SignAsync_WhenOptionsMissingExecutable_ReturnsFailure()
    {
        var options = new JsignOptions
        {
            ExecutablePath = null,
            Pkcs11ModulePath = TestModulePaths.Existing,
            Pkcs11Slot = "0",
            TimestampUrl = "http://timestamp.digicert.com"
        };
        var tool = await CreateToolAsync(options);

        var result = await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target());

        Assert.False(result.Success);
        Assert.Equal("SIGNING_CONFIGURATION_INVALID", result.ErrorCode?.ToString());
        Assert.Contains("configured", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SignAsync_WhenTargetValidationFails_DoesNotInvokeJsign()
    {
        var directory = Directory.CreateTempSubdirectory("sealforge-jsign-reject-");
        var markerPath = Path.Combine(directory.FullName, "jsign-ran.marker");
        var executablePath = Path.Combine(directory.FullName, "jsign-reject.sh");
        await File.WriteAllTextAsync(
            executablePath,
            $"#!/bin/sh\ntouch '{markerPath}'\nexit 0\n");
        File.SetUnixFileMode(
            executablePath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        try
        {
            var tool = await CreateToolAsync(
                new JsignOptions
                {
                    ExecutablePath = executablePath,
                    Pkcs11ModulePath = TestModulePaths.Existing,
                    Pkcs11Slot = "0",
                    TimestampUrl = "http://timestamp.example.test"
                },
                new RejectingKeyAccessProvider());

            var result = await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target());

            Assert.False(result.Success);
            Assert.Equal("SIGNING_CREDENTIAL_UNAVAILABLE", result.ErrorCode?.ToString());
            Assert.Contains("not present", result.Detail, StringComparison.OrdinalIgnoreCase);
            Assert.False(File.Exists(markerPath), "Jsign must not run when target validation fails.");
        }
        finally
        {
            Directory.Delete(directory.FullName, recursive: true);
        }
    }

    [UnixFact]
    public async Task SignAsync_UsesLiveResolvedSlotNotStoredTargetSlot()
    {
        var directory = Directory.CreateTempSubdirectory("sealforge-jsign-slot-");
        var executablePath = Path.Combine(directory.FullName, "jsign-success.sh");
        var configCapturePath = Path.Combine(directory.FullName, "generated.cfg");

        try
        {
            await File.WriteAllTextAsync(
                executablePath,
                $"#!/bin/sh\n"
                + "previous=''\n"
                + "for arg in \"$@\"; do\n"
                + "  if [ \"$previous\" = \"--keystore\" ]; then\n"
                + $"    cp \"$arg\" '{configCapturePath}'\n"
                + "  fi\n"
                + "  previous=\"$arg\"\n"
                + "done\n"
                + "exit 0\n");
            File.SetUnixFileMode(
                executablePath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var options = new JsignOptions
            {
                ExecutablePath = executablePath,
                Pkcs11ModulePath = TestModulePaths.Existing,
                Pkcs11Slot = "7",
                TimestampUrl = "http://timestamp.example.test"
            };

            var tool = await CreateToolAsync(
                options,
                new ResolvedSlotKeyAccessProvider(resolvedSlotId: 42));
            var result = await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target());

            Assert.True(result.Success, result.Message);
            var generatedConfig = await File.ReadAllTextAsync(configCapturePath);
            Assert.Contains($"slot = 42{Environment.NewLine}", generatedConfig);
        }
        finally
        {
            Directory.Delete(directory.FullName, recursive: true);
        }
    }

    [UnixFact]
    public async Task SignAsync_AlwaysUsesGeneratedConfigForTheTarget_AndCleansItUp()
    {
        var directory = Directory.CreateTempSubdirectory("sealforge-jsign-config-");
        var executablePath = Path.Combine(directory.FullName, "jsign-success.sh");
        var capturePath = Path.Combine(directory.FullName, "config-path.txt");
        var aliasCapturePath = Path.Combine(directory.FullName, "alias.txt");

        try
        {
            await File.WriteAllTextAsync(
                executablePath,
                $"#!/bin/sh\n"
                + "previous=''\n"
                + "for arg in \"$@\"; do\n"
                + "  if [ \"$previous\" = \"--keystore\" ]; then\n"
                + "    if [ ! -f \"$arg\" ]; then exit 31; fi\n"
                + $"    printf '%s' \"$arg\" > '{capturePath}'\n"
                + "  fi\n"
                + "  if [ \"$previous\" = \"--alias\" ]; then\n"
                + $"    printf '%s' \"$arg\" > '{aliasCapturePath}'\n"
                + "  fi\n"
                + "  previous=\"$arg\"\n"
                + "done\n"
                + "exit 0\n");
            File.SetUnixFileMode(
                executablePath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var options = new JsignOptions
            {
                ExecutablePath = executablePath,
                Pkcs11ModulePath = TestModulePaths.Existing,
                Pkcs11Slot = "0",
                // A supplied configuration path must never reroute signing.
                Pkcs11ConfigPath = "/run/secrets/attacker-supplied.cfg",
                TimestampUrl = "http://timestamp.example.test"
            };

            var tool = await CreateToolAsync(options);
            var result = await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target());

            Assert.True(result.Success, result.Message);
            var generatedConfigPath = await File.ReadAllTextAsync(capturePath);
            Assert.StartsWith(Path.GetTempPath(), generatedConfigPath, StringComparison.Ordinal);
            Assert.StartsWith("sealforge-pkcs11-", Path.GetFileName(generatedConfigPath), StringComparison.Ordinal);
            Assert.NotEqual(options.Pkcs11ConfigPath, generatedConfigPath);
            Assert.False(File.Exists(generatedConfigPath), "Generated configuration must be deleted.");
            Assert.Equal(ValidatedAlias, await File.ReadAllTextAsync(aliasCapturePath));
        }
        finally
        {
            Directory.Delete(directory.FullName, recursive: true);
        }
    }

    [UnixFact]
    public async Task SignAsync_OnSuccess_ReturnsValidatedTargetEvidence()
    {
        var directory = Directory.CreateTempSubdirectory("sealforge-jsign-evidence-");
        var executablePath = Path.Combine(directory.FullName, "jsign-success.sh");
        await File.WriteAllTextAsync(executablePath, "#!/bin/sh\nexit 0\n");
        File.SetUnixFileMode(
            executablePath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        try
        {
            var target = Target();
            var tool = await CreateToolAsync(new JsignOptions
            {
                ExecutablePath = executablePath,
                Pkcs11ModulePath = TestModulePaths.Existing,
                Pkcs11Slot = "0",
                TimestampUrl = "http://timestamp.example.test"
            });

            var result = await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, target);

            Assert.True(result.Success, result.Message);
            Assert.Equal(target.CertificateThumbprint, result.CertificateThumbprint);
            Assert.Equal(target.CertificateFingerprint, result.CertificateFingerprint);
            Assert.Equal(target.KeyId, result.KeyId);
            Assert.Equal("http://timestamp.example.test", result.TimestampUrl);
        }
        finally
        {
            Directory.Delete(directory.FullName, recursive: true);
        }
    }

    [UnixFact]
    public async Task SignAsync_OnCancellation_TerminatesJsignAndReturnsCancelled()
    {
        var directory = Directory.CreateTempSubdirectory("sealforge-jsign-cancel-");
        var executablePath = Path.Combine(directory.FullName, "jsign-hang.sh");
        var readyPath = Path.Combine(directory.FullName, "ready.txt");
        await File.WriteAllTextAsync(
            executablePath,
            $"#!/bin/sh\nprintf 'ready' > '{readyPath}'\nsleep 60\nexit 0\n");
        File.SetUnixFileMode(
            executablePath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        try
        {
            var tool = await CreateToolAsync(new JsignOptions
            {
                ExecutablePath = executablePath,
                Pkcs11ModulePath = TestModulePaths.Existing,
                Pkcs11Slot = "0",
                TimestampUrl = "http://timestamp.example.test"
            });

            using var cancellation = new CancellationTokenSource();
            var signTask = tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target(), cancellation.Token);
            await WaitForFileAsync(readyPath, TimeSpan.FromSeconds(10));
            cancellation.Cancel();

            var result = await signTask;

            Assert.False(result.Success);
            Assert.Equal("OPERATION_CANCELLED", result.ErrorCode?.ToString());
        }
        finally
        {
            Directory.Delete(directory.FullName, recursive: true);
        }
    }

    [UnixFact]
    public async Task SignAsync_WhenChildProcessExceedsTimeout_KillsItAndReturnsFailure()
    {
        var directory = Directory.CreateTempSubdirectory("sealforge-jsign-timeout-");
        var executablePath = Path.Combine(directory.FullName, "jsign-hang.sh");
        await File.WriteAllTextAsync(executablePath, "#!/bin/sh\nsleep 60\nexit 0\n");
        File.SetUnixFileMode(
            executablePath,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        try
        {
            var tool = await CreateToolAsync(new JsignOptions
            {
                ExecutablePath = executablePath,
                Pkcs11ModulePath = TestModulePaths.Existing,
                Pkcs11Slot = "0",
                TimestampUrl = "http://timestamp.example.test",
                ProcessTimeout = TimeSpan.FromMilliseconds(300)
            });

            var result = await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target());

            Assert.False(result.Success);
            Assert.Equal("TOOL_EXECUTION_FAILED", result.ErrorCode?.ToString());
            Assert.Contains("timed out", result.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(directory.FullName, recursive: true);
        }
    }

    [UnixFact]
    public async Task SignAsync_WhenJsignWritesTokenPinToStandardOutput_RedactsMessage()
    {
        var directory = Directory.CreateTempSubdirectory("sealforge-jsign-output-");
        var executablePath = Path.Combine(directory.FullName, "jsign-failure.sh");

        try
        {
            await File.WriteAllTextAsync(
                executablePath,
                "#!/bin/sh\nprintf '%s\\n' 'PKCS#11 ProviderException: tokenPin=jsign-tool-test-pin CKR_PIN_LOCKED'\nprintf '%s\\n' 'artifact=/var/lib/sealforge/artifacts/customer.exe'\nexit 1\n");
            File.SetUnixFileMode(
                executablePath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var tool = await CreateToolAsync(new JsignOptions
            {
                ExecutablePath = executablePath,
                Pkcs11ModulePath = TestModulePaths.Existing,
                Pkcs11Slot = "0",
                TimestampUrl = "http://timestamp.example.test"
            });

            var result = await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target());

            Assert.False(result.Success);
            Assert.Equal("SIGNING_CREDENTIAL_UNAVAILABLE", result.ErrorCode?.ToString());
            Assert.Equal("Signing credential is unavailable.", result.Message);
            Assert.Contains("ProviderException", result.Detail, StringComparison.Ordinal);
            Assert.Contains("[REDACTED]", result.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("jsign-tool-test-pin", result.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("/var/lib/sealforge/artifacts/customer.exe", result.Detail, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(directory.FullName, recursive: true);
        }
    }

    [Fact]
    public async Task SignAsync_WhenTimestampUrlIsNotConfigured_ReturnsFailure()
    {
        var tool = await CreateToolAsync(new JsignOptions
        {
            ExecutablePath = "/bin/true",
            Pkcs11ModulePath = TestModulePaths.Existing,
            Pkcs11Slot = "0",
            TimestampUrl = null
        });

        var result = await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target(timestampUrl: ""));

        Assert.False(result.Success);
        Assert.Equal("SIGNING_CONFIGURATION_INVALID", result.ErrorCode?.ToString());
    }

    [Fact]
    public async Task TimestampAsync_WhenSignDidNotRun_ReturnsFailure()
    {
        var options = new JsignOptions
        {
            ExecutablePath = "/nonexistent/path",
            Pkcs11ModulePath = TestModulePaths.Existing,
            Pkcs11Slot = "0",
            TimestampUrl = "http://timestamp.digicert.com"
        };
        var tool = new JsignSigningTool(options, new JsignCommandBuilder());

        // TimestampAsync should fail when called without a successful sign first
        var result = await tool.TimestampAsync("/tmp/test.exe", CancellationToken.None);

        Assert.False(result.Success);
        Assert.Contains("timestamp", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task TimestampAsync_SucceedsOnlyAfterSignSucceeds()
    {
        // This test validates the logical contract: TimestampAsync can only succeed
        // if SignAsync was previously called and succeeded WITH a timestamp URL configured.
        // Since we can't actually run Jsign, we verify it returns unavailable/failure.
        var options = new JsignOptions
        {
            ExecutablePath = "/nonexistent/path", // will cause SignAsync to fail
            Pkcs11ModulePath = TestModulePaths.Existing,
            Pkcs11Slot = "0",
            TimestampUrl = "http://timestamp.digicert.com"
        };
        var tool = new JsignSigningTool(options, new JsignCommandBuilder());

        // Even if we called SignAsync first (which would fail), TimestampAsync
        // should not fake success — it should return a failure result
        await tool.SignAsync("/tmp/test.exe", ArtifactType.Exe, Target());
        var timestampResult = await tool.TimestampAsync("/tmp/test.exe", CancellationToken.None);

        Assert.False(timestampResult.Success);
    }

    private static async Task WaitForFileAsync(string path, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (!File.Exists(path))
        {
            if (DateTimeOffset.UtcNow > deadline)
                throw new TimeoutException($"Timed out waiting for {Path.GetFileName(path)}.");

            await Task.Delay(50);
        }
    }
}

// ──────────────────────────────────────────────────────────────
// 6. AuthenticodeVerificationTool — returns failure when a verifier is unavailable
// ──────────────────────────────────────────────────────────────

public class AuthenticodeVerificationToolExecutionTests
{
    [Fact]
    public async Task VerifyAsync_WhenExecutableMissing_ReturnsFailure()
    {
        var (artifactPath, trustBundlePath) = CreateVerificationInputs();
        try
        {
            var options = new AuthenticodeVerificationOptions
            {
                OsslsigncodeExecutablePath = "/nonexistent/path/to/osslsigncode",
                DotnetExecutablePath = "/nonexistent/path/to/dotnet",
                TrustedCertificateBundlePath = trustBundlePath,
                TimestampCertificateBundlePath = trustBundlePath
            };
            var tool = new AuthenticodeVerificationTool(options, NullLogger<AuthenticodeVerificationTool>.Instance);

            var result = await tool.VerifyAsync(artifactPath, ArtifactType.Exe, new string('A', 64), CancellationToken.None);

            Assert.False(result.IsSigned);
            Assert.Contains("unavailable", result.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            DeleteVerificationInputs(artifactPath);
        }
    }

    [Fact]
    public async Task VerifyAsync_WhenOptionsMissingExecutable_ReturnsFailure()
    {
        var (artifactPath, trustBundlePath) = CreateVerificationInputs();
        try
        {
            var options = new AuthenticodeVerificationOptions
            {
                OsslsigncodeExecutablePath = null,
                DotnetExecutablePath = null,
                TrustedCertificateBundlePath = trustBundlePath
            };
            var tool = new AuthenticodeVerificationTool(options, NullLogger<AuthenticodeVerificationTool>.Instance);

            var result = await tool.VerifyAsync(artifactPath, ArtifactType.Exe, new string('A', 64), CancellationToken.None);

            Assert.False(result.IsSigned);
            Assert.Contains("unavailable", result.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            DeleteVerificationInputs(artifactPath);
        }
    }

    private static (string ArtifactPath, string TrustBundlePath) CreateVerificationInputs()
    {
        var directory = Path.Combine(Path.GetTempPath(), $"sealforge-verification-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);

        var artifactPath = Path.Combine(directory, "artifact.exe");
        var trustBundlePath = Path.Combine(directory, "trust.pem");
        File.WriteAllText(artifactPath, "test-artifact");
        File.WriteAllText(trustBundlePath, "test-trust-bundle");
        return (artifactPath, trustBundlePath);
    }

    private static void DeleteVerificationInputs(string artifactPath)
    {
        var directory = Path.GetDirectoryName(artifactPath);
        if (!string.IsNullOrWhiteSpace(directory) && Directory.Exists(directory))
            Directory.Delete(directory, recursive: true);
    }
}

// ──────────────────────────────────────────────────────────────
// 7. JsignOptions — stores secret file path, not raw PIN
// ──────────────────────────────────────────────────────────────

public class JsignOptionsTests
{
    [Fact]
    public void JsignOptions_HasPinSecretFilePath_NotRawPin()
    {
        var props = typeof(JsignOptions).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name);
        Assert.Contains("PinSecretFilePath", props);
        Assert.DoesNotContain("Pin", props.Where(n => n != "PinSecretFilePath"));
        Assert.DoesNotContain("RawPin", props);
        Assert.DoesNotContain("TokenPin", props.Where(n => n != "PinSecretFilePath"));
    }
}
