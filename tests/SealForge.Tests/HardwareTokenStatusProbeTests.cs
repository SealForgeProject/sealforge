using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

public sealed class HardwareTokenStatusProbeTests
{
    private static HardwareTokenStatusProbe CreateProbe(
        JsignOptions options,
        ISecretFileLeaseProvider? leaseProvider = null,
        IPkcs11StatusChildProcess? statusChildProcess = null,
        RegisteredToken? registeredToken = null,
        bool? includeOpenSc = null,
        TimeProvider? timeProvider = null)
    {
        var verificationOptions = new AuthenticodeVerificationOptions();
        var databaseName = $"token-status-{Guid.NewGuid():N}";
        var services = new ServiceCollection();
        services.AddHttpClient("TimestampProbe");
        if (registeredToken is not null || includeOpenSc is not null)
        {
            // PostgreSQL registration is the only source for the token module path; the
            // database name must be stable because the options lambda runs per scope.
            services.AddDbContext<SealForgeDbContext>(o =>
                o.UseSealForgeInMemoryDatabase(databaseName));
        }

        var sp = services.BuildServiceProvider();
        if (registeredToken is not null || includeOpenSc is not null)
        {
            using var seedScope = sp.CreateScope();
            var db = seedScope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            if (registeredToken is not null)
            {
                db.RegisteredTokens.Add(registeredToken);
            }

            if (includeOpenSc is not null)
            {
                db.RuntimeConfigurations.Add(new RuntimeConfiguration(
                    RuntimeConfigurationDefaults.IncludeOpenScKey,
                    includeOpenSc.Value ? "true" : "false"));
            }

            db.SaveChanges();
        }
        var httpFactory = sp.GetRequiredService<IHttpClientFactory>();
        var scopeFactory = sp.GetRequiredService<IServiceScopeFactory>();
        return new HardwareTokenStatusProbe(
            options, verificationOptions, httpFactory, scopeFactory,
            leaseProvider ?? CreateEmptyPinStore(),
            new WorkerTokenConfigurationResolver(options, scopeFactory),
            statusChildProcess: statusChildProcess,
            timeProvider: timeProvider);
    }

    /// <summary>Creates an EncryptedPinStore with no blob — the encrypted
    /// store is the ONLY secret-file lease provider (legacy token_pin file
    /// flow removed).</summary>
    private static ISecretFileLeaseProvider CreateEmptyPinStore()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-probe-pin-");
        return new EncryptedPinStore(new EncryptedPinStoreOptions
        {
            BlobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob"),
            LeaseDirectory = Path.Combine(root.FullName, "leases")
        });
    }

    [Fact]
    public async Task BundledOpenScDisabled_ReportsModuleNotConfigured()
    {
        var probe = CreateProbe(
            new JsignOptions { Pkcs11ModulePath = null },
            includeOpenSc: false);

        var status = await probe.GetStatusAsync();

        Assert.False(status.ModuleConfigured);
        Assert.Equal(HardwareTokenStatus.NotConfigured, status.Status);
        Assert.Contains("Enable the bundled OpenSC module", status.Message);
    }

    [Fact]
    public async Task MissingModuleConfiguration_DoesNotLeakSecrets()
    {
        var probe = CreateProbe(new JsignOptions
        {
            Pkcs11ModulePath = null,
        });

        var status = await probe.GetStatusAsync();

        // No configured path: the probe falls back to the OpenSC module bundled
        // in the worker image. The strict "not configured" contract fixture
        // applies only when NO OpenSC library exists on the host at all;
        // otherwise the module is resolved and the remaining assertions below
        // still guard the no-secret-leak contract.
        if (!status.ModuleConfigured)
        {
            AssertMatchesNotConfiguredContractFixture(status);
        }

        Assert.Equal(status.ModuleConfigured, status.ConfigurationComplete);
        Assert.False(status.TokenDetected);
        Assert.Empty(status.TokenCertificateThumbprints);
        // The encrypted PIN store is always "configured" (fixed blob path);
        // an absent blob reports Exists=false / HasContent=false / not ready.
        Assert.True(status.PinSecretFileConfigured);
        Assert.False(status.PinSecretFileExists);
        Assert.False(status.PinConfigured);

        Assert.False(status.ToolsReady);
        Assert.False(status.TimestampReachable);
        Assert.NotNull(status.Tools);
        Assert.False(status.Tools.JsignAvailable);
        Assert.False(status.Tools.VerificationAvailable);
        // Registration identity comes only from the PostgreSQL RegisteredToken row.
        Assert.Null(status.RegisteredTokenId);
        Assert.NotNull(status.LockedInstances);
        Assert.Empty(status.LockedInstances);

        // No secret material (PIN value, blob path, lease path) may leak.
        Assert.DoesNotContain("test-pin", status.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("encrypted-pin.blob", status.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("leases", status.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ResolveConfiguredModulePath_PrefersConfiguredPathOverDefault()
    {
        Assert.Equal(
            "/custom/vendor/module.so",
            Pkcs11TokenSlotScanner.ResolveConfiguredModulePath("/custom/vendor/module.so"));
        Assert.Equal(
            "/custom/vendor/module.so",
            Pkcs11TokenSlotScanner.ResolveConfiguredModulePath("  /custom/vendor/module.so  "));
    }

    [Fact]
    public void ResolveConfiguredModulePath_FallsBackToBundledOpenScWhenUnset()
    {
        // OpenSC is bundled in the worker image; on this host the resolved
        // path must either be a real file or null (no OpenSC installed).
        var resolved = Pkcs11TokenSlotScanner.ResolveConfiguredModulePath(null);
        Assert.True(
            resolved is null || File.Exists(resolved),
            $"Resolved default module path must exist when non-null (got: {resolved})");
    }

    [Fact]
    public async Task ConfiguredButMissingModule_ReturnsUnavailableAndReportsPinStoreState()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-token-status-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);

        try
        {
            var modulePath = Path.Combine(root, "missing-pkcs11.so");
            // Encrypted store WITH a provisioned blob → PIN configured=true,
            // independent of the (missing) module.
            var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = Path.Combine(root, "pin", "encrypted-pin.blob"),
                LeaseDirectory = Path.Combine(root, "leases")
            });
            await store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, "test-pin"));

            var registered = new RegisteredToken(0, modulePath, "Test token", "test-serial", "Test vendor");
            var probe = CreateProbe(new JsignOptions
            {
                Pkcs11ModulePath = null,
            }, store, registeredToken: registered);

            var status = await probe.GetStatusAsync();

            Assert.Equal(HardwareTokenStatus.Unavailable, status.Status);
            Assert.True(status.ModuleConfigured);
            Assert.False(status.ModuleAvailable);
            // No global signing certificate exists any more.
            Assert.Equal(status.ModuleConfigured, status.ConfigurationComplete);
            Assert.False(status.TokenDetected);
            Assert.True(status.PinSecretFileConfigured);
            Assert.True(status.PinSecretFileExists);
            Assert.True(status.PinSecretFileReadable);
            Assert.True(status.PinSecretFileOwnerOnly);
            Assert.True(status.PinSecretFileHasContent);
            Assert.Equal(Pkcs11ModuleState.Missing, status.Pkcs11Module?.State);
            Assert.Equal(Pkcs11ModuleFailureCode.FileNotFound, status.Pkcs11Module?.FailureCode);
            Assert.Equal(HardwareTokenState.NotQueried, status.Token?.State);
            // The registered DB row is the token's real identity — no global
            // certificate selection exists on the response any more.
            Assert.Equal(registered.Id, status.RegisteredTokenId);
            Assert.Equal(SigningReadinessState.Blocked, status.SigningReadiness?.State);
            Assert.Equal("PKCS11_MODULE_MISSING_UNLOADABLE", status.SigningReadiness?.ReasonCode);

            // New fields — PIN should be configured, tools may be unavailable
            Assert.True(status.PinConfigured);
            Assert.False(status.ToolsReady);
            Assert.False(status.TimestampReachable);

            Assert.DoesNotContain("test-pin", status.Message, StringComparison.OrdinalIgnoreCase);
            // The PKCS#11 module path is intentionally surfaced for the
            // read-only health display (deploy-time setting); the PIN blob
            // path and PIN value must never leak.
            var json = JsonSerializer.Serialize(status, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            Assert.Contains(modulePath, json, StringComparison.Ordinal);
            Assert.DoesNotContain("test-pin", json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("encrypted-pin.blob", json, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task InvalidModuleBinary_ReturnsSanitizedInvalidBinaryClassification()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-token-status-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var modulePath = Path.Combine(root, "not-a-pkcs11-module.so");

        try
        {
            await File.WriteAllTextAsync(modulePath, "not an ELF library");
            var probe = CreateProbe(new JsignOptions
            {
                Pkcs11ModulePath = null,
                PinSecretFilePath = null
            }, registeredToken: new RegisteredToken(0, modulePath, "Test token", "test-serial", "Test vendor"));

            var status = await probe.GetStatusAsync();

            Assert.Equal(HardwareTokenStatus.Unavailable, status.Status);
            Assert.Equal(Pkcs11ModuleState.PresentButNotLoadable, status.Pkcs11Module?.State);
            Assert.Equal(Pkcs11ModuleFailureCode.InvalidBinary, status.Pkcs11Module?.FailureCode);
            Assert.Equal(HardwareTokenState.NotQueried, status.Token?.State);
            Assert.Equal("PKCS11_MODULE_MISSING_UNLOADABLE", status.SigningReadiness?.ReasonCode);

            // The module path is intentionally surfaced for the read-only
            // health display (deploy-time setting) — the sanitization
            // contract covers secrets (PIN), not the module library path.
            var json = JsonSerializer.Serialize(status, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            // Same contract as the missing-module test: module path is
            // surfaced for the read-only health display, secrets never leak.
            Assert.Contains(modulePath, json, StringComparison.Ordinal);
            Assert.DoesNotContain("test-pin", json, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task IsolatedChildProbe_SuccessWithToken_SurfacesThumbprintsWithoutSelectingCertificate()
    {
        var modulePath = CreateTempModuleFile();
        var registered = new RegisteredToken(1, modulePath, "Test Token", "A1B2", "Test vendor");
        var fakeChild = new FakeStatusChildProcess(new Pkcs11StatusChildResponse(
            Pkcs11ModuleState.Loaded,
            FailureCode: null,
            ModuleReason: null,
            HardwareTokenState.TokenPresent,
            TokenReason: null,
            Label: "Test Token",
            Serial: "A1B2",
            CertificateThumbprints: new[] { "ABCDEF1234567890ABCDEF1234567890ABCDEF12" }));

        try
        {
            var probe = CreateProbe(new JsignOptions
            {
                Pkcs11ModulePath = modulePath,
            }, statusChildProcess: fakeChild, registeredToken: registered);

            var status = await probe.GetStatusAsync();

            Assert.Equal(HardwareTokenStatus.Detected, status.Status);
            Assert.True(status.ModuleConfigured);
            Assert.True(status.ModuleAvailable);
            Assert.True(status.TokenDetected);
            Assert.Equal("Test Token", status.TokenLabel);
            Assert.Equal("A1B2", status.TokenSerialNumber);
            Assert.Single(status.TokenCertificateThumbprints);
            // The scan reports the full inventory; the token's real identity is
            // the registered DB row, never a selected certificate.
            Assert.Equal(registered.Id, status.RegisteredTokenId);
            Assert.Null(status.Pkcs11Module?.Reason);
        }
        finally
        {
            File.Delete(modulePath);
        }
    }

    [Fact]
    public async Task IsolatedChildProbe_LoadFailure_ReportsPresentButNotLoadable()
    {
        var modulePath = CreateTempModuleFile();
        var fakeChild = new FakeStatusChildProcess(new Pkcs11StatusChildResponse(
            Pkcs11ModuleState.PresentButNotLoadable,
            Pkcs11ModuleFailureCode.InitializationFailed,
            "PKCS#11 module initialization failed.",
            HardwareTokenState.NotQueried,
            TokenReason: null,
            Label: null,
            Serial: null,
            CertificateThumbprints: Array.Empty<string>()));

        try
        {
            var probe = CreateProbe(new JsignOptions
            {
                Pkcs11ModulePath = modulePath,
            }, statusChildProcess: fakeChild,
                registeredToken: new RegisteredToken(1, modulePath, "Test token", "test-serial", "Test vendor"));

            var status = await probe.GetStatusAsync();

            Assert.Equal(HardwareTokenStatus.Unavailable, status.Status);
            Assert.True(status.ModuleConfigured);
            Assert.False(status.ModuleAvailable);
            Assert.Equal(Pkcs11ModuleState.PresentButNotLoadable, status.Pkcs11Module?.State);
            Assert.Equal(Pkcs11ModuleFailureCode.InitializationFailed, status.Pkcs11Module?.FailureCode);
            Assert.Equal("PKCS11_MODULE_MISSING_UNLOADABLE", status.SigningReadiness?.ReasonCode);
        }
        finally
        {
            File.Delete(modulePath);
        }
    }

    [Fact]
    public async Task IsolatedChildProbe_ConcurrentPollsShareProbeEvenWhenFirstCallerCancels()
    {
        var modulePath = CreateTempModuleFile();
        var pending = new TaskCompletionSource<Pkcs11StatusChildResponse>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var fakeChild = new FakeStatusChildProcess(async cancellationToken =>
        {
            started.TrySetResult();
            return await pending.Task.WaitAsync(cancellationToken);
        });

        try
        {
            var probe = CreateProbe(new JsignOptions(), statusChildProcess: fakeChild,
                registeredToken: new RegisteredToken(1, modulePath, "Test token", "A1B2", "Test vendor"),
                timeProvider: new ProbeTimeProvider());
            using var cancellation = new CancellationTokenSource();
            var first = probe.GetStatusAsync(cancellation.Token);
            await started.Task.WaitAsync(TimeSpan.FromSeconds(10));
            var second = probe.GetStatusAsync();

            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
            pending.SetResult(TokenPresent);

            Assert.True((await second).TokenDetected);
            Assert.True((await probe.GetStatusAsync()).TokenDetected);
            Assert.Equal(1, fakeChild.CallCount);
        }
        finally
        {
            pending.TrySetResult(TokenPresent);
            File.Delete(modulePath);
        }
    }

    [Fact]
    public async Task IsolatedChildProbe_ExpiresAndRefreshesWithoutCachingPinOrMissingModule()
    {
        var modulePath = CreateTempModuleFile();
        var clock = new ProbeTimeProvider();
        var response = TokenPresent;
        var fakeChild = new FakeStatusChildProcess(_ => Task.FromResult(response));
        using var store = (EncryptedPinStore)CreateEmptyPinStore();
        try
        {
            var probe = CreateProbe(new JsignOptions(), store, fakeChild,
                new RegisteredToken(1, modulePath, "Test token", "A1B2", "Test vendor"),
                timeProvider: clock);
            Assert.False((await probe.GetStatusAsync()).PinConfigured);

            await store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, "test-pin"));
            response = TokenPresent with { TokenState = HardwareTokenState.NoTokenPresent, Label = null, Serial = null };
            var cached = await probe.GetStatusAsync();
            Assert.True(cached.TokenDetected);
            Assert.True(cached.PinConfigured);
            Assert.Equal(1, fakeChild.CallCount);

            clock.Advance(TimeSpan.FromSeconds(3));
            var refreshed = await probe.GetStatusAsync();
            Assert.False(refreshed.TokenDetected);
            Assert.Equal("TOKEN_NOT_DETECTED", refreshed.SigningReadiness?.ReasonCode);
            Assert.Equal(2, fakeChild.CallCount);

            File.Delete(modulePath);
            Assert.Equal(Pkcs11ModuleState.Missing, (await probe.GetStatusAsync()).Pkcs11Module?.State);
            Assert.Equal(2, fakeChild.CallCount);
        }
        finally
        {
            File.Delete(modulePath);
        }
    }

    [Fact]
    public async Task IsolatedChildProbe_NewRegistrationBypassesFreshCache()
    {
        var modulePath = CreateTempModuleFile();
        try
        {
            var services = new ServiceCollection();
            var databaseName = Guid.NewGuid().ToString();
            services.AddDbContext<SealForgeDbContext>(o => o.UseSealForgeInMemoryDatabase(databaseName));
            services.AddHttpClient("TimestampProbe");
            using var provider = services.BuildServiceProvider();
            using var scope = provider.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var first = db.RegisteredTokens.Add(
                new RegisteredToken(1, modulePath, "Test token", "A1B2", "Test vendor")).Entity;
            await db.SaveChangesAsync();

            var options = new JsignOptions();
            var scopes = provider.GetRequiredService<IServiceScopeFactory>();
            var fakeChild = new FakeStatusChildProcess(TokenPresent);
            using var store = (EncryptedPinStore)CreateEmptyPinStore();
            var probe = new HardwareTokenStatusProbe(
                options, new AuthenticodeVerificationOptions(), provider.GetRequiredService<IHttpClientFactory>(),
                scopes, store, new WorkerTokenConfigurationResolver(options, scopes),
                statusChildProcess: fakeChild, timeProvider: new ProbeTimeProvider());

            Assert.Equal(first.Id, (await probe.GetStatusAsync()).RegisteredTokenId);

            first.Retire();
            var replacement = db.RegisteredTokens.Add(
                new RegisteredToken(2, modulePath, "Replacement", "C3D4", "Test vendor")).Entity;
            await db.SaveChangesAsync();

            Assert.Equal(replacement.Id, (await probe.GetStatusAsync()).RegisteredTokenId);
            Assert.Equal("C3D4", fakeChild.LastExpectedIdentity?.Serial);
            Assert.Equal(2, fakeChild.CallCount);
        }
        finally
        {
            File.Delete(modulePath);
        }
    }

    [Fact]
    public async Task IsolatedChildProbe_Timeout_ReportsPresentButNotLoadableWithTimeoutReason()
    {
        var modulePath = CreateTempModuleFile();
        var clock = new ProbeTimeProvider();
        var response = new Pkcs11StatusChildResponse(
            Pkcs11ModuleState.PresentButNotLoadable,
            Pkcs11ModuleFailureCode.UnknownLoadFailure,
            "PKCS#11 module status probe timed out.",
            HardwareTokenState.NotQueried,
            TokenReason: null,
            Label: null,
            Serial: null,
            CertificateThumbprints: Array.Empty<string>());
        var fakeChild = new FakeStatusChildProcess(_ => Task.FromResult(response));

        try
        {
            var probe = CreateProbe(new JsignOptions
            {
                Pkcs11ModulePath = modulePath,
            }, statusChildProcess: fakeChild,
                registeredToken: new RegisteredToken(1, modulePath, "Test token", "test-serial", "Test vendor"),
                timeProvider: clock);

            var status = await probe.GetStatusAsync();

            Assert.Equal(HardwareTokenStatus.Unavailable, status.Status);
            Assert.False(status.ModuleAvailable);
            Assert.Equal(Pkcs11ModuleState.PresentButNotLoadable, status.Pkcs11Module?.State);
            Assert.Contains("timed out", status.Pkcs11Module?.Reason, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(SigningReadinessState.Blocked, status.SigningReadiness?.State);

            response = TokenPresent;
            Assert.Equal(status.Pkcs11Module, (await probe.GetStatusAsync()).Pkcs11Module);
            Assert.Equal(1, fakeChild.CallCount);
            clock.Advance(TimeSpan.FromSeconds(3));
            Assert.True((await probe.GetStatusAsync()).TokenDetected);
            Assert.Equal(2, fakeChild.CallCount);
        }
        finally
        {
            File.Delete(modulePath);
        }
    }

    [Fact]
    public async Task IsolatedChildProbe_NoToken_ReportsNotDetected()
    {
        var modulePath = CreateTempModuleFile();
        var fakeChild = new FakeStatusChildProcess(new Pkcs11StatusChildResponse(
            Pkcs11ModuleState.Loaded,
            FailureCode: null,
            ModuleReason: null,
            HardwareTokenState.NoTokenPresent,
            TokenReason: "No PKCS#11 token is present in the configured module.",
            Label: null,
            Serial: null,
            CertificateThumbprints: Array.Empty<string>()));

        try
        {
            var probe = CreateProbe(new JsignOptions
            {
                Pkcs11ModulePath = modulePath,
            }, statusChildProcess: fakeChild,
                registeredToken: new RegisteredToken(1, modulePath, "Test token", "test-serial", "Test vendor"));

            var status = await probe.GetStatusAsync();

            Assert.Equal(HardwareTokenStatus.NotDetected, status.Status);
            Assert.True(status.ModuleConfigured);
            Assert.True(status.ModuleAvailable);
            Assert.False(status.TokenDetected);
            Assert.Equal(HardwareTokenState.NoTokenPresent, status.Token?.State);
            Assert.Equal("TOKEN_NOT_DETECTED", status.SigningReadiness?.ReasonCode);
        }
        finally
        {
            File.Delete(modulePath);
        }
    }

    [Fact]
    public async Task IsolatedChildProbe_RegisteredToken_PassesRegisteredIdentityToChild()
    {
        var modulePath = CreateTempModuleFile();
        var registered = new RegisteredToken(7, modulePath, "Test Token", "SERIAL-7", "Vendor A");
        var fakeChild = new FakeStatusChildProcess(new Pkcs11StatusChildResponse(
            Pkcs11ModuleState.Loaded,
            FailureCode: null,
            ModuleReason: null,
            HardwareTokenState.NoTokenPresent,
            TokenReason: "No PKCS#11 token is present in the configured module.",
            Label: null,
            Serial: null,
            CertificateThumbprints: Array.Empty<string>()));

        try
        {
            var probe = CreateProbe(new JsignOptions
            {
                Pkcs11ModulePath = modulePath,
            }, statusChildProcess: fakeChild, registeredToken: registered);

            _ = await probe.GetStatusAsync();

            var identity = Assert.IsType<Pkcs11ExpectedTokenIdentity>(
                fakeChild.LastExpectedIdentity);
            Assert.Equal("SERIAL-7", identity.Serial);
            Assert.Equal("Vendor A", identity.Manufacturer);
        }
        finally
        {
            File.Delete(modulePath);
        }
    }

    [Fact]
    public async Task IsolatedChildProbe_RegisteredTokenAbsent_ReportsNotDetectedWithTokenReason()
    {
        var modulePath = CreateTempModuleFile();
        var registered = new RegisteredToken(7, modulePath, "Test Token", "SERIAL-7", "Vendor A");
        var fakeChild = new FakeStatusChildProcess(new Pkcs11StatusChildResponse(
            Pkcs11ModuleState.Loaded,
            FailureCode: null,
            ModuleReason: null,
            HardwareTokenState.NoTokenPresent,
            TokenReason: "A different PKCS#11 token is attached and the registered token is not present. Attach only the registered token.",
            Label: null,
            Serial: null,
            CertificateThumbprints: Array.Empty<string>()));

        try
        {
            var probe = CreateProbe(new JsignOptions
            {
                Pkcs11ModulePath = modulePath,
            }, statusChildProcess: fakeChild, registeredToken: registered);

            var status = await probe.GetStatusAsync();

            Assert.Equal(HardwareTokenStatus.NotDetected, status.Status);
            Assert.Equal(HardwareTokenState.NoTokenPresent, status.Token?.State);
            Assert.Contains("different PKCS#11 token", status.Token?.Reason);
            Assert.Equal("TOKEN_NOT_DETECTED", status.SigningReadiness?.ReasonCode);
        }
        finally
        {
            File.Delete(modulePath);
        }
    }

    private static string CreateTempModuleFile()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-token-status-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var modulePath = Path.Combine(root, "fixture-module.so");

        // Minimal valid ELF header for the current architecture so the parent's
        // file inspection passes and the probe reaches the isolated child.
        var is64Bit = RuntimeInformation.ProcessArchitecture is Architecture.X64 or Architecture.Arm64;
        var machine = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => (ushort)62,
            Architecture.Arm64 => (ushort)183,
            Architecture.X86 => (ushort)3,
            Architecture.Arm => (ushort)40,
            _ => (ushort)62
        };

        var header = new byte[20];
        header[0] = 0x7f;
        header[1] = (byte)'E';
        header[2] = (byte)'L';
        header[3] = (byte)'F';
        header[4] = is64Bit ? (byte)2 : (byte)1; // ELFCLASS
        header[5] = 1; // little-endian
        header[18] = (byte)(machine & 0xff);
        header[19] = (byte)(machine >> 8);
        File.WriteAllBytes(modulePath, header);
        return modulePath;
    }

    private static readonly Pkcs11StatusChildResponse TokenPresent = new(
        Pkcs11ModuleState.Loaded, null, null, HardwareTokenState.TokenPresent, null,
        "Test token", "A1B2", Array.Empty<string>());

    private sealed class ProbeTimeProvider : TimeProvider
    {
        private long _timestamp;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _timestamp;
        public void Advance(TimeSpan elapsed) => _timestamp += elapsed.Ticks;
    }

    private sealed class FakeStatusChildProcess(
        Func<CancellationToken, Task<Pkcs11StatusChildResponse>> probe) : IPkcs11StatusChildProcess
    {
        private int _callCount;

        public FakeStatusChildProcess(Pkcs11StatusChildResponse response)
            : this(_ => Task.FromResult(response))
        {
        }

        public int CallCount => Volatile.Read(ref _callCount);
        public Pkcs11ExpectedTokenIdentity? LastExpectedIdentity { get; private set; }

        public Task<Pkcs11StatusChildResponse> ProbeAsync(
            string modulePath,
            Pkcs11ExpectedTokenIdentity? expectedIdentity = null,
            CancellationToken cancellationToken = default)
        {
            LastExpectedIdentity = expectedIdentity;
            Interlocked.Increment(ref _callCount);
            return probe(cancellationToken);
        }
    }

    [Fact]
    public void NotConfiguredFixture_MatchesCurrentWorkerContractEvenWhenOpenScIsInstalled()
    {
        var fixture = File.ReadAllText(FindRepoFile(
            "tests", "SealForge.Tests", "Fixtures", "hardware-token-status-not-configured.json"));
        var status = JsonSerializer.Deserialize<HardwareTokenStatusResponse>(fixture,
            new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        Assert.Equal(HardwareTokenStatus.NotConfigured, status.Status);
        Assert.Null(status.RegisteredTokenId);
        Assert.Empty(status.TokenCertificateThumbprints);
        AssertMatchesNotConfiguredContractFixture(status);
    }

    private static void AssertMatchesNotConfiguredContractFixture(
        HardwareTokenStatusResponse status)
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var actual = JsonNode.Parse(JsonSerializer.Serialize(status, options))!.AsObject();
        var expected = JsonNode.Parse(File.ReadAllText(FindRepoFile(
            "tests", "SealForge.Tests", "Fixtures", "hardware-token-status-not-configured.json")))!.AsObject();

        actual.Remove("checkedAtUtc");
        expected.Remove("checkedAtUtc");
        // Swap activity is host-environment dependent (CI runners often have
        // swap enabled); it is not part of the contract fixture.
        actual.Remove("swapActive");
        expected.Remove("swapActive");

        Assert.Equal(expected.ToJsonString(), actual.ToJsonString());
    }

    private static string FindRepoFile(params string[] parts)
    {
        var root = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory,
            "..", "..", "..", "..", ".."));
        return Path.Combine(new[] { root }.Concat(parts).ToArray());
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
}
