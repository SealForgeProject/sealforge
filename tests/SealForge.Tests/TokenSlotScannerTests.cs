using System.Diagnostics;
using System.Net.Sockets;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

[CollectionDefinition("SealForge.NonParallel", DisableParallelization = true)]
public sealed class SealForgeNonParallelCollection { }

[Collection("SealForge.NonParallel")]
public sealed class TokenSlotScannerTests
{
    [Fact]
    public async Task ConfiguredModulesAreScannedAndTokenIdentityIncludesTheModule()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-token-slots-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var preferredModule = Path.Combine(root, "preferred.so");
        var secondaryModule = Path.Combine(root, "secondary.so");
        await File.WriteAllTextAsync(preferredModule, "fixture");
        await File.WriteAllTextAsync(secondaryModule, "fixture");

        try
        {
            var fakeChild = new FakeChildProcess(new Dictionary<string, Pkcs11ChildScanResponse>(
                StringComparer.OrdinalIgnoreCase)
            {
                [Path.GetFullPath(preferredModule)] = Loaded(
                    new TokenSlotInfo(
                        7,
                        "Shared token",
                        "SERIAL-1",
                        "Vendor",
                        preferredModule,
                        TokenSlotStatus.Operable,
                        Certificates: [new TokenCertificateInfo("AA", "preferred-cert")])),
                [Path.GetFullPath(secondaryModule)] = Loaded(
                    new TokenSlotInfo(
                        3,
                        "Shared token",
                        "SERIAL-1",
                        "Vendor",
                        secondaryModule,
                        TokenSlotStatus.Operable,
                        Certificates: [new TokenCertificateInfo("BB", "secondary-cert")]),
                    new TokenSlotInfo(
                        9,
                        "Second token",
                        "SERIAL-2",
                        "Vendor",
                        secondaryModule,
                        TokenSlotStatus.Operable))
            });

            var scanner = CreateScanner(
                new JsignOptions(),
                fakeChild,
                Path.Combine(root, "opensc-default.so"),
                configuredModules: [preferredModule, secondaryModule]);

            var response = await scanner.ScanAsync();

            // The same serial in a different module is a different physical
            // identity: both must stay visible instead of hiding one candidate.
            Assert.Equal(3, response.Tokens.Count);
            var sharedTokens = response.Tokens.Where(token => token.Serial == "SERIAL-1").ToList();
            Assert.Equal(2, sharedTokens.Count);
            var preferredToken = Assert.Single(
                sharedTokens, token => token.SourceLib == Path.GetFullPath(preferredModule));
            var preferredCertificate = Assert.Single(preferredToken.Certificates!);
            Assert.Equal("AA", preferredCertificate.Thumbprint);
            Assert.Equal("preferred-cert", preferredCertificate.Label);
            Assert.Contains(sharedTokens, token => token.SourceLib == Path.GetFullPath(secondaryModule));
            Assert.Contains(response.Tokens, token => token.Serial == "SERIAL-2");

            Assert.Equal(3, response.LoadedLibraries.Count);
            Assert.Equal(
                Pkcs11LibraryLoadStatus.Loaded,
                response.LoadedLibraries[0].Status);
            Assert.Equal(
                Pkcs11LibraryLoadStatus.Loaded,
                response.LoadedLibraries[1].Status);
            Assert.Equal(
                Pkcs11LibraryLoadStatus.Missing,
                response.LoadedLibraries[2].Status);
            Assert.Equal(
                Path.Combine(root, "opensc-default.so"),
                response.LoadedLibraries[2].SourceLib);
            Assert.Equal(2, fakeChild.Calls.Count);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task IncludeOpenScFalse_ScansOnlyExplicitModules()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-token-slots-no-opensc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var vendorModule = Path.Combine(root, "vendor.so");
        var defaultModule = Path.Combine(root, "opensc-default.so");
        await File.WriteAllTextAsync(vendorModule, "fixture");
        await File.WriteAllTextAsync(defaultModule, "fixture");

        try
        {
            var fakeChild = new FakeChildProcess(new Dictionary<string, Pkcs11ChildScanResponse>(
                StringComparer.OrdinalIgnoreCase)
            {
                [Path.GetFullPath(vendorModule)] = Loaded(
                    new TokenSlotInfo(1, "Token", "SERIAL", "Vendor", vendorModule, TokenSlotStatus.Operable))
            });

            var scanner = CreateScanner(
                new JsignOptions(),
                fakeChild,
                defaultModule,
                includeOpenSc: false,
                configuredModules: [vendorModule]);

            var response = await scanner.ScanAsync();

            var inventory = Assert.Single(response.LoadedLibraries);
            Assert.Equal(Path.GetFullPath(vendorModule), inventory.SourceLib);
            Assert.Single(fakeChild.Calls);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task IncludeOpenScFalseWithoutExplicitModules_LoadsNoModule()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-token-slots-none-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var defaultModule = Path.Combine(root, "opensc-default.so");
        await File.WriteAllTextAsync(defaultModule, "fixture");

        try
        {
            var fakeChild = new FakeChildProcess(new Dictionary<string, Pkcs11ChildScanResponse>(
                StringComparer.OrdinalIgnoreCase));

            var scanner = CreateScanner(
                new JsignOptions(),
                fakeChild,
                defaultModule,
                includeOpenSc: false);

            var response = await scanner.ScanAsync();

            Assert.Empty(response.LoadedLibraries);
            Assert.Empty(response.Tokens);
            Assert.Empty(fakeChild.Calls);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task IsolatedChildProcessReturnsStructuredMissingModuleResult()
    {
        var modulePath = Path.Combine(
            Path.GetTempPath(),
            $"sealforge-missing-pkcs11-{Guid.NewGuid():N}.so");

        var childProcess = new IsolatedPkcs11TokenSlotChildProcess();
        var response = await childProcess.ScanAsync(modulePath);

        Assert.False(response.Loaded);
        Assert.Equal(Pkcs11ModuleFailureCode.FileNotFound, response.FailureCode);
        Assert.Empty(response.Tokens);
    }

    [Fact]
    public async Task RuntimeConfigurationModuleIsUsedAndLegacyEnvironmentOverrideIsIgnored()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-token-slots-config-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var configuredModule = Path.Combine(root, "configured.so");
        var legacyEnvironmentModule = Path.Combine(root, "legacy-env.so");
        await File.WriteAllTextAsync(configuredModule, "fixture");
        await File.WriteAllTextAsync(legacyEnvironmentModule, "fixture");

        var previousEnvironment = Environment.GetEnvironmentVariable("PKCS11_EXTRA_LIBS");
        Environment.SetEnvironmentVariable("PKCS11_EXTRA_LIBS", legacyEnvironmentModule);

        try
        {
            var services = new ServiceCollection();
            var databaseName = $"token-slots-config-{Guid.NewGuid():N}";
            services.AddDbContext<SealForgeDbContext>(options =>
                options.UseSealForgeInMemoryDatabase(databaseName));
            await using var serviceProvider = services.BuildServiceProvider();
            await using (var scope = serviceProvider.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
                db.RuntimeConfigurations.Add(new RuntimeConfiguration(
                    RuntimeConfigurationDefaults.Pkcs11ModulesKey,
                    configuredModule));
                await db.SaveChangesAsync();
            }

            var fakeChild = new FakeChildProcess(new Dictionary<string, Pkcs11ChildScanResponse>(
                StringComparer.OrdinalIgnoreCase)
            {
                [Path.GetFullPath(configuredModule)] = Loaded(new TokenSlotInfo(
                    11,
                    "Configured token",
                    "SERIAL-CONFIG",
                    "Vendor",
                    configuredModule,
                    TokenSlotStatus.Operable))
            });
            var scanner = new Pkcs11TokenSlotScanner(
                new JsignOptions(),
                serviceProvider.GetRequiredService<IServiceScopeFactory>(),
                fakeChild,
                Path.Combine(root, "opensc-default.so"),
                allowedModuleRoots: [root]);

            var response = await scanner.ScanAsync();

            Assert.Equal(Path.GetFullPath(configuredModule), response.LoadedLibraries[0].SourceLib);
            Assert.Equal(Pkcs11LibraryLoadStatus.Loaded, response.LoadedLibraries[0].Status);
            Assert.Contains(response.Tokens, token => token.Serial == "SERIAL-CONFIG");

            // Runtime configuration is the only module source; the removed
            // PKCS11_EXTRA_LIBS runtime override must never be scanned.
            Assert.DoesNotContain(
                response.LoadedLibraries,
                library => library.SourceLib == Path.GetFullPath(legacyEnvironmentModule));
        }
        finally
        {
            Environment.SetEnvironmentVariable("PKCS11_EXTRA_LIBS", previousEnvironment);
            Directory.Delete(root, recursive: true);
        }
    }

    // ══════════════════════════════════════════════════════════════
    // PcscDiagnostic behavior tests
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task SocketPathAbsent_ReturnsSocketMissing()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pcsc-diag-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);

        try
        {
            var modulePath = Path.Combine(root, "opensc-pkcs11.so");
            await File.WriteAllTextAsync(modulePath, "fixture");

            var socketPath = Path.Combine(root, "nonexistent.sock");

            var fakeChild = new FakeChildProcess(
                new Dictionary<string, Pkcs11ChildScanResponse>(StringComparer.OrdinalIgnoreCase)
                {
                    [Path.GetFullPath(modulePath)] = Loaded(
                        new TokenSlotInfo(1, "Token", "SERIAL", "Vendor", modulePath, TokenSlotStatus.Operable))
                });

            var scanner = CreateScanner(
                new JsignOptions { PcscSocketPath = socketPath },
                fakeChild,
                modulePath);

            var response = await scanner.ScanAsync();

            Assert.Equal(PcscDiagnosticStatus.SocketMissing, response.PcscDiagnostic);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task SocketPresentAndReachabilityProbeSucceeds_ReturnsReachable()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pcsc-diag-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);

        try
        {
            var modulePath = Path.Combine(root, "opensc-pkcs11.so");
            await File.WriteAllTextAsync(modulePath, "fixture");

            var socketPath = Path.Combine(root, "pcscd.comm");
            await File.WriteAllTextAsync(socketPath, string.Empty);

            var fakeChild = new FakeChildProcess(
                new Dictionary<string, Pkcs11ChildScanResponse>(StringComparer.OrdinalIgnoreCase)
                {
                    [Path.GetFullPath(modulePath)] = Loaded(
                        new TokenSlotInfo(1, "Token", "SERIAL", "Vendor", modulePath, TokenSlotStatus.Operable))
                });
            var reachabilityProbe = new FakePcscReachabilityProbe(PcscDiagnosticStatus.Reachable);

            var scanner = CreateScanner(
                new JsignOptions { PcscSocketPath = socketPath },
                fakeChild,
                modulePath,
                reachabilityProbe);

            var response = await scanner.ScanAsync();

            Assert.Equal(PcscDiagnosticStatus.Reachable, response.PcscDiagnostic);
            Assert.Equal(1, reachabilityProbe.Calls);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task ReachabilityProbeReturnsUnknown_PassesThroughUnknownStatus()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pcsc-diag-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);

        try
        {
            var modulePath = Path.Combine(root, "opensc-pkcs11.so");
            await File.WriteAllTextAsync(modulePath, "fixture");

            var socketPath = Path.Combine(root, "pcscd.comm");
            await File.WriteAllTextAsync(socketPath, string.Empty);

            var fakeChild = new FakeChildProcess(
                new Dictionary<string, Pkcs11ChildScanResponse>(StringComparer.OrdinalIgnoreCase)
                {
                    [Path.GetFullPath(modulePath)] = Loaded(
                        new TokenSlotInfo(1, "Token", "SERIAL", "Vendor", modulePath, TokenSlotStatus.Operable))
                });
            var reachabilityProbe = new FakePcscReachabilityProbe(PcscDiagnosticStatus.Unknown);

            var scanner = CreateScanner(
                new JsignOptions { PcscSocketPath = socketPath },
                fakeChild,
                modulePath,
                reachabilityProbe);

            var response = await scanner.ScanAsync();

            Assert.Equal(PcscDiagnosticStatus.Unknown, response.PcscDiagnostic);
            Assert.Equal(1, reachabilityProbe.Calls);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task SocketPresentAndModuleFailsToLoad_DoesNotOverrideReachability()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pcsc-diag-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);

        try
        {
            var modulePath = Path.Combine(root, "opensc-pkcs11.so");
            await File.WriteAllTextAsync(modulePath, "fixture");

            var socketPath = Path.Combine(root, "pcscd.comm");
            await File.WriteAllTextAsync(socketPath, string.Empty);

            var fakeChild = new FakeChildProcess(
                new Dictionary<string, Pkcs11ChildScanResponse>(StringComparer.OrdinalIgnoreCase)
                {
                    [Path.GetFullPath(modulePath)] = new Pkcs11ChildScanResponse(
                        Loaded: false,
                        FailureCode: Pkcs11ModuleFailureCode.UnknownLoadFailure,
                        Message: "PC/SC context failed.",
                        Tokens: Array.Empty<TokenSlotInfo>())
                });
            var reachabilityProbe = new FakePcscReachabilityProbe(PcscDiagnosticStatus.Reachable);

            var scanner = CreateScanner(
                new JsignOptions { PcscSocketPath = socketPath },
                fakeChild,
                modulePath,
                reachabilityProbe);

            var response = await scanner.ScanAsync();

            Assert.Equal(PcscDiagnosticStatus.Reachable, response.PcscDiagnostic);
            Assert.Equal(1, reachabilityProbe.Calls);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task DetailedReachabilityProbe_PopulatesReaderCount()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pcsc-diag-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);

        try
        {
            var modulePath = Path.Combine(root, "opensc-pkcs11.so");
            await File.WriteAllTextAsync(modulePath, "fixture");

            var socketPath = Path.Combine(root, "pcscd.comm");
            await File.WriteAllTextAsync(socketPath, string.Empty);

            var fakeChild = new FakeChildProcess(
                new Dictionary<string, Pkcs11ChildScanResponse>(StringComparer.OrdinalIgnoreCase)
                {
                    [Path.GetFullPath(modulePath)] = Loaded(
                        new TokenSlotInfo(1, "Token", "SERIAL", "Vendor", modulePath, TokenSlotStatus.Operable))
                });
            var reachabilityProbe = new FakeDetailedPcscReachabilityProbe(
                new PcscReachabilityResult(PcscDiagnosticStatus.Reachable, ReaderCount: 2));

            var scanner = CreateScanner(
                new JsignOptions { PcscSocketPath = socketPath },
                fakeChild,
                modulePath,
                reachabilityProbe);

            var response = await scanner.ScanAsync();

            Assert.Equal(PcscDiagnosticStatus.Reachable, response.PcscDiagnostic);
            Assert.Equal(2, response.PcscReaderCount);
            Assert.Equal(1, reachabilityProbe.Calls);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task NoConfiguredSocketAndDefaultPathAbsent_ReturnsNotConfigured()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-pcsc-diag-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);

        var previousEnv = Environment.GetEnvironmentVariable("PCSCLITE_CSOCK_NAME");
        Environment.SetEnvironmentVariable("PCSCLITE_CSOCK_NAME", null);

        try
        {
            var modulePath = Path.Combine(root, "opensc-pkcs11.so");
            await File.WriteAllTextAsync(modulePath, "fixture");

            var fakeChild = new FakeChildProcess(
                new Dictionary<string, Pkcs11ChildScanResponse>(StringComparer.OrdinalIgnoreCase)
                {
                    [Path.GetFullPath(modulePath)] = Loaded(
                        new TokenSlotInfo(1, "Token", "SERIAL", "Vendor", modulePath, TokenSlotStatus.Operable))
                });
            var reachabilityProbe = new FakePcscReachabilityProbe(PcscDiagnosticStatus.Reachable);

            var scanner = CreateScanner(
                new JsignOptions(),
                fakeChild,
                modulePath,
                reachabilityProbe);

            var response = await scanner.ScanAsync();

            // NotConfigured when no explicit config and default path absent
            Assert.Equal(
                OperatingSystem.IsLinux() && !File.Exists(Pkcs11TokenSlotScanner.DefaultPcscSocketPath)
                    ? PcscDiagnosticStatus.NotConfigured
                    : PcscDiagnosticStatus.Reachable,
                response.PcscDiagnostic);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PCSCLITE_CSOCK_NAME", previousEnv);
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task StaleSocket_ReturnsConnectionFailed_NotReachable()
    {
        // This test exercises the real libpcsclite SCardEstablishContext probe
        // against a stale Unix socket (inode exists, no listener). Requires
        // libpcsclite.so.1 on the host.
        if (!OperatingSystem.IsLinux())
            return; // Test environment: Windows/macOS — not applicable.

        var root = Path.Combine(Path.GetTempPath(), $"sealforge-stale-socket-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);

        // Create a stale Unix domain socket: bind, close immediately.
        // Using Python to create the socket because .NET Socket.Dispose()
        // removes the Unix socket file on Linux.
        var socketPath = Path.Combine(root, "pcscd.comm");
        var result = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
        {
            FileName = "python3",
            Arguments = $"-c \"import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind('{socketPath}'); s.close()\"",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        })!;
        result.WaitForExit();
        if (result.ExitCode != 0)
            throw new InvalidOperationException(
                $"Failed to create stale socket: {result.StandardError.ReadToEnd()}");
        Assert.True(File.Exists(socketPath), "Stale socket file should exist on disk.");

        var modulePath = Path.Combine(root, "libstale.so");
        await File.WriteAllTextAsync(modulePath, "fixture");

        var previousEnv = Environment.GetEnvironmentVariable("PCSCLITE_CSOCK_NAME");
        try
        {
            Environment.SetEnvironmentVariable("PCSCLITE_CSOCK_NAME", socketPath);

            var fakeChild = new FakeChildProcess(new Dictionary<string, Pkcs11ChildScanResponse>(
                StringComparer.OrdinalIgnoreCase)
            {
                [Path.GetFullPath(modulePath)] = Loaded(
                    new TokenSlotInfo(
                        1, "StaleToken", "SERIAL-STALE", "Vendor",
                        modulePath, TokenSlotStatus.Operable))
            });

            // Use the REAL LibPcscReachabilityProbe (no fake).
            // A stale socket (inode exists but no listener) must produce
            // ConnectionFailed, NOT Reachable.
            var scanner = CreateScanner(
                new JsignOptions(),
                fakeChild,
                modulePath,
                pcscReachabilityProbe: null); // null → uses real LibPcscReachabilityProbe

            var response = await scanner.ScanAsync();

            Assert.Equal(
                PcscDiagnosticStatus.ConnectionFailed,
                response.PcscDiagnostic);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PCSCLITE_CSOCK_NAME", previousEnv);
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task UnresponsiveSocket_ConsecutiveScansReturnConnectionFailedWithoutParentThreadGrowth()
    {
        if (!OperatingSystem.IsLinux())
            return;

        var root = Path.Combine(Path.GetTempPath(), $"sealforge-unresponsive-pcsc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var socketPath = Path.Combine(root, "pcscd.comm");
        var modulePath = Path.Combine(root, "opensc-pkcs11.so");
        await File.WriteAllTextAsync(modulePath, "fixture");

        using var listener = new Socket(
            AddressFamily.Unix,
            SocketType.Stream,
            ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(socketPath));
        listener.Listen(backlog: 8);

        using var serverCancellation = new CancellationTokenSource();
        var acceptedConnections = new List<Socket>();
        var acceptTask = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    var connection = await listener.AcceptAsync(serverCancellation.Token);
                    lock (acceptedConnections)
                    {
                        acceptedConnections.Add(connection);
                    }
                }
            }
            catch (OperationCanceledException) when (serverCancellation.IsCancellationRequested)
            {
            }
            catch (ObjectDisposedException)
            {
            }
            catch (SocketException) when (serverCancellation.IsCancellationRequested)
            {
            }
        });

        try
        {
            var fakeChild = new FakeChildProcess(
                new Dictionary<string, Pkcs11ChildScanResponse>(StringComparer.OrdinalIgnoreCase)
                {
                    [Path.GetFullPath(modulePath)] = Loaded(
                        new TokenSlotInfo(
                            1,
                            "Unresponsive daemon fixture",
                            "SERIAL-HANG",
                            "Fixture",
                            modulePath,
                            TokenSlotStatus.Operable))
                });
            var scanner = CreateScanner(
                new JsignOptions { PcscSocketPath = socketPath },
                fakeChild,
                modulePath);

            var parentProcess = Process.GetCurrentProcess();
            parentProcess.Refresh();
            var initialThreadCount = parentProcess.Threads.Count;
            var threadCounts = new List<int>();

            for (var attempt = 0; attempt < 3; attempt++)
            {
                var response = await scanner.ScanAsync();
                Assert.Equal(PcscDiagnosticStatus.ConnectionFailed, response.PcscDiagnostic);

                parentProcess.Refresh();
                threadCounts.Add(parentProcess.Threads.Count);
            }

            var maximumGrowth = threadCounts.Max() - initialThreadCount;
            Assert.True(
                maximumGrowth <= 2,
                $"Parent process thread count grew from {initialThreadCount} to " +
                $"{string.Join(", ", threadCounts)} across child probes.");
        }
        finally
        {
            serverCancellation.Cancel();
            listener.Dispose();
            lock (acceptedConnections)
            {
                foreach (var connection in acceptedConnections)
                    connection.Dispose();
            }

            try
            {
                await acceptTask.WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch
            {
                // The listener is intentionally torn down after the fixture.
            }

            if (File.Exists(socketPath))
                File.Delete(socketPath);
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void ModulePathOutsideTrustedRoots_IsRejected()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-token-slots-untrusted-{Guid.NewGuid():N}");
        var trusted = Path.Combine(root, "trusted");
        var outside = Path.Combine(root, "outside.so");
        Directory.CreateDirectory(trusted);
        File.WriteAllText(outside, "fixture");

        try
        {
            Assert.False(Pkcs11ModuleCatalog.IsTrustedModulePath(outside, [trusted]));
            Assert.True(Pkcs11ModuleCatalog.IsTrustedModulePath(
                Path.Combine(trusted, "vendor.so"), [trusted]));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static Pkcs11TokenSlotScanner CreateScanner(
        JsignOptions options,
        IPkcs11TokenSlotChildProcess childProcess,
        string? defaultModulePath = null,
        IPcscReachabilityProbe? pcscReachabilityProbe = null,
        bool includeOpenSc = true,
        params string[] configuredModules)
    {
        // The canonical module list lives in the runtime configuration, so the
        // scanner always needs a database-backed scope factory.
        var services = new ServiceCollection();
        var databaseName = $"token-slot-scanner-{Guid.NewGuid():N}";
        services.AddDbContext<SealForgeDbContext>(builder =>
            builder.UseSealForgeInMemoryDatabase(databaseName));
        var provider = services.BuildServiceProvider();
        if (configuredModules.Length > 0 || !includeOpenSc)
        {
            using var scope = provider.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            if (configuredModules.Length > 0)
            {
                db.RuntimeConfigurations.Add(new RuntimeConfiguration(
                    RuntimeConfigurationDefaults.Pkcs11ModulesKey,
                    string.Join('\n', configuredModules)));
            }

            if (!includeOpenSc)
            {
                db.RuntimeConfigurations.Add(new RuntimeConfiguration(
                    RuntimeConfigurationDefaults.IncludeOpenScKey,
                    "false"));
            }

            db.SaveChanges();
        }

        var allowedRoots = configuredModules
            .Append(defaultModulePath ?? string.Empty)
            .Where(path => path.Length > 0)
            .Select(Path.GetDirectoryName)
            .OfType<string>()
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        return new Pkcs11TokenSlotScanner(
            options,
            provider.GetRequiredService<IServiceScopeFactory>(),
            childProcess,
            defaultModulePath,
            pcscReachabilityProbe,
            allowedRoots);
    }

    private static Pkcs11ChildScanResponse Loaded(params TokenSlotInfo[] tokens)
        => new(true, null, null, tokens);

    private sealed class FakeChildProcess : IPkcs11TokenSlotChildProcess
    {
        private readonly IReadOnlyDictionary<string, Pkcs11ChildScanResponse> _responses;

        public FakeChildProcess(IReadOnlyDictionary<string, Pkcs11ChildScanResponse> responses)
        {
            _responses = responses;
        }

        public List<string> Calls { get; } = new();

        public Task<Pkcs11ChildScanResponse> ScanAsync(
            string modulePath,
            CancellationToken cancellationToken = default)
        {
            Calls.Add(modulePath);
            return Task.FromResult(_responses[modulePath]);
        }
    }

    private sealed class FakePcscReachabilityProbe : IConfiguredPcscReachabilityProbe
    {
        private readonly PcscDiagnosticStatus _result;

        public FakePcscReachabilityProbe(PcscDiagnosticStatus result)
        {
            _result = result;
        }

        public int Calls { get; private set; }

        public Task<PcscDiagnosticStatus> ProbeAsync(
            CancellationToken cancellationToken = default)
            => ProbeAsync("test-socket", cancellationToken);

        public Task<PcscDiagnosticStatus> ProbeAsync(
            string socketPath,
            CancellationToken cancellationToken = default)
        {
            Assert.False(string.IsNullOrWhiteSpace(socketPath));
            cancellationToken.ThrowIfCancellationRequested();
            Calls++;
            return Task.FromResult(_result);
        }
    }

    private sealed class FakeDetailedPcscReachabilityProbe : IDetailedPcscReachabilityProbe
    {
        private readonly PcscReachabilityResult _result;

        public FakeDetailedPcscReachabilityProbe(PcscReachabilityResult result)
        {
            _result = result;
        }

        public int Calls { get; private set; }

        public Task<PcscDiagnosticStatus> ProbeAsync(
            CancellationToken cancellationToken = default)
            => Task.FromResult(_result.Status);

        public Task<PcscDiagnosticStatus> ProbeAsync(
            string socketPath,
            CancellationToken cancellationToken = default)
            => Task.FromResult(_result.Status);

        public Task<PcscReachabilityResult> ProbeDetailedAsync(
            string socketPath,
            CancellationToken cancellationToken = default)
        {
            Assert.False(string.IsNullOrWhiteSpace(socketPath));
            cancellationToken.ThrowIfCancellationRequested();
            Calls++;
            return Task.FromResult(_result);
        }
    }
}
