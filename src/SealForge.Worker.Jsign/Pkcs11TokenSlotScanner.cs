using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Dtos;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Runs one PKCS#11 module scan in a process that is isolated from the worker.
/// </summary>
public interface IPkcs11TokenSlotChildProcess
{
    Task<Pkcs11ChildScanResponse> ScanAsync(
        string modulePath,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Scans the configured modules plus the bundled OpenSC module when enabled,
/// then applies the V2 priority rule (extra modules before OpenSC) while
/// de-duplicating tokens.
/// </summary>
public sealed class Pkcs11TokenSlotScanner
{
    public const string DefaultPcscSocketPath = "/run/pcscd/pcscd.comm";

    private static readonly string[] DefaultOpenScCandidates =
        Pkcs11ModuleCatalog.BundledModuleCandidates.ToArray();

    /// <summary>
    /// Resolves the PKCS#11 module path to use: the explicitly configured path
    /// when set, otherwise the OpenSC module bundled in the worker image
    /// (searched across supported library layouts). Returns null only when no
    /// candidate exists on the host.
    /// </summary>
    public static string? ResolveConfiguredModulePath(string? configuredPath)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
            return configuredPath.Trim();

        foreach (var candidate in DefaultOpenScCandidates)
        {
            if (File.Exists(candidate))
                return candidate;
        }

        return null;
    }

    /// <summary>
    /// Resolves the PC/SC client socket using the explicit worker option, the
    /// native PCSCLITE_CSOCK_NAME contract, and finally the standard pcscd path.
    /// The returned path is used only for a local existence check and is never
    /// copied into the token-slots response.
    /// </summary>
    public static string ResolveConfiguredPcscSocketPath(string? configuredPath)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath))
            return configuredPath.Trim();

        var environmentPath = Environment.GetEnvironmentVariable("PCSCLITE_CSOCK_NAME");
        return string.IsNullOrWhiteSpace(environmentPath)
            ? DefaultPcscSocketPath
            : environmentPath.Trim();
    }

    private static bool HasExplicitPcscSocketConfiguration(string? configuredPath)
        => !string.IsNullOrWhiteSpace(configuredPath) ||
           !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("PCSCLITE_CSOCK_NAME"));

    private readonly JsignOptions _options;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IPkcs11TokenSlotChildProcess _childProcess;
    private readonly IPcscReachabilityProbe _pcscReachabilityProbe;
    private readonly string _defaultModulePath;
    private readonly IReadOnlyList<string>? _allowedModuleRoots;
    private readonly SemaphoreSlim _scanGate = new(1, 1);
    // The Admin UI polls this endpoint every few seconds and the health check
    // can arrive at the same time. Reuse a just-completed scan so bursts do
    // not queue behind the child-process probe and turn into HTTP timeouts.
    private static readonly TimeSpan ScanCacheDuration = TimeSpan.FromSeconds(3);
    private TokenSlotsResponse? _lastScan;
    private DateTimeOffset _lastScanAt;

    public Pkcs11TokenSlotScanner(
        JsignOptions options,
        IServiceScopeFactory scopeFactory,
        IPkcs11TokenSlotChildProcess childProcess,
        string? defaultModulePath = null,
        IPcscReachabilityProbe? pcscReachabilityProbe = null,
        IReadOnlyList<string>? allowedModuleRoots = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _childProcess = childProcess ?? throw new ArgumentNullException(nameof(childProcess));
        _pcscReachabilityProbe = pcscReachabilityProbe ?? new LibPcscReachabilityProbe();
        _defaultModulePath = string.IsNullOrWhiteSpace(defaultModulePath)
            ? ResolveConfiguredModulePath(null) ?? Pkcs11ModuleCatalog.DefaultModulePath
            : defaultModulePath;
        _allowedModuleRoots = allowedModuleRoots is { Count: > 0 } ? allowedModuleRoots : null;
    }

    public async Task<TokenSlotsResponse> ScanAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // Serialize scans: the Admin UI polls every 3 seconds and a busy token
        // (signing job, pcscd restart) must not stack concurrent child scans.
        await _scanGate.WaitAsync(cancellationToken);
        try
        {
            if (_lastScan is not null &&
                DateTimeOffset.UtcNow - _lastScanAt < ScanCacheDuration)
            {
                return _lastScan;
            }

            var (modulePaths, rejectedPaths) = await ResolveModulePathsAsync(cancellationToken);
            var inventories = new List<Pkcs11LibraryInventory>(modulePaths.Count + rejectedPaths.Count);
            var discoveredTokens = new List<TokenSlotInfo>();

            foreach (var modulePath in modulePaths)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var scan = await ScanModuleAsync(modulePath, cancellationToken);
                inventories.Add(scan.Inventory);
                discoveredTokens.AddRange(scan.Tokens);
            }

            foreach (var rejectedPath in rejectedPaths)
            {
                inventories.Add(new Pkcs11LibraryInventory(
                    rejectedPath,
                    Pkcs11LibraryLoadStatus.LoadFailed,
                    Pkcs11ModuleFailureCode.UnknownLoadFailure,
                    "Configured PKCS#11 module path is outside the trusted directories."));
            }

            var pcsc = await DeterminePcscReachabilityAsync(
                modulePaths,
                cancellationToken);
            var response = new TokenSlotsResponse(
                Tokens: DeduplicateTokens(discoveredTokens),
                LoadedLibraries: inventories,
                CheckedAtUtc: DateTimeOffset.UtcNow,
                PcscDiagnostic: pcsc.Status,
                PcscReaderCount: pcsc.ReaderCount);
            _lastScan = response;
            _lastScanAt = DateTimeOffset.UtcNow;
            return response;
        }
        finally
        {
            _scanGate.Release();
        }
    }

    private async Task<PcscReachabilityResult> DeterminePcscReachabilityAsync(
        IReadOnlyList<string> modulePaths,
        CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsLinux())
            return new PcscReachabilityResult(PcscDiagnosticStatus.NotApplicable, ReaderCount: null);

        var socketPath = ResolveConfiguredPcscSocketPath(_options.PcscSocketPath);
        var hasExplicitSocketContract = HasExplicitPcscSocketConfiguration(_options.PcscSocketPath);
        if (!hasExplicitSocketContract && !File.Exists(DefaultPcscSocketPath))
            return new PcscReachabilityResult(PcscDiagnosticStatus.NotConfigured, ReaderCount: null);

        if (!File.Exists(socketPath))
            return new PcscReachabilityResult(PcscDiagnosticStatus.SocketMissing, ReaderCount: null);

        if (modulePaths.Count == 0)
            return new PcscReachabilityResult(PcscDiagnosticStatus.NotApplicable, ReaderCount: null);

        // Module load status is not PC/SC daemon reachability evidence. A module
        // can load successfully while its client socket is stale or has no
        // listener, so establish an independent system PC/SC context instead.
        if (_pcscReachabilityProbe is IDetailedPcscReachabilityProbe detailedProbe)
            return await detailedProbe.ProbeDetailedAsync(socketPath, cancellationToken);

        if (_pcscReachabilityProbe is IConfiguredPcscReachabilityProbe configuredProbe)
            return new PcscReachabilityResult(
                await configuredProbe.ProbeAsync(socketPath, cancellationToken),
                ReaderCount: null);

        return new PcscReachabilityResult(
            await _pcscReachabilityProbe.ProbeAsync(cancellationToken),
            ReaderCount: null);
    }

    private async Task<(IReadOnlyList<string> Allowed, IReadOnlyList<string> Rejected)>
        ResolveModulePathsAsync(CancellationToken cancellationToken)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var additional = await db.RuntimeConfigurations.AsNoTracking()
            .Where(c => c.Key == SealForge.Application.RuntimeConfigurationDefaults.Pkcs11ModulesKey)
            .Select(c => c.Value).SingleOrDefaultAsync(cancellationToken) ?? string.Empty;
        var includeOpenSc = bool.TryParse(
            await db.RuntimeConfigurations.AsNoTracking()
                .Where(c => c.Key == SealForge.Application.RuntimeConfigurationDefaults.IncludeOpenScKey)
                .Select(c => c.Value).SingleOrDefaultAsync(cancellationToken),
            out var parsedIncludeOpenSc)
            ? parsedIncludeOpenSc
            : SealForge.Application.RuntimeConfigurationDefaults.IncludeOpenScDefault;
        var registered = await db.RegisteredTokens.AsNoTracking().Where(t => t.Enabled)
            .Select(t => t.ModulePath).ToListAsync(cancellationToken);
        var modules = additional.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Concat(registered)
            .ToList();
        if (includeOpenSc)
            modules.Add(_defaultModulePath);
        var normalized = modules
            .Select(NormalizeModulePath)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var allowed = new List<string>(normalized.Length);
        var rejected = new List<string>();
        foreach (var path in normalized)
        {
            if (Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                    path,
                    out var resolvedPath,
                    _allowedModuleRoots,
                    trimInput: false))
            {
                allowed.Add(resolvedPath);
            }
            else if (!File.Exists(path) &&
                     Pkcs11ModuleCatalog.IsTrustedModulePath(path, _allowedModuleRoots))
            {
                // Keep a missing bundled/default path visible as Missing, not
                // as an untrusted module. It cannot be loaded.
                allowed.Add(path);
            }
            else
            {
                rejected.Add(path);
            }
        }

        return (allowed, rejected);
    }

    private static string NormalizeModulePath(string path)
    {
        try
        {
            return Path.GetFullPath(path.Trim());
        }
        catch (Exception) when (path is not null)
        {
            return path.Trim();
        }
    }

    private async Task<ModuleScan> ScanModuleAsync(
        string modulePath,
        CancellationToken cancellationToken)
    {
        if (!File.Exists(modulePath))
        {
            return new ModuleScan(
                new Pkcs11LibraryInventory(
                    modulePath,
                    Pkcs11LibraryLoadStatus.Missing,
                    Pkcs11ModuleFailureCode.FileNotFound,
                    "Configured PKCS#11 module file was not found."),
                Array.Empty<TokenSlotInfo>());
        }

        // Re-resolve immediately before the native load. A missing path that
        // appeared after the earlier catalogue pass must not be loaded raw.
        if (!Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                modulePath, out var resolvedModulePath, _allowedModuleRoots, trimInput: false))
        {
            return new ModuleScan(
                new Pkcs11LibraryInventory(
                    modulePath,
                    Pkcs11LibraryLoadStatus.LoadFailed,
                    Pkcs11ModuleFailureCode.UnknownLoadFailure,
                    "Configured PKCS#11 module path is outside the trusted directories."),
                Array.Empty<TokenSlotInfo>());
        }
        modulePath = resolvedModulePath;

        if (TryDetectArchitectureMismatch(modulePath))
        {
            return new ModuleScan(
                new Pkcs11LibraryInventory(
                    modulePath,
                    Pkcs11LibraryLoadStatus.ArchitectureMismatch,
                    Pkcs11ModuleFailureCode.ArchitectureMismatch,
                    "PKCS#11 module architecture does not match worker architecture."),
                Array.Empty<TokenSlotInfo>());
        }

        Pkcs11ChildScanResponse childResult;
        try
        {
            childResult = await _childProcess.ScanAsync(modulePath, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            childResult = new Pkcs11ChildScanResponse(
                Loaded: false,
                FailureCode: Pkcs11ModuleFailureCode.UnknownLoadFailure,
                Message: "Isolated PKCS#11 child process failed.",
                Tokens: Array.Empty<TokenSlotInfo>());
        }

        var failureCode = childResult.FailureCode;
        var inventoryStatus = childResult.Loaded
            ? Pkcs11LibraryLoadStatus.Loaded
            : failureCode == Pkcs11ModuleFailureCode.ArchitectureMismatch
                ? Pkcs11LibraryLoadStatus.ArchitectureMismatch
                : Pkcs11LibraryLoadStatus.LoadFailed;

        var tokens = childResult.Loaded
            ? childResult.Tokens
                .Select(token => token with { SourceLib = modulePath })
                .ToList()
            : new List<TokenSlotInfo>();

        return new ModuleScan(
            new Pkcs11LibraryInventory(
                modulePath,
                inventoryStatus,
                failureCode,
                childResult.Message),
            tokens);
    }

    internal static IReadOnlyList<TokenSlotInfo> DeduplicateTokens(
        IReadOnlyList<TokenSlotInfo> tokens)
    {
        var result = new List<TokenSlotInfo>(tokens.Count);
        // Module paths and serials are case-sensitive; the manufacturer is
        // normalized to upper case inside the identity, so the identity itself
        // must be compared ordinally.
        var identities = new HashSet<string>(StringComparer.Ordinal);

        foreach (var token in tokens)
        {
            var identity = BuildTokenIdentity(token);
            if (identity is not null && !identities.Add(identity))
                continue;

            result.Add(token);
        }

        return result;
    }

    private static string? BuildTokenIdentity(TokenSlotInfo token)
    {
        // The registered identity is module + serial + manufacturer. The same
        // serial in a different module is a different token, and a serial must
        // match exactly (ordinal), not case-insensitively.
        var module = string.IsNullOrWhiteSpace(token.SourceLib)
            ? string.Empty
            : NormalizeModulePath(token.SourceLib);
        var serial = NormalizeExactIdentityPart(token.Serial);
        var label = NormalizeExactIdentityPart(token.Label);
        var manufacturer = NormalizeIdentityPart(token.Manufacturer);

        // Length-prefixed fields keep the identity unambiguous even when a
        // serial or label contains the delimiter character.
        if (!string.IsNullOrEmpty(serial))
            return BuildIdentity("serial", module, manufacturer, serial);

        if (!string.IsNullOrEmpty(label))
            return BuildIdentity("label", module, manufacturer, label);

        return null;
    }

    private static string BuildIdentity(string kind, string module, string manufacturer, string value) =>
        $"{kind}|{module.Length}:{module}|{manufacturer.Length}:{manufacturer}|{value.Length}:{value}";

    // Only PKCS#11 padding is removed. Interior spaces are part of the serial,
    // so two distinct tokens can never collapse into one identity.
    private static string NormalizeExactIdentityPart(string? value)
        => value is null ? string.Empty : value.Trim();

    private static string NormalizeIdentityPart(string? value)
        => NormalizeExactIdentityPart(value).ToUpperInvariant();

    private static bool TryDetectArchitectureMismatch(string modulePath)
    {
        if (!OperatingSystem.IsLinux())
            return false;

        try
        {
            using var stream = new FileStream(modulePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            Span<byte> header = stackalloc byte[20];
            if (stream.Read(header) < header.Length ||
                header[0] != 0x7f || header[1] != (byte)'E' ||
                header[2] != (byte)'L' || header[3] != (byte)'F')
            {
                return false;
            }

            var elfClass = header[4];
            var dataEncoding = header[5];
            if (elfClass is not (1 or 2) || dataEncoding is not (1 or 2))
                return false;

            var machine = dataEncoding == 1
                ? (ushort)(header[18] | (header[19] << 8))
                : (ushort)((header[18] << 8) | header[19]);

            return RuntimeInformation.ProcessArchitecture switch
            {
                Architecture.X64 => elfClass == 2 && machine != 62,
                Architecture.X86 => elfClass == 1 && machine != 3,
                Architecture.Arm64 => elfClass == 2 && machine != 183,
                Architecture.Arm => elfClass == 1 && machine != 40,
                _ => false
            };
        }
        catch
        {
            return false;
        }
    }

    private sealed record ModuleScan(
        Pkcs11LibraryInventory Inventory,
        IReadOnlyList<TokenSlotInfo> Tokens);
}

/// <summary>
/// Production child-process runner used by the worker endpoint.
/// </summary>
public sealed class IsolatedPkcs11TokenSlotChildProcess : IPkcs11TokenSlotChildProcess
{
    public const string ChildArgument = "--pkcs11-token-slots-child";
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ProbeDrainTimeout = TimeSpan.FromSeconds(2);
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();

    public async Task<Pkcs11ChildScanResponse> ScanAsync(
        string modulePath,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        using var process = StartChildProcess(modulePath);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ProbeTimeout);
        var stdoutTask = BoundedProcessRunner.ReadBoundedAsync(process.StandardOutput, timeout.Token);
        var stderrTask = BoundedProcessRunner.ReadBoundedAsync(process.StandardError, timeout.Token);

        try
        {
            await process.WaitForExitAsync(timeout.Token);
            string stdout;
            bool truncated;
            try
            {
                (stdout, truncated) = await stdoutTask.WaitAsync(ProbeDrainTimeout);
                _ = await stderrTask.WaitAsync(ProbeDrainTimeout);
            }
            catch (TimeoutException)
            {
                // The direct child exited but a descendant may hold the pipe.
                // Cancel the reads, close both handles and observe completion.
                timeout.Cancel();
                TryKill(process);
                CloseProbeReader(process.StandardOutput);
                CloseProbeReader(process.StandardError);
                try
                {
                    await Task.WhenAll(stdoutTask, stderrTask);
                }
                catch
                {
                    // Cancellation/disposal is the expected outcome.
                }

                return Failed(
                    Pkcs11ModuleFailureCode.UnknownLoadFailure,
                    "PKCS#11 module probe output did not close.");
            }

            if (truncated || process.ExitCode != 0)
            {
                return Failed(Pkcs11ModuleFailureCode.UnknownLoadFailure);
            }

            var response = JsonSerializer.Deserialize<Pkcs11ChildScanResponse>(stdout, JsonOptions);
            return response ?? Failed(Pkcs11ModuleFailureCode.UnknownLoadFailure);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            timeout.Cancel();
            TryKill(process);
            CloseProbeReader(process.StandardOutput);
            CloseProbeReader(process.StandardError);
            try
            {
                await Task.WhenAll(stdoutTask, stderrTask);
            }
            catch
            {
                // Cancellation is the expected outcome.
            }
            throw;
        }
        catch (OperationCanceledException)
        {
            timeout.Cancel();
            TryKill(process);
            CloseProbeReader(process.StandardOutput);
            CloseProbeReader(process.StandardError);
            try
            {
                await Task.WhenAll(stdoutTask, stderrTask);
            }
            catch
            {
                // Timeout is the expected outcome.
            }
            return Failed(Pkcs11ModuleFailureCode.UnknownLoadFailure, "PKCS#11 module probe timed out.");
        }
        catch
        {
            TryKill(process);
            return Failed(Pkcs11ModuleFailureCode.UnknownLoadFailure);
        }
    }

    private static void CloseProbeReader(StreamReader reader)
    {
        try
        {
            reader.BaseStream.Close();
        }
        catch (ObjectDisposedException)
        {
        }
        catch (IOException)
        {
        }
    }

    private static Process StartChildProcess(string modulePath)
    {
        var processPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(processPath))
            throw new InvalidOperationException("Worker process path is unavailable.");

        var isDotnetHost = string.Equals(
            Path.GetFileNameWithoutExtension(processPath),
            "dotnet",
            StringComparison.OrdinalIgnoreCase);

        var startInfo = new ProcessStartInfo
        {
            FileName = processPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        if (isDotnetHost)
        {
            var assemblyPath = typeof(WorkerProgram).Assembly.Location;
            if (string.IsNullOrWhiteSpace(assemblyPath))
                throw new InvalidOperationException("Worker assembly path is unavailable.");
            startInfo.ArgumentList.Add(assemblyPath);
        }

        startInfo.ArgumentList.Add(ChildArgument);
        startInfo.ArgumentList.Add(modulePath);
        return Process.Start(startInfo)
            ?? throw new InvalidOperationException("Unable to start isolated PKCS#11 child process.");
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch
        {
            // The process may have exited between HasExited and Kill.
        }
    }

    private static Pkcs11ChildScanResponse Failed(
        Pkcs11ModuleFailureCode failureCode,
        string? message = null)
        => new(
            Loaded: false,
            FailureCode: failureCode,
            Message: message ?? "PKCS#11 module could not be loaded.",
            Tokens: Array.Empty<TokenSlotInfo>());

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }
}
