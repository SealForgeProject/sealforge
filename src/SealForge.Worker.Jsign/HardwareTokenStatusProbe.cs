using System.Runtime.InteropServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Reads non-secret PKCS#11 token metadata for the worker status endpoint.
/// The probe never logs or returns the PIN value.
/// </summary>
public sealed class HardwareTokenStatusProbe
{
    private static readonly TimeSpan ProbeCacheTtl = TimeSpan.FromSeconds(3);
    private readonly JsignOptions _options;
    private readonly AuthenticodeVerificationOptions _verificationOptions;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ISecretFileLeaseProvider _secretFileLeaseProvider;
    private readonly ISwapDetector _swapDetector;
    private readonly WorkerTokenConfigurationResolver _configurationResolver;
    private readonly IPkcs11StatusChildProcess _statusChildProcess;
    private readonly TimeProvider _timeProvider;
    private readonly object _probeLock = new();
    private ProbeEntry? _currentProbe;

    public HardwareTokenStatusProbe(
        JsignOptions options,
        AuthenticodeVerificationOptions verificationOptions,
        IHttpClientFactory httpClientFactory,
        IServiceScopeFactory scopeFactory,
        ISecretFileLeaseProvider secretFileLeaseProvider,
        WorkerTokenConfigurationResolver configurationResolver,
        ISwapDetector? swapDetector = null,
        IPkcs11StatusChildProcess? statusChildProcess = null,
        TimeProvider? timeProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _verificationOptions = verificationOptions ?? throw new ArgumentNullException(nameof(verificationOptions));
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
        _secretFileLeaseProvider = secretFileLeaseProvider
            ?? throw new ArgumentNullException(nameof(secretFileLeaseProvider));
        _configurationResolver = configurationResolver
            ?? throw new ArgumentNullException(nameof(configurationResolver));
        _swapDetector = swapDetector ?? new ProcSwapsDetector();
        _statusChildProcess = statusChildProcess ?? new IsolatedPkcs11StatusChildProcess();
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<HardwareTokenStatusResponse> GetStatusAsync(
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // PostgreSQL registration is the status source; a DB outage clears runtime metadata.
        try
        {
            await _configurationResolver.RefreshAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Keep the current options; status still reports module/PIN state.
        }

        var openScEnabled = await IsBundledOpenScEnabledAsync(cancellationToken);
        var configuredModulePath = _options.Pkcs11ModulePath;
        var resolvedModulePath = !string.IsNullOrWhiteSpace(configuredModulePath)
            ? configuredModulePath
            : openScEnabled
                ? Pkcs11TokenSlotScanner.ResolveConfiguredModulePath(null)
                : null;
        var registeredTokenId = _options.RegisteredTokenId;
        var serial = _options.RegisteredTokenSerial;
        var manufacturer = _options.RegisteredTokenManufacturer;
        // Discovery has no expected identity; enrolled tokens must match the registration.
        var expectedIdentity = registeredTokenId is not null &&
            !string.IsNullOrWhiteSpace(serial) && !string.IsNullOrWhiteSpace(manufacturer)
                ? new Pkcs11ExpectedTokenIdentity(serial.Trim(), manufacturer.Trim())
                : null;
        var pinStatus = await _secretFileLeaseProvider.GetStatusAsync(
            "token_pin",
            cancellationToken);
        var pinConfigured = pinStatus.Available;

        // Tools readiness (independent of token)
        var toolsReady = CheckToolsReady();
        var tools = new ToolsStatus(
            JsignAvailable: CheckJsignAvailable(),
            VerificationAvailable: CheckVerificationAvailable());

        // TSA reachability (cheap probe)
        var timestampUrl = _options.TimestampUrl;
        var timestampProbe = string.IsNullOrWhiteSpace(timestampUrl)
            ? new TimestampProbeResult(false, null)
            : await ProbeTimestampAuthorityAsync(timestampUrl!, cancellationToken);
        var timestampReachable = timestampProbe.Reachable;

        // Host swap detection (cheap — reads /proc/swaps once per status poll)
        var swapActive = _swapDetector.HasActiveSwap();

        // Locked instances (from DB)
        var lockedInstances = await GetLockedInstancesAsync(cancellationToken);

        if (resolvedModulePath is null)
        {
            var reason = openScEnabled
                ? "PKCS#11 module is unavailable. No OpenSC library was found in the worker image."
                : "PKCS#11 module is unavailable. Enable the bundled OpenSC module or select a vendor module in Settings → PKCS#11 Modules.";
            return CreateStatus(
                new Pkcs11ModuleStatus(
                    Pkcs11ModuleState.NotConfigured,
                    FailureCode: null,
                    Reason: reason),
                new HardwareTokenDetails(
                    HardwareTokenState.NotQueried,
                    Label: null,
                    SerialNumber: null,
                    Reason: reason),
                pinStatus,
                pinConfigured,
                toolsReady,
                tools,
                timestampReachable,
                timestampUrl,
                timestampProbe.Error,
                lockedInstances,
                swapActive,
                registeredTokenId,
                pkcs11ModulePath: resolvedModulePath);
        }

        if (!TryInspectPkcs11ModuleFile(
                resolvedModulePath,
                out var fileFailureCode,
                out var fileFailureReason))
        {
            return CreateStatus(
                new Pkcs11ModuleStatus(
                    fileFailureCode == Pkcs11ModuleFailureCode.FileNotFound
                        ? Pkcs11ModuleState.Missing
                        : Pkcs11ModuleState.PresentButNotLoadable,
                    fileFailureCode,
                    fileFailureReason),
                new HardwareTokenDetails(
                    HardwareTokenState.NotQueried,
                    Label: null,
                    SerialNumber: null,
                    Reason: fileFailureReason),
                pinStatus,
                pinConfigured,
                toolsReady,
                tools,
                timestampReachable,
                timestampUrl,
                timestampProbe.Error,
                lockedInstances,
                swapActive,
                registeredTokenId,
                pkcs11ModulePath: resolvedModulePath);
        }

        var (childResponse, startedProbe) = await GetChildProbeAsync(
            new ProbeKey(resolvedModulePath, registeredTokenId, expectedIdentity), cancellationToken);

        if (startedProbe && childResponse.TokenState == HardwareTokenState.TokenPresent &&
            childResponse.SlotId != 0 &&
            registeredTokenId is { } tokenId)
        {
            try
            {
                await _configurationResolver.UpdateLastSeenSlotAsync(
                    tokenId,
                    childResponse.SlotId,
                    cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Last-seen metadata is diagnostic; it must never change the
                // token-presence result of this status poll.
            }
        }

        var certificateThumbprints = childResponse.CertificateThumbprints is null
            ? new List<string>()
            : childResponse.CertificateThumbprints.ToList();

        return CreateStatus(
            new Pkcs11ModuleStatus(
                childResponse.ModuleState,
                childResponse.FailureCode,
                childResponse.ModuleReason),
            new HardwareTokenDetails(
                childResponse.TokenState,
                childResponse.Label,
                childResponse.Serial,
                childResponse.TokenReason),
            pinStatus,
            pinConfigured,
            toolsReady,
            tools,
            timestampReachable,
            timestampUrl,
            timestampProbe.Error,
            lockedInstances,
            swapActive,
            registeredTokenId,
            certificateThumbprints,
            resolvedModulePath);
    }

    private async Task<(Pkcs11StatusChildResponse Response, bool StartedProbe)> GetChildProbeAsync(
        ProbeKey key,
        CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ProbeEntry current;
            var startedProbe = false;
            lock (_probeLock)
            {
                if (_currentProbe is null ||
                    (_currentProbe.Task.IsCompleted &&
                     (_currentProbe.Key != key ||
                      _timeProvider.GetElapsedTime(_currentProbe.Task.Result.CompletedAt) >= ProbeCacheTtl)))
                {
                    _currentProbe = new ProbeEntry(key, RunChildProbeAsync(key));
                    startedProbe = true;
                }
                current = _currentProbe;
            }

            // Cancel the request's wait, not the shared child. Its own timeout still bounds native work.
            var result = await current.Task.WaitAsync(cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            if (current.Key == key)
                return (result.Response, startedProbe);
        }
    }

    private async Task<(Pkcs11StatusChildResponse Response, long CompletedAt)> RunChildProbeAsync(ProbeKey key)
    {
        Pkcs11StatusChildResponse response;
        try
        {
            response = await _statusChildProcess.ProbeAsync(key.ModulePath, key.ExpectedIdentity);
        }
        catch (Exception)
        {
            response = new Pkcs11StatusChildResponse(
                Pkcs11ModuleState.PresentButNotLoadable,
                Pkcs11ModuleFailureCode.UnknownLoadFailure,
                "PKCS#11 module status probe failed.",
                HardwareTokenState.NotQueried,
                TokenReason: null,
                Label: null,
                Serial: null,
                CertificateThumbprints: Array.Empty<string>());
        }
        return (response, _timeProvider.GetTimestamp());
    }

    private readonly record struct ProbeKey(
        string ModulePath, Guid? RegisteredTokenId, Pkcs11ExpectedTokenIdentity? ExpectedIdentity);

    private sealed record ProbeEntry(
        ProbeKey Key, Task<(Pkcs11StatusChildResponse Response, long CompletedAt)> Task);

    private bool CheckToolsReady() =>
        CheckJsignAvailable() && CheckVerificationAvailable();

    private bool CheckJsignAvailable()
    {
        if (string.IsNullOrWhiteSpace(_options.ExecutablePath))
            return false;
        return File.Exists(_options.ExecutablePath);
    }

    private bool CheckVerificationAvailable()
    {
        var osslAvailable = !string.IsNullOrWhiteSpace(_verificationOptions.OsslsigncodeExecutablePath)
            && File.Exists(_verificationOptions.OsslsigncodeExecutablePath);
        var dotnetAvailable = !string.IsNullOrWhiteSpace(_verificationOptions.DotnetExecutablePath)
            && File.Exists(_verificationOptions.DotnetExecutablePath);
        return osslAvailable || dotnetAvailable;
    }

    private async Task<TimestampProbeResult> ProbeTimestampAuthorityAsync(
        string url,
        CancellationToken cancellationToken)
    {
        try
        {
            var client = _httpClientFactory.CreateClient("TimestampProbe");
            using var request = new HttpRequestMessage(HttpMethod.Head, url);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            using var response = await client.SendAsync(request, cts.Token);
            // Any response (even 4xx) means the endpoint is reachable.
            return new TimestampProbeResult(true, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return new TimestampProbeResult(false, "Timed out after 5 seconds.");
        }
        catch (Exception exception)
        {
            return new TimestampProbeResult(
                false,
                $"{exception.GetType().Name}: {OneLine(exception.Message)}");
        }
    }

    private static string OneLine(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return "no detail";

        var single = string.Join(
            ' ',
            text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        return single.Length <= 300 ? single : string.Concat(single.AsSpan(0, 300), "…");
    }

    private readonly record struct TimestampProbeResult(bool Reachable, string? Error);

    private async Task<bool> IsBundledOpenScEnabledAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = _scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var value = await db.RuntimeConfigurations.AsNoTracking()
                .Where(c => c.Key == RuntimeConfigurationDefaults.IncludeOpenScKey)
                .Select(c => c.Value).SingleOrDefaultAsync(cancellationToken);
            return bool.TryParse(value, out var parsed)
                ? parsed
                : RuntimeConfigurationDefaults.IncludeOpenScDefault;
        }
        catch
        {
            return RuntimeConfigurationDefaults.IncludeOpenScDefault;
        }
    }

    private async Task<IReadOnlyList<LockedInstanceEntry>> GetLockedInstancesAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = _scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var locked = await db.KeyAccessStates
                .AsNoTracking()
                .Where(k => k.IsLocked)
                .OrderBy(k => k.LockedAt)
                .Select(k => new LockedInstanceEntry(
                    k.KeyInstanceId,
                    k.DisplayName,
                    k.LockedAt))
                .ToListAsync(cancellationToken);

            // Existing rows created before token labels were stored keep a generic
            // name; resolve the token label at read time so the health modal is useful.
            var tokenNames = await db.RegisteredTokens
                .AsNoTracking()
                .Select(t => new { t.Id, t.Label })
                .ToDictionaryAsync(t => $"token:{t.Id:N}", t => t.Label, cancellationToken);

            return locked
                .Select(k => tokenNames.TryGetValue(k.KeyInstanceId, out var label) &&
                             !string.IsNullOrWhiteSpace(label)
                    ? k with { DisplayName = label }
                    : k)
                .ToList();
        }
        catch
        {
            return Array.Empty<LockedInstanceEntry>();
        }
    }

    private HardwareTokenStatusResponse CreateStatus(
        Pkcs11ModuleStatus pkcs11Module,
        HardwareTokenDetails token,
        SecretFileLeaseStatus pinStatus,
        bool pinConfigured,
        bool toolsReady,
        ToolsStatus tools,
        bool timestampReachable,
        string? timestampUrl,
        string? timestampError,
        IReadOnlyList<LockedInstanceEntry> lockedInstances,
        bool swapActive,
        Guid? registeredTokenId,
        IReadOnlyList<string>? certificateThumbprints = null,
        string? pkcs11ModulePath = null)
    {
        var normalizedCertificates = certificateThumbprints ?? Array.Empty<string>();
        var moduleConfigured = pkcs11Module.State != Pkcs11ModuleState.NotConfigured;
        // A global signing certificate no longer exists; readiness can only
        // describe the worker (module/token/PIN/tools/TSA), never one certificate.
        var configurationComplete = moduleConfigured;
        var signingReadiness = DeriveSigningReadiness(
            pkcs11Module,
            token,
            pinStatus,
            tools,
            timestampUrl,
            timestampReachable,
            lockedInstances);
        var status = DeriveTokenStatus(pkcs11Module.State, token.State);

        return new HardwareTokenStatusResponse(
            status,
            ModuleConfigured: moduleConfigured,
            ModuleAvailable: pkcs11Module.State == Pkcs11ModuleState.Loaded,
            ConfigurationComplete: configurationComplete,
            TokenDetected: token.State == HardwareTokenState.TokenPresent,
            TokenLabel: token.Label,
            TokenSerialNumber: token.SerialNumber,
            TokenCertificateThumbprints: normalizedCertificates,
            PinSecretFileConfigured: pinStatus.Configured,
            PinSecretFileExists: pinStatus.Exists,
            PinSecretFileReadable: pinStatus.Readable,
            PinSecretFileOwnerOnly: pinStatus.OwnerOnly,
            PinSecretFileHasContent: pinStatus.HasContent,
            PinStorageMode: pinStatus.IsEncryptedStore ? pinStatus.Source : null,
            EncryptedPinBlobPresent: pinStatus.IsEncryptedStore && pinStatus.Exists && pinStatus.HasContent,
            PinZeroized: pinStatus.IsZeroized,
            Message: signingReadiness.Reason ?? pkcs11Module.Reason ?? token.Reason,
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PinConfigured: pinConfigured,
            ToolsReady: toolsReady,
            Tools: tools,
            TimestampReachable: timestampReachable,
            TimestampUrl: timestampUrl,
            TimestampError: timestampError,
            LockedInstances: lockedInstances,
            Pkcs11Module: pkcs11Module,
            Token: token,
            SigningReadiness: signingReadiness,
            Pkcs11ModulePath: pkcs11ModulePath,
            SwapActive: swapActive,
            PinPersistenceEnabled: pinStatus.IsPersistent,
            PinLifecycleReason: GetPinLifecycleReason(pinStatus),
            RegisteredTokenId: registeredTokenId);
    }

    private static HardwareTokenStatus DeriveTokenStatus(
        Pkcs11ModuleState moduleState,
        HardwareTokenState tokenState)
    {
        if (moduleState == Pkcs11ModuleState.NotConfigured)
            return HardwareTokenStatus.NotConfigured;

        if (moduleState is Pkcs11ModuleState.Missing or Pkcs11ModuleState.PresentButNotLoadable ||
            tokenState == HardwareTokenState.TokenQueryFailed)
        {
            return HardwareTokenStatus.Unavailable;
        }

        return tokenState switch
        {
            HardwareTokenState.NoTokenPresent or HardwareTokenState.TokenUninitialized
                => HardwareTokenStatus.NotDetected,
            HardwareTokenState.TokenPresent => HardwareTokenStatus.Detected,
            _ => HardwareTokenStatus.Unavailable
        };
    }

    private static SigningReadinessStatus DeriveSigningReadiness(
        Pkcs11ModuleStatus pkcs11Module,
        HardwareTokenDetails token,
        SecretFileLeaseStatus pinStatus,
        ToolsStatus tools,
        string? timestampUrl,
        bool timestampReachable,
        IReadOnlyList<LockedInstanceEntry> lockedInstances)
    {
        if (pkcs11Module.State == Pkcs11ModuleState.NotConfigured)
        {
            return Blocked(
                "TOKEN_NOT_CONFIGURED",
                pkcs11Module.Reason ?? "PKCS#11 module is unavailable. No OpenSC library was found in the worker image.");
        }

        if (pkcs11Module.State is Pkcs11ModuleState.Missing or Pkcs11ModuleState.PresentButNotLoadable)
        {
            return Blocked(
                "PKCS11_MODULE_MISSING_UNLOADABLE",
                pkcs11Module.Reason ?? "PKCS#11 module is unavailable.");
        }

        switch (token.State)
        {
            case HardwareTokenState.NoTokenPresent:
                return Blocked(
                    "TOKEN_NOT_DETECTED",
                    token.Reason ?? "No PKCS#11 token is present in the configured module.");
            case HardwareTokenState.TokenUninitialized:
                return Blocked(
                    "TOKEN_NOT_DETECTED",
                    token.Reason ?? "No initialized PKCS#11 token is present.");
            case HardwareTokenState.TokenQueryFailed:
                return Blocked(
                    "TOKEN_STATUS_UNAVAILABLE",
                    token.Reason ?? "PKCS#11 token information could not be queried.");
            case HardwareTokenState.NotQueried:
                return Blocked(
                    "TOKEN_STATUS_UNAVAILABLE",
                    token.Reason ?? "PKCS#11 token state was not queried.");
        }

        if (pinStatus.Exists && !pinStatus.OwnerOnly)
        {
            return Blocked(
                "PIN_PERMISSIONS_TOO_BROAD",
                "PIN secret file permissions are too broad.");
        }

        if (!pinStatus.Configured || !pinStatus.Exists || !pinStatus.Readable ||
            !pinStatus.HasContent || !pinStatus.Available)
        {
            var encryptedBlobNeedsReentry = pinStatus.IsEncryptedStore &&
                pinStatus.Exists && pinStatus.HasContent && !pinStatus.Available;
            var reasonCode = pinStatus.IsZeroized || encryptedBlobNeedsReentry
                ? "PIN_REQUIRED_REENTRY"
                : "PIN_SECRET_MISSING";
            var reason = pinStatus.IsZeroized
                ? "PIN zeroized — re-enter it in the token review panel."
                : encryptedBlobNeedsReentry && !pinStatus.IsPersistent
                    ? "PIN required — worker restarted with an ephemeral RSA key; re-enter it in the token review panel."
                    : encryptedBlobNeedsReentry
                        ? "PIN required — persisted PIN key/blob could not be opened; re-enter it in the token review panel."
                : "PIN secret provider is not configured or the secret file is inaccessible.";
            return Blocked(reasonCode, reason);
        }

        if (!tools.JsignAvailable)
        {
            return Blocked(
                "JSIGN_UNAVAILABLE",
                "Jsign signing tool is not available on the worker.");
        }

        if (!tools.VerificationAvailable)
        {
            return Blocked(
                "VERIFICATION_UNAVAILABLE",
                "Verification tool is not available on the worker.");
        }

        if (string.IsNullOrWhiteSpace(timestampUrl))
        {
            return Blocked(
                "TIMESTAMP_NOT_CONFIGURED",
                "Timestamp authority is not configured. Configure it in Token Configuration before signing.");
        }

        if (!timestampReachable)
        {
            return Blocked(
                "TIMESTAMP_UNAVAILABLE",
                "Timestamp authority is unreachable.");
        }

        if (lockedInstances.Count > 0)
        {
            return Blocked(
                "TOKEN_SOFT_LOCK_ADMIN_REVIEW",
                "One or more signing token key access instances are soft-locked.");
        }

        return new SigningReadinessStatus(
            SigningReadinessState.Ready,
            ReasonCode: null,
            Reason: null);
    }

    private static SigningReadinessStatus Blocked(string reasonCode, string reason)
        => new(SigningReadinessState.Blocked, reasonCode, reason);

    private static string? GetPinLifecycleReason(SecretFileLeaseStatus pinStatus)
    {
        if (!pinStatus.IsEncryptedStore)
            return null;

        if (pinStatus.IsZeroized)
            return "PIN zeroized — re-enter required.";

        if (pinStatus.Exists && pinStatus.HasContent && !pinStatus.Available)
        {
            return pinStatus.IsPersistent
                ? "PIN re-entry required — persisted key/blob is unavailable."
                : "PIN re-entry required after worker restart — key persistence is disabled.";
        }

        return pinStatus.Available
            ? pinStatus.IsPersistent
                ? "PIN stored (persist)."
                : "PIN stored for this worker session."
            : "PIN required — re-enter.";
    }


    private static bool TryInspectPkcs11ModuleFile(
        string path,
        out Pkcs11ModuleFailureCode failureCode,
        out string failureReason)
    {
        failureCode = Pkcs11ModuleFailureCode.UnknownLoadFailure;
        failureReason = GetModuleFailureReason(failureCode);

        if (Directory.Exists(path))
        {
            failureCode = Pkcs11ModuleFailureCode.InvalidBinary;
            failureReason = GetModuleFailureReason(failureCode);
            return false;
        }

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!OperatingSystem.IsLinux())
                return true;

            return TryValidateLinuxElf(stream, out failureCode, out failureReason);
        }
        catch (FileNotFoundException)
        {
            failureCode = Pkcs11ModuleFailureCode.FileNotFound;
        }
        catch (DirectoryNotFoundException)
        {
            failureCode = Pkcs11ModuleFailureCode.FileNotFound;
        }
        catch (UnauthorizedAccessException)
        {
            failureCode = Pkcs11ModuleFailureCode.PermissionDenied;
        }
        catch (IOException)
        {
            failureCode = File.Exists(path)
                ? Pkcs11ModuleFailureCode.UnknownLoadFailure
                : Pkcs11ModuleFailureCode.FileNotFound;
        }
        catch (ArgumentException)
        {
            failureCode = Pkcs11ModuleFailureCode.FileNotFound;
        }

        failureReason = GetModuleFailureReason(failureCode);
        return false;
    }

    private static bool TryValidateLinuxElf(
        FileStream stream,
        out Pkcs11ModuleFailureCode failureCode,
        out string failureReason)
    {
        Span<byte> header = stackalloc byte[20];
        var bytesRead = stream.Read(header);

        if (bytesRead < header.Length ||
            header[0] != 0x7f ||
            header[1] != (byte)'E' ||
            header[2] != (byte)'L' ||
            header[3] != (byte)'F')
        {
            failureCode = Pkcs11ModuleFailureCode.InvalidBinary;
            failureReason = GetModuleFailureReason(failureCode);
            return false;
        }

        var elfClass = header[4];
        var dataEncoding = header[5];
        if (elfClass is not (1 or 2) || dataEncoding is not (1 or 2))
        {
            failureCode = Pkcs11ModuleFailureCode.InvalidBinary;
            failureReason = GetModuleFailureReason(failureCode);
            return false;
        }

        var machine = dataEncoding == 1
            ? (ushort)(header[18] | (header[19] << 8))
            : (ushort)((header[18] << 8) | header[19]);
        if (!MatchesWorkerArchitecture(elfClass, machine))
        {
            failureCode = Pkcs11ModuleFailureCode.ArchitectureMismatch;
            failureReason = GetModuleFailureReason(failureCode);
            return false;
        }

        failureCode = Pkcs11ModuleFailureCode.UnknownLoadFailure;
        failureReason = string.Empty;
        return true;
    }

    private static bool MatchesWorkerArchitecture(byte elfClass, ushort machine)
    {
        return RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => elfClass == 2 && machine == 62,
            Architecture.X86 => elfClass == 1 && machine == 3,
            Architecture.Arm64 => elfClass == 2 && machine == 183,
            Architecture.Arm => elfClass == 1 && machine == 40,
            _ => true
        };
    }

    private static string GetModuleFailureReason(Pkcs11ModuleFailureCode failureCode)
    {
        return failureCode switch
        {
            Pkcs11ModuleFailureCode.FileNotFound
                => "Configured PKCS#11 module file was not found.",
            Pkcs11ModuleFailureCode.PermissionDenied
                => "Configured PKCS#11 module file cannot be read.",
            Pkcs11ModuleFailureCode.InvalidBinary
                => "Configured PKCS#11 module is not a valid native library.",
            Pkcs11ModuleFailureCode.ArchitectureMismatch
                => "PKCS#11 module architecture does not match worker architecture.",
            Pkcs11ModuleFailureCode.DependencyMissing
                => "A required PKCS#11 module dependency is unavailable.",
            Pkcs11ModuleFailureCode.MissingPkcs11EntryPoint
                => "Configured PKCS#11 module does not expose the required PKCS#11 entry point.",
            Pkcs11ModuleFailureCode.InitializationFailed
                => "PKCS#11 module initialization failed.",
            Pkcs11ModuleFailureCode.SlotQueryFailed
                => "PKCS#11 module slot information could not be queried.",
            _ => "PKCS#11 module could not be loaded."
        };
    }
}
