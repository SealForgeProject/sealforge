using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using SealForge.Application.Dtos;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Sanitized outcome of the isolated PKCS#11 status probe. Enums serialize as
/// strings; no raw exception text, module internals, or secrets are exposed.
/// </summary>
public sealed record Pkcs11StatusChildResponse(
    Pkcs11ModuleState ModuleState,
    Pkcs11ModuleFailureCode? FailureCode,
    string? ModuleReason,
    HardwareTokenState TokenState,
    string? TokenReason,
    string? Label,
    string? Serial,
    IReadOnlyList<string> CertificateThumbprints,
    ulong SlotId = 0);

/// <summary>
/// Physical identity stored in the enabled token registration. Only the
/// serial and manufacturer identify the token; a PKCS#11 slot id is a runtime
/// location and may change when readers or tokens are re-enumerated.
/// </summary>
public sealed record Pkcs11ExpectedTokenIdentity(
    string Serial,
    string Manufacturer);

/// <summary>
/// Runs one PKCS#11 status probe in a process that is isolated from the
/// worker. The parent waits on a bounded budget and kills the child on
/// timeout, so a hung native call can never block the worker's request
/// threads (hardware-token contention during signing, pcscd restarts, ...).
/// </summary>
public interface IPkcs11StatusChildProcess
{
    Task<Pkcs11StatusChildResponse> ProbeAsync(
        string modulePath,
        Pkcs11ExpectedTokenIdentity? expectedIdentity = null,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Production child-process runner used by the worker status endpoint.
/// </summary>
public sealed class IsolatedPkcs11StatusChildProcess : IPkcs11StatusChildProcess
{
    public const string ChildArgument = "--pkcs11-status-child";
    public const string ExpectedSerialArgument = "--expected-serial";
    public const string ExpectedManufacturerArgument = "--expected-manufacturer";
    private const string TrustedRootsEnvironmentVariable = "SEALFORGE_PKCS11_TRUSTED_ROOTS";
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ProbeDrainTimeout = TimeSpan.FromSeconds(2);
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();

    public async Task<Pkcs11StatusChildResponse> ProbeAsync(
        string modulePath,
        Pkcs11ExpectedTokenIdentity? expectedIdentity = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!File.Exists(modulePath))
        {
            return Failed(
                Pkcs11ModuleFailureCode.FileNotFound,
                "Configured PKCS#11 module file was not found.");
        }

        // Resolve in the parent, where the configured trusted roots are
        // available, and pass only the physical path to the child. A path that
        // appeared after the earlier status poll cannot be loaded raw.
        if (!Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                modulePath, out var resolvedModulePath, trimInput: false))
        {
            return Failed(
                Pkcs11ModuleFailureCode.UnknownLoadFailure,
                "Configured PKCS#11 module path is outside the trusted directories.");
        }

        using var process = StartChildProcess(resolvedModulePath, expectedIdentity);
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

            var response = JsonSerializer.Deserialize<Pkcs11StatusChildResponse>(stdout, JsonOptions);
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
            return Failed(
                Pkcs11ModuleFailureCode.UnknownLoadFailure,
                "PKCS#11 module status probe timed out.");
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

    private static Process StartChildProcess(
        string modulePath,
        Pkcs11ExpectedTokenIdentity? expectedIdentity)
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

        startInfo.Environment[TrustedRootsEnvironmentVariable] =
            string.Join(Path.PathSeparator, Pkcs11ModuleCatalog.EffectiveTrustedRoots);
        startInfo.ArgumentList.Add(ChildArgument);
        startInfo.ArgumentList.Add(modulePath);
        if (expectedIdentity is not null)
        {
            startInfo.ArgumentList.Add(ExpectedSerialArgument);
            startInfo.ArgumentList.Add(expectedIdentity.Serial);
            startInfo.ArgumentList.Add(ExpectedManufacturerArgument);
            startInfo.ArgumentList.Add(expectedIdentity.Manufacturer);
        }
        return Process.Start(startInfo)
            ?? throw new InvalidOperationException("Unable to start isolated PKCS#11 status child process.");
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

    private static Pkcs11StatusChildResponse Failed(
        Pkcs11ModuleFailureCode failureCode,
        string? message = null)
        => new(
            Pkcs11ModuleState.PresentButNotLoadable,
            failureCode,
            message ?? "PKCS#11 module could not be loaded.",
            HardwareTokenState.NotQueried,
            TokenReason: null,
            Label: null,
            Serial: null,
            CertificateThumbprints: Array.Empty<string>());

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }
}

internal enum Pkcs11TokenSelectionKind
{
    Matched,
    AmbiguousTokenPresent,
    DifferentTokenPresent,
    NoInitializedToken,
    TokenQueryFailed,
    NoTokenPresent
}

/// <summary>
/// Sanitized token metadata read from one present PKCS#11 slot.
/// </summary>
internal readonly record struct Pkcs11PresentToken(
    ulong SlotId,
    bool Initialized,
    string? Serial,
    string? Manufacturer);

internal readonly record struct Pkcs11TokenSelection(
    Pkcs11TokenSelectionKind Kind,
    int MatchedIndex = -1,
    ulong FoundSlotId = 0);

/// <summary>
/// Selects the registered token from the present tokens. The serial (ordinal)
/// and manufacturer (case-insensitive) identify the physical token; the slot
/// id is only its current runtime location and is deliberately not compared.
/// A mismatch never falls back to another token, and duplicate serials are
/// reported as ambiguous instead of being resolved by slot order.
/// </summary>
internal static class Pkcs11StatusTokenSelector
{
    public static Pkcs11TokenSelection Select(
        IReadOnlyList<Pkcs11PresentToken> presentTokens,
        int presentSlotCount,
        Pkcs11ExpectedTokenIdentity expected)
    {
        var matchedIndex = -1;
        ulong matchedSlotId = 0;

        for (var index = 0; index < presentTokens.Count; index++)
        {
            var token = presentTokens[index];
            if (!token.Initialized ||
                !string.Equals(token.Serial, expected.Serial, StringComparison.Ordinal) ||
                !string.Equals(
                    token.Manufacturer,
                    expected.Manufacturer,
                    StringComparison.OrdinalIgnoreCase))
                continue;

            if (matchedIndex >= 0)
            {
                return new Pkcs11TokenSelection(
                    Pkcs11TokenSelectionKind.AmbiguousTokenPresent,
                    FoundSlotId: token.SlotId);
            }

            matchedIndex = index;
            matchedSlotId = token.SlotId;
        }

        if (matchedIndex >= 0)
        {
            return new Pkcs11TokenSelection(
                Pkcs11TokenSelectionKind.Matched,
                MatchedIndex: matchedIndex,
                FoundSlotId: matchedSlotId);
        }

        if (presentTokens.Any(token => token.Initialized))
        {
            return new Pkcs11TokenSelection(
                Pkcs11TokenSelectionKind.DifferentTokenPresent);
        }

        // Slots exist but no token information could be read: absence of
        // evidence is not evidence of the registered token.
        if (presentTokens.Count == 0 && presentSlotCount > 0)
        {
            return new Pkcs11TokenSelection(
                Pkcs11TokenSelectionKind.TokenQueryFailed);
        }

        if (presentTokens.Count > 0)
        {
            return new Pkcs11TokenSelection(
                Pkcs11TokenSelectionKind.NoInitializedToken);
        }

        return new Pkcs11TokenSelection(
            Pkcs11TokenSelectionKind.NoTokenPresent);
    }
}

/// <summary>
/// Entry point for the hidden worker child mode. The parent starts one
/// process per status poll so native PKCS#11 global state and crashes cannot
/// affect the worker process or block its request threads.
/// </summary>
internal static class Pkcs11StatusChildRunner
{
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();

    public static int Run(IReadOnlyList<string> arguments)
    {
        if (arguments.Count == 0)
            return 2;

        var configuredRoots = Environment.GetEnvironmentVariable(
            "SEALFORGE_PKCS11_TRUSTED_ROOTS");
        if (!string.IsNullOrWhiteSpace(configuredRoots))
        {
            foreach (var root in configuredRoots.Split(
                         Path.PathSeparator,
                         StringSplitOptions.RemoveEmptyEntries))
                Pkcs11ModuleCatalog.AddTrustedRootForTests(root);
        }

        Pkcs11StatusChildResponse response;
        if (!TryParseExpectedIdentity(arguments, out var expectedIdentity, out var identityError))
        {
            // Malformed identity arguments must never fall back to the
            // first-token discovery path.
            response = Failed(Pkcs11ModuleFailureCode.UnknownLoadFailure, identityError);
        }
        else
        {
            response = Probe(arguments[0], expectedIdentity);
        }

        Console.WriteLine(JsonSerializer.Serialize(response, JsonOptions));
        return 0;
    }

    private static bool TryParseExpectedIdentity(
        IReadOnlyList<string> arguments,
        out Pkcs11ExpectedTokenIdentity? expectedIdentity,
        out string identityError)
    {
        expectedIdentity = null;
        identityError = "PKCS#11 token identity arguments are invalid.";

        string? serial = null;
        string? manufacturer = null;
        for (var index = 1; index < arguments.Count; index += 2)
        {
            if (index + 1 >= arguments.Count)
                return false;

            var value = arguments[index + 1];
            var key = arguments[index];
            if (string.Equals(key, IsolatedPkcs11StatusChildProcess.ExpectedSerialArgument, StringComparison.Ordinal) &&
                serial is null)
            {
                serial = value;
            }
            else if (string.Equals(key, IsolatedPkcs11StatusChildProcess.ExpectedManufacturerArgument, StringComparison.Ordinal) &&
                     manufacturer is null)
            {
                manufacturer = value;
            }
            else
            {
                return false;
            }
        }

        if (serial is null && manufacturer is null)
            return true;

        if (string.IsNullOrWhiteSpace(serial) ||
            string.IsNullOrWhiteSpace(manufacturer))
        {
            return false;
        }

        expectedIdentity = new Pkcs11ExpectedTokenIdentity(
            serial.Trim(),
            manufacturer.Trim());
        return true;
    }

    private static Pkcs11StatusChildResponse Probe(
        string modulePath,
        Pkcs11ExpectedTokenIdentity? expectedIdentity)
    {
        if (Directory.Exists(modulePath))
        {
            return Failed(
                Pkcs11ModuleFailureCode.InvalidBinary,
                "Configured PKCS#11 module path is a directory.");
        }

        if (!File.Exists(modulePath))
        {
            return Failed(
                Pkcs11ModuleFailureCode.FileNotFound,
                "Configured PKCS#11 module file was not found.");
        }

        if (!Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                modulePath, out var resolvedModulePath, trimInput: false))
        {
            return Failed(
                Pkcs11ModuleFailureCode.UnknownLoadFailure,
                "Configured PKCS#11 module path is outside the trusted directories.");
        }
        modulePath = resolvedModulePath;

        try
        {
            Pkcs11NativeLibraryResolver.EnsureRegistered();
            var factories = new Pkcs11InteropFactories();
            using var library = factories.Pkcs11LibraryFactory.LoadPkcs11Library(
                factories,
                modulePath,
                AppType.SingleThreaded);

            IReadOnlyList<ISlot> slots;
            try
            {
                slots = library.GetSlotList(SlotsType.WithTokenPresent);
            }
            catch (Exception)
            {
                return Failed(
                    Pkcs11ModuleFailureCode.SlotQueryFailed,
                    "PKCS#11 module slot information could not be queried.");
            }

            if (!slots.Any())
            {
                return new Pkcs11StatusChildResponse(
                    Pkcs11ModuleState.Loaded,
                    FailureCode: null,
                    ModuleReason: null,
                    HardwareTokenState.NoTokenPresent,
                    TokenReason: "No PKCS#11 token is present in the configured module.",
                    Label: null,
                    Serial: null,
                    CertificateThumbprints: Array.Empty<string>());
            }

            if (expectedIdentity is not null)
            {
                return ProbeExpectedToken(slots, expectedIdentity, factories);
            }

            ISlot? initializedSlot = null;
            ITokenInfo? initializedTokenInfo = null;
            var tokenInfoRead = false;

            foreach (var candidateSlot in slots)
            {
                try
                {
                    var candidateTokenInfo = candidateSlot.GetTokenInfo();
                    tokenInfoRead = true;

                    if (candidateTokenInfo.TokenFlags.TokenInitialized)
                    {
                        initializedSlot = candidateSlot;
                        initializedTokenInfo = candidateTokenInfo;
                        break;
                    }
                }
                catch (Exception)
                {
                    // Continue probing other present slots without exposing driver details.
                }
            }

            if (initializedSlot is null || initializedTokenInfo is null)
            {
                var tokenState = tokenInfoRead
                    ? HardwareTokenState.TokenUninitialized
                    : HardwareTokenState.TokenQueryFailed;
                var tokenReason = tokenInfoRead
                    ? "No initialized PKCS#11 token is present."
                    : "PKCS#11 token information could not be queried.";

                return new Pkcs11StatusChildResponse(
                    Pkcs11ModuleState.Loaded,
                    FailureCode: null,
                    ModuleReason: null,
                    tokenState,
                    tokenReason,
                    Label: null,
                    Serial: null,
                    CertificateThumbprints: Array.Empty<string>());
            }

            return new Pkcs11StatusChildResponse(
                Pkcs11ModuleState.Loaded,
                FailureCode: null,
                ModuleReason: null,
                HardwareTokenState.TokenPresent,
                TokenReason: null,
                Label: NullIfEmpty(initializedTokenInfo.Label),
                Serial: NullIfEmpty(initializedTokenInfo.SerialNumber),
                ReadCertificateThumbprints(initializedSlot, factories));
        }
        catch (Exception exception)
        {
            var failureCode = ClassifyLoadFailure(exception);
            return Failed(failureCode, GetFailureMessage(failureCode));
        }
    }

    private static Pkcs11StatusChildResponse ProbeExpectedToken(
        IReadOnlyList<ISlot> slots,
        Pkcs11ExpectedTokenIdentity expectedIdentity,
        Pkcs11InteropFactories factories)
    {
        var presentTokens = new List<Pkcs11PresentToken>(slots.Count);
        var slotsByIndex = new List<(ISlot Slot, ITokenInfo Info)>(slots.Count);

        foreach (var candidateSlot in slots)
        {
            try
            {
                var tokenInfo = candidateSlot.GetTokenInfo();
                slotsByIndex.Add((candidateSlot, tokenInfo));
                presentTokens.Add(new Pkcs11PresentToken(
                    candidateSlot.SlotId,
                    tokenInfo.TokenFlags.TokenInitialized,
                    NullIfEmpty(tokenInfo.SerialNumber),
                    NullIfEmpty(tokenInfo.ManufacturerId)));
            }
            catch (Exception)
            {
                // A slot whose token information cannot be read is not a
                // registration match; keep other slots for diagnostics.
            }
        }

        var selection = Pkcs11StatusTokenSelector.Select(
            presentTokens,
            slots.Count,
            expectedIdentity);

        if (selection.Kind == Pkcs11TokenSelectionKind.Matched)
        {
            var (matchedSlot, matchedTokenInfo) = slotsByIndex[selection.MatchedIndex];
            // Certificate inventory is read only from the matched token.
            return new Pkcs11StatusChildResponse(
                Pkcs11ModuleState.Loaded,
                FailureCode: null,
                ModuleReason: null,
                HardwareTokenState.TokenPresent,
                TokenReason: null,
                Label: NullIfEmpty(matchedTokenInfo.Label),
                Serial: NullIfEmpty(matchedTokenInfo.SerialNumber),
                ReadCertificateThumbprints(matchedSlot, factories),
                matchedSlot.SlotId);
        }

        return selection.Kind switch
        {
            Pkcs11TokenSelectionKind.AmbiguousTokenPresent => NoTokenPresent(
                "Multiple PKCS#11 tokens report the registered serial and manufacturer. Remove the duplicate token."),
            Pkcs11TokenSelectionKind.DifferentTokenPresent => NoTokenPresent(
                "A different PKCS#11 token is attached and the registered token is not present. Attach only the registered token."),
            Pkcs11TokenSelectionKind.NoInitializedToken => NoTokenPresent(
                "No initialized PKCS#11 token is present."),
            Pkcs11TokenSelectionKind.TokenQueryFailed => new Pkcs11StatusChildResponse(
                Pkcs11ModuleState.Loaded,
                FailureCode: null,
                ModuleReason: null,
                HardwareTokenState.TokenQueryFailed,
                TokenReason: "PKCS#11 token information could not be queried.",
                Label: null,
                Serial: null,
                CertificateThumbprints: Array.Empty<string>()),
            _ => NoTokenPresent("No PKCS#11 token is present in the configured module.")
        };
    }

    private static Pkcs11StatusChildResponse NoTokenPresent(string reason)
        => new(
            Pkcs11ModuleState.Loaded,
            FailureCode: null,
            ModuleReason: null,
            HardwareTokenState.NoTokenPresent,
            TokenReason: reason,
            Label: null,
            Serial: null,
            CertificateThumbprints: Array.Empty<string>());

    private static List<string> ReadCertificateThumbprints(
        ISlot slot,
        Pkcs11InteropFactories factories)
    {
        var certificateThumbprints = new List<string>();
        try
        {
            using var session = slot.OpenSession(SessionType.ReadOnly);
            var certificateObjects = FindCertificateObjects(session, factories);

            foreach (var objectHandle in certificateObjects)
            {
                try
                {
                    var attributes = session.GetAttributeValue(
                        objectHandle,
                        new List<CKA> { CKA.CKA_VALUE });
                    var value = attributes.FirstOrDefault()?.GetValueAsByteArray();
                    if (value is not { Length: > 0 })
                        continue;

                    var thumbprint = Convert.ToHexString(SHA1.HashData(value));
                    if (!certificateThumbprints.Contains(thumbprint, StringComparer.OrdinalIgnoreCase))
                        certificateThumbprints.Add(thumbprint);
                }
                catch (Pkcs11Exception)
                {
                    // A token may expose a certificate object without a readable value.
                }
                catch (CryptographicException)
                {
                    // Keep the rest of the token status available when certificate parsing is unsupported.
                }
            }
        }
        catch (Exception)
        {
            // Token metadata remains useful when a module hides certificate values.
        }

        return certificateThumbprints;
    }

    private static List<IObjectHandle> FindCertificateObjects(
        Net.Pkcs11Interop.HighLevelAPI.ISession session,
        Pkcs11InteropFactories factories)
    {
        var certificateClass = new List<IObjectAttribute>
        {
            factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE)
        };

        try
        {
            return session.FindAllObjects(new List<IObjectAttribute>
            {
                factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE),
                factories.ObjectAttributeFactory.Create(CKA.CKA_CERTIFICATE_TYPE, CKC.CKC_X_509)
            });
        }
        catch (Pkcs11Exception)
        {
            // Some older modules reject CKA_CERTIFICATE_TYPE in a search template.
            return session.FindAllObjects(certificateClass);
        }
    }

    private static Pkcs11StatusChildResponse Failed(
        Pkcs11ModuleFailureCode failureCode,
        string message)
        => new(
            Pkcs11ModuleState.PresentButNotLoadable,
            failureCode,
            message,
            HardwareTokenState.NotQueried,
            TokenReason: null,
            Label: null,
            Serial: null,
            CertificateThumbprints: Array.Empty<string>());

    private static Pkcs11ModuleFailureCode ClassifyLoadFailure(Exception exception)
    {
        if (exception is EntryPointNotFoundException ||
            ExceptionChainContains(exception, "C_GetFunctionList"))
        {
            return Pkcs11ModuleFailureCode.MissingPkcs11EntryPoint;
        }

        if (exception is BadImageFormatException ||
            ExceptionChainContains(exception, "invalid ELF") ||
            ExceptionChainContains(exception, "invalid native library"))
        {
            return Pkcs11ModuleFailureCode.InvalidBinary;
        }

        if (ExceptionChainContains(exception, "wrong ELF class") ||
            ExceptionChainContains(exception, "ELFCLASS"))
        {
            return Pkcs11ModuleFailureCode.ArchitectureMismatch;
        }

        if (exception is UnauthorizedAccessException ||
            ExceptionChainContains(exception, "permission denied"))
        {
            return Pkcs11ModuleFailureCode.PermissionDenied;
        }

        if ((exception is UnmanagedException &&
             string.Equals(exception.Message, "Unable to load library", StringComparison.OrdinalIgnoreCase)) ||
            exception is DllNotFoundException ||
            ExceptionChainContains(exception, "cannot open shared object file") ||
            ExceptionChainContains(exception, "no such file or directory"))
        {
            return Pkcs11ModuleFailureCode.DependencyMissing;
        }

        if (exception is Pkcs11Exception)
            return Pkcs11ModuleFailureCode.InitializationFailed;

        return Pkcs11ModuleFailureCode.UnknownLoadFailure;
    }

    private static bool ExceptionChainContains(Exception exception, string value)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current.Message.Contains(value, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static string GetFailureMessage(Pkcs11ModuleFailureCode failureCode)
        => failureCode switch
        {
            Pkcs11ModuleFailureCode.FileNotFound
                => "Configured PKCS#11 module file was not found.",
            Pkcs11ModuleFailureCode.InvalidBinary
                => "Configured PKCS#11 module is not a valid native library.",
            Pkcs11ModuleFailureCode.ArchitectureMismatch
                => "PKCS#11 module architecture does not match worker architecture.",
            Pkcs11ModuleFailureCode.PermissionDenied
                => "Permission to load the PKCS#11 module was denied.",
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

    private static string? NullIfEmpty(string? value)
    {
        var trimmed = value?.Trim();
        return string.IsNullOrWhiteSpace(trimmed) ? null : trimmed;
    }

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }
}
