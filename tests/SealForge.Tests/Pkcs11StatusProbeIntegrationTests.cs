using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using SealForge.Application.Dtos;
using SealForge.Pkcs11Probe;

namespace SealForge.Tests;

/// <summary>
/// Exercises the worker status contract through the real PKCS#11 loader in a
/// child process. Each child receives its own SOFTHSM2_CONF value so parallel
/// test processes never mutate process-wide SoftHSM state.
/// </summary>
public sealed class Pkcs11StatusProbeIntegrationTests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    [SoftHsmFact]
    public async Task StatusProbe_WithValidConfigAndEmptyTokenStore_ReportsLoadedUninitializedAndBlocked()
    {
        await using var workspace = await ProbeWorkspace.CreateAsync();
        var status = await RunStatusProbeAsync(
            workspace,
            workspace.SoftHsmModulePath,
            PhysicalModuleDirectory(workspace.SoftHsmModulePath));

        Assert.Equal(HardwareTokenStatus.NotDetected, status.Status);
        Assert.Equal(Pkcs11ModuleState.Loaded, status.Pkcs11Module?.State);
        Assert.Null(status.Pkcs11Module?.FailureCode);
        Assert.Equal(HardwareTokenState.TokenUninitialized, status.Token?.State);
        Assert.Equal(SigningReadinessState.Blocked, status.SigningReadiness?.State);
        Assert.Equal("TOKEN_NOT_DETECTED", status.SigningReadiness?.ReasonCode);
        Assert.False(status.TokenDetected);
    }

    [SoftHsmFact]
    public async Task StatusProbe_WithInitializedSoftHsmToken_ReportsLoadedPresentAndCertificateMetadata()
    {
        await using var workspace = await ProbeWorkspace.CreateAsync();
        await workspace.InitializeSoftHsmTokenAsync();

        var status = await RunStatusProbeAsync(
            workspace,
            workspace.SoftHsmModulePath,
            PhysicalModuleDirectory(workspace.SoftHsmModulePath));

        Assert.Equal(HardwareTokenStatus.Detected, status.Status);
        Assert.Equal(Pkcs11ModuleState.Loaded, status.Pkcs11Module?.State);
        Assert.Null(status.Pkcs11Module?.FailureCode);
        Assert.Equal(HardwareTokenState.TokenPresent, status.Token?.State);
        Assert.Equal(workspace.TokenLabel, status.Token?.Label);
        Assert.False(string.IsNullOrWhiteSpace(status.Token?.SerialNumber));
        // The full certificate inventory is reported; no global certificate is
        // selected or matched any more (choice belongs to the signing target),
        // and token identity comes only from PostgreSQL registration.
        Assert.Contains(workspace.CertificateThumbprint, status.TokenCertificateThumbprints);
        Assert.Null(status.RegisteredTokenId);
        Assert.Equal(SigningReadinessState.Blocked, status.SigningReadiness?.State);
        Assert.NotEqual("TOKEN_NOT_DETECTED", status.SigningReadiness?.ReasonCode);
    }

    [UnixFact]
    public async Task StatusProbe_WithReadableNonElf_ReportsInvalidBinary()
    {
        await using var workspace = await ProbeWorkspace.CreateAsync();
        var modulePath = Path.Combine(workspace.Root, "readable-not-elf.so");
        await File.WriteAllTextAsync(modulePath, "not an ELF shared library\n");

        var status = await RunStatusProbeAsync(workspace, modulePath);

        AssertLoadFailure(status, Pkcs11ModuleFailureCode.InvalidBinary);
    }

    [UnixFact]
    public async Task StatusProbe_WithElfWithoutGetFunctionList_ReportsMissingEntryPoint()
    {
        await using var workspace = await ProbeWorkspace.CreateAsync();
        var modulePath = await CompileSharedLibraryAsync(
            workspace.Root,
            "missing-get-function-list",
            "int sealforge_fixture_marker(void) { return 0; }\n");

        var status = await RunStatusProbeAsync(workspace, modulePath);

        AssertLoadFailure(status, Pkcs11ModuleFailureCode.MissingPkcs11EntryPoint);
    }

    [UnixFact]
    public async Task StatusProbe_WithModuleReturningCInitializeFailure_ReportsInitializationFailed()
    {
        await using var workspace = await ProbeWorkspace.CreateAsync();
        var modulePath = await CompileSharedLibraryAsync(
            workspace.Root,
            "c-initialize-failure",
            BuildCInitializeFailureModuleSource());

        var status = await RunStatusProbeAsync(workspace, modulePath);

        AssertLoadFailure(status, Pkcs11ModuleFailureCode.InitializationFailed);
    }

    [UnixFact]
    public async Task StatusProbe_WithHungNativeModule_ReportsTimeoutAndBlocksSigningReadiness()
    {
        await using var workspace = await ProbeWorkspace.CreateAsync();
        var modulePath = await CompileSharedLibraryAsync(
            workspace.Root,
            "hung-module",
            """
            #include <unistd.h>
            __attribute__((constructor)) static void hang(void) {
                sleep(20);
            }
            """);

        var status = await RunStatusProbeAsync(workspace, modulePath);

        AssertLoadFailure(status, Pkcs11ModuleFailureCode.UnknownLoadFailure);
        Assert.Equal("PKCS#11 module status probe timed out.", status.Pkcs11Module?.Reason);
    }

    [UnixFact]
    public async Task StatusProbe_WithMissingNativeDependency_ReportsDependencyMissing()
    {
        await using var workspace = await ProbeWorkspace.CreateAsync();
        var dependencyPath = await CompileSharedLibraryAsync(
            workspace.Root,
            "missing-dependency",
            "int sealforge_missing_dependency(void) { return 7; }\n");
        var modulePath = await CompileSharedLibraryAsync(
            workspace.Root,
            "module-with-missing-dependency",
            "extern int sealforge_missing_dependency(void);\n"
                + "int sealforge_fixture_marker(void) { return sealforge_missing_dependency(); }\n",
            "-Wl,--no-as-needed",
            dependencyPath,
            "-Wl,-rpath,$ORIGIN");
        File.Delete(dependencyPath);

        var status = await RunStatusProbeAsync(workspace, modulePath);

        AssertLoadFailure(status, Pkcs11ModuleFailureCode.DependencyMissing);
    }

    [UnixFact]
    public async Task StatusProbe_WithMismatchedElfMachine_ReportsArchitectureMismatch()
    {
        if (!OperatingSystem.IsLinux())
            return;

        await using var workspace = await ProbeWorkspace.CreateAsync();
        var modulePath = Path.Combine(workspace.Root, "wrong-machine.so");
        await File.WriteAllBytesAsync(modulePath, CreateMismatchedElfHeader());

        var status = await RunStatusProbeAsync(workspace, modulePath);

        AssertLoadFailure(status, Pkcs11ModuleFailureCode.ArchitectureMismatch);
    }

    private static void AssertLoadFailure(
        HardwareTokenStatusResponse status,
        Pkcs11ModuleFailureCode expectedFailureCode)
    {
        Assert.Equal(HardwareTokenStatus.Unavailable, status.Status);
        Assert.Equal(Pkcs11ModuleState.PresentButNotLoadable, status.Pkcs11Module?.State);
        Assert.Equal(expectedFailureCode, status.Pkcs11Module?.FailureCode);
        Assert.Equal(HardwareTokenState.NotQueried, status.Token?.State);
        Assert.Equal(SigningReadinessState.Blocked, status.SigningReadiness?.State);
        Assert.Equal("PKCS11_MODULE_MISSING_UNLOADABLE", status.SigningReadiness?.ReasonCode);
    }

    private static string? PhysicalModuleDirectory(string modulePath)
    {
        try
        {
            var target = new FileInfo(modulePath).ResolveLinkTarget(returnFinalTarget: true);
            return Path.GetDirectoryName(target?.FullName ?? Path.GetFullPath(modulePath));
        }
        catch (IOException)
        {
            return Path.GetDirectoryName(Path.GetFullPath(modulePath));
        }
    }

    private static async Task<HardwareTokenStatusResponse> RunStatusProbeAsync(
        ProbeWorkspace workspace,
        string modulePath,
        string? trustedRoot = null)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "dotnet",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add(typeof(Pkcs11ProbeMarker).Assembly.Location);
        startInfo.ArgumentList.Add("--trusted-root");
        startInfo.ArgumentList.Add(workspace.Root);
        if (!string.IsNullOrWhiteSpace(trustedRoot) &&
            !string.Equals(trustedRoot, workspace.Root, StringComparison.Ordinal))
        {
            startInfo.ArgumentList.Add("--trusted-root");
            startInfo.ArgumentList.Add(trustedRoot);
        }
        startInfo.ArgumentList.Add("--status");
        startInfo.ArgumentList.Add(modulePath);
        startInfo.ArgumentList.Add(workspace.PinValue ?? string.Empty);
        startInfo.Environment["SOFTHSM2_CONF"] = workspace.ConfigurationPath;

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Unable to start SealForge.Pkcs11Probe.");
        var standardOutputTask = process.StandardOutput.ReadToEndAsync();
        var standardErrorTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var standardOutput = await standardOutputTask;
        var standardError = await standardErrorTask;

        Assert.True(
            process.ExitCode == 0,
            $"PKCS#11 status probe failed (exit {process.ExitCode}): {standardOutput}{standardError}");

        var status = JsonSerializer.Deserialize<HardwareTokenStatusResponse>(
            standardOutput,
            JsonOptions);
        Assert.NotNull(status);
        return status!;
    }

    private static async Task<string> CompileSharedLibraryAsync(
        string root,
        string name,
        string source,
        params string[] additionalArguments)
    {
        var sourcePath = Path.Combine(root, $"{name}.c");
        var outputPath = Path.Combine(root, $"{name}.so");
        await File.WriteAllTextAsync(sourcePath, source);

        var arguments = new List<string> { "-shared", "-fPIC", sourcePath };
        arguments.AddRange(additionalArguments);
        arguments.Add("-o");
        arguments.Add(outputPath);

        var result = await RunProcessAsync("cc", arguments);
        Assert.True(
            result.ExitCode == 0,
            $"cc failed while building {name}: {result.StandardOutput}{result.StandardError}");
        Assert.True(File.Exists(outputPath), $"cc did not produce {outputPath}");
        return outputPath;
    }

    private static byte[] CreateMismatchedElfHeader()
    {
        var architecture = RuntimeInformation.ProcessArchitecture;
        var is32Bit = architecture is Architecture.X86 or Architecture.Arm;
        var wrongMachine = architecture switch
        {
            Architecture.X64 => (ushort)183,
            Architecture.Arm64 => (ushort)62,
            Architecture.X86 => (ushort)40,
            Architecture.Arm => (ushort)62,
            _ => (ushort)62
        };

        var header = new byte[20];
        header[0] = 0x7f;
        header[1] = (byte)'E';
        header[2] = (byte)'L';
        header[3] = (byte)'F';
        header[4] = is32Bit ? (byte)1 : (byte)2;
        header[5] = 1;
        header[18] = (byte)(wrongMachine & 0xff);
        header[19] = (byte)(wrongMachine >> 8);
        return header;
    }

    private static string BuildCInitializeFailureModuleSource()
    {
        var functionPointers = Enumerable.Repeat("(CK_FUNCTION_PTR)unsupported", 68).ToArray();
        functionPointers[0] = "(CK_FUNCTION_PTR)c_initialize_failure";
        functionPointers[3] = "(CK_FUNCTION_PTR)C_GetFunctionList";
        var initializer = string.Join(",\n        ", functionPointers);

        return string.Join(
            Environment.NewLine,
            new[]
            {
                "#include <stdint.h>",
                "",
                "typedef uint32_t CK_RV;",
                "typedef struct CK_VERSION {",
                "    uint8_t major;",
                "    uint8_t minor;",
                "} CK_VERSION;",
                "typedef CK_RV (*CK_FUNCTION_PTR)(void);",
                "typedef struct CK_FUNCTION_LIST {",
                "    CK_VERSION version;",
                "    CK_FUNCTION_PTR functions[68];",
                "} CK_FUNCTION_LIST;",
                "",
                "static CK_RV unsupported(void) {",
                "    return 0x00000054u;",
                "}",
                "",
                "static CK_RV c_initialize_failure(void *args) {",
                "    (void)args;",
                "    return 0x00000005u;",
                "}",
                "",
                "CK_RV C_GetFunctionList(CK_FUNCTION_LIST **list);",
                "",
                "static CK_FUNCTION_LIST function_list = {",
                "    { 2, 40 },",
                "    {",
                "        " + initializer,
                "    }",
                "};",
                "",
                "CK_RV C_GetFunctionList(CK_FUNCTION_LIST **list) {",
                "    if (list == 0) {",
                "        return 0x00000007u;",
                "    }",
                "    *list = &function_list;",
                "    return 0;",
                "}",
                ""
            });
    }

    private static async Task<ProcessResult> RunProcessAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);
        if (environment is not null)
        {
            foreach (var pair in environment)
                startInfo.Environment[pair.Key] = pair.Value;
        }

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"Unable to start {fileName}.");
        var standardOutputTask = process.StandardOutput.ReadToEndAsync();
        var standardErrorTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        return new ProcessResult(
            await standardOutputTask,
            await standardErrorTask,
            process.ExitCode);
    }

    private sealed record ProcessResult(
        string StandardOutput,
        string StandardError,
        int ExitCode);

    private sealed class ProbeWorkspace : IAsyncDisposable
    {
        private ProbeWorkspace(string root)
        {
            Root = root;
            TokenDirectory = Path.Combine(root, "tokens");
            ConfigurationPath = Path.Combine(TokenDirectory, "softhsm2.conf");
        }

        public string Root { get; }
        public string TokenDirectory { get; }
        public string ConfigurationPath { get; private set; }
        public string? PinValue { get; private set; }
        public string? CertificateThumbprint { get; private set; }
        public string TokenLabel { get; private set; } = string.Empty;
        public string SoftHsmModulePath => ResolveSoftHsmModulePath();

        public static async Task<ProbeWorkspace> CreateAsync()
        {
            var workspace = new ProbeWorkspace(
                Path.Combine(Path.GetTempPath(), $"sealforge-pkcs11-status-{Guid.NewGuid():N}"));
            Directory.CreateDirectory(workspace.TokenDirectory);
            await File.WriteAllTextAsync(
                workspace.ConfigurationPath,
                $"directories.tokendir = {workspace.TokenDirectory}{Environment.NewLine}"
                    + $"objectstore.backend = file{Environment.NewLine}"
                    + $"log.level = ERROR{Environment.NewLine}");
            return workspace;
        }

        public async Task InitializeSoftHsmTokenAsync()
        {
            var setupScript = FindSetupScript();
            var result = await RunProcessAsync(
                "bash",
                new[] { setupScript, TokenDirectory });
            Assert.True(
                result.ExitCode == 0,
                $"SoftHSM setup failed: {result.StandardOutput}{result.StandardError}");

            var values = ParseEnvironmentOutput(result.StandardOutput);
            ConfigurationPath = values["SOFTHSM2_CONF"];
            TokenLabel = values["TOKEN_LABEL"];
            var tokenPin = values["TOKEN_PIN"];
            var certificateId = values["CERT_ID"];

            PinValue = tokenPin;

            var certificatePath = Path.Combine(Root, "certificate.der");
            var certificateResult = await RunProcessAsync(
                "pkcs11-tool",
                new[]
                {
                    "--module", SoftHsmModulePath,
                    "--login", "--pin", tokenPin,
                    "--read-object", "--type", "cert",
                    "--id", certificateId,
                    "--output-file", certificatePath
                },
                new Dictionary<string, string>
                {
                    ["SOFTHSM2_CONF"] = ConfigurationPath
                });
            Assert.True(
                certificateResult.ExitCode == 0,
                $"SoftHSM certificate read failed: {certificateResult.StandardOutput}{certificateResult.StandardError}");

            var certificateBytes = await File.ReadAllBytesAsync(certificatePath);
            CertificateThumbprint = Convert.ToHexString(SHA1.HashData(certificateBytes));
        }

        public ValueTask DisposeAsync()
        {
            try
            {
                if (Directory.Exists(Root))
                    Directory.Delete(Root, recursive: true);
            }
            catch
            {
                // Best-effort cleanup after native-library probes.
            }

            return ValueTask.CompletedTask;
        }

        private static Dictionary<string, string> ParseEnvironmentOutput(string output)
        {
            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var separator = line.IndexOf('=');
                if (separator <= 0)
                    continue;
                values[line[..separator].Trim()] = line[(separator + 1)..].Trim();
            }

            foreach (var key in new[] { "SOFTHSM2_CONF", "TOKEN_LABEL", "TOKEN_PIN", "CERT_ID" })
            {
                if (!values.ContainsKey(key))
                    throw new InvalidOperationException($"SoftHSM setup did not output {key}.");
            }

            return values;
        }

        private static string ResolveSoftHsmModulePath()
        {
            var candidates = new[]
            {
                "/usr/lib/softhsm/libsofthsm2.so",
                "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
                "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so"
            };
            return candidates.FirstOrDefault(File.Exists)
                ?? throw new FileNotFoundException("SoftHSM module was not found.");
        }

        private static string FindSetupScript()
        {
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory is not null)
            {
                var candidate = Path.Combine(
                    directory.FullName,
                    "tests",
                    "SealForge.Tests",
                    "Infrastructure",
                    "SoftHsm",
                    "setup.sh");
                if (File.Exists(candidate))
                    return candidate;
                directory = directory.Parent;
            }

            throw new FileNotFoundException(
                "Cannot locate tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh.");
        }
    }
}
