using System.Diagnostics;

namespace SealForge.Tests.Infrastructure.SoftHsm;

/// <summary>
/// SoftHSM test token fixture — initializes a SoftHSM token with a self-signed
/// certificate, suitable for Jsign PKCS#11 signing tests.
///
/// Usage (xUnit IAsyncLifetime):
/// <code>
/// public class MySigningTests : IAsyncLifetime
/// {
///     private readonly SoftHsmTokenFixture _hsm = new();
///
///     public Task InitializeAsync() => _hsm.InitializeAsync();
///     public Task DisposeAsync() => _hsm.DisposeAsync();
///
///     [Fact]
///     public void CanSign()
///     {
///         // _hsm.Softhsm2Conf, _hsm.TokenPin, _hsm.CertId ...
///     }
/// }
/// </code>
/// </summary>
public sealed class SoftHsmTokenFixture : IAsyncDisposable
{
    private readonly string _tokenDir;

    public SoftHsmTokenFixture()
    {
        // Place tokens under the test project's output / test run directory
        _tokenDir = Path.Combine(Path.GetTempPath(), $"sealforge-softhsm-{Guid.NewGuid():N}");
    }

    /// <summary>Path to softhsm2.conf, set after InitializeAsync.</summary>
    public string Softhsm2Conf { get; private set; } = string.Empty;

    /// <summary>Token label, set after InitializeAsync.</summary>
    public string TokenLabel { get; private set; } = string.Empty;

    /// <summary>User PIN, set after InitializeAsync.</summary>
    public string TokenPin { get; private set; } = string.Empty;

    /// <summary>Certificate / key ID on the token, set after InitializeAsync.</summary>
    public string CertId { get; private set; } = string.Empty;

    /// <summary>
    /// PKCS#11 module path for the SoftHSM library.
    /// </summary>
    public string Pkcs11ModulePath { get; private set; } = "/usr/lib/softhsm/libsofthsm2.so";

    /// <summary>
    /// Run setup.sh to create the token, generate keys, and import the certificate.
    /// Idempotent — safe to call multiple times (second call is a no-op).
    /// </summary>
    public async Task InitializeAsync()
    {
        var setupScript = FindSetupScript();
        Directory.CreateDirectory(_tokenDir);

        var psi = new ProcessStartInfo
        {
            FileName = "bash",
            ArgumentList = { setupScript, Path.Combine(_tokenDir, "tokens") },
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to start setup.sh");

        // Read stdout (env var exports) and stderr (diagnostics)
        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        var stdout = await stdoutTask;

        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"setup.sh failed (exit {proc.ExitCode}):\n{stderr}\n{stdout}");
        }

        // Parse KEY=VALUE lines from stdout
        foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = line.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
                continue;

            var eq = trimmed.IndexOf('=');
            if (eq <= 0) continue;

            var key = trimmed[..eq];
            var value = trimmed[(eq + 1)..];

            switch (key)
            {
                case "SOFTHSM2_CONF":
                    Softhsm2Conf = value;
                    // Do NOT set SOFTHSM2_CONF process-wide — it races with
                    // other SoftHSM fixtures in parallel xUnit collections.
                    // Callers must pass SOFTHSM2_CONF via ProcessStartInfo.Environment.
                    break;
                case "TOKEN_LABEL":
                    TokenLabel = value;
                    break;
                case "TOKEN_PIN":
                    TokenPin = value;
                    break;
                case "CERT_ID":
                    CertId = value;
                    break;
            }
        }

        if (string.IsNullOrEmpty(Softhsm2Conf))
            throw new InvalidOperationException("setup.sh did not output SOFTHSM2_CONF");
    }

    /// <summary>
    /// Clean up the token directory.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        // Do NOT clear SOFTHSM2_CONF here — it is no longer set process-wide.
        // Each subprocess receives its own via ProcessStartInfo.Environment.

        // Clean up temp directory
        if (Directory.Exists(_tokenDir))
        {
            try
            {
                Directory.Delete(_tokenDir, recursive: true);
            }
            catch
            {
                // Best-effort cleanup; test infra may still hold file locks
            }
        }

        await Task.CompletedTask;
    }

    /// <summary>
    /// Locate setup.sh relative to the test assembly.
    /// </summary>
    private static string FindSetupScript()
    {
        // Start from the test assembly location and walk up to find
        // tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh
        var assemblyDir = AppContext.BaseDirectory;

        var candidate = Path.GetFullPath(
            Path.Combine(assemblyDir, "..", "..", "..", "Infrastructure", "SoftHsm", "setup.sh"));

        if (File.Exists(candidate))
            return candidate;

        // Fallback: search from assembly dir upwards
        var dir = new DirectoryInfo(assemblyDir);
        while (dir != null)
        {
            var probe = Path.Combine(dir.FullName, "Infrastructure", "SoftHsm", "setup.sh");
            if (File.Exists(probe))
                return probe;
            dir = dir.Parent;
        }

        throw new FileNotFoundException(
            "Cannot locate setup.sh. Ensure tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh exists.");
    }
}
