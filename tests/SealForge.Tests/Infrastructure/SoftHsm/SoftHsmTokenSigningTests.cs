using System.Collections.Generic;
using System.Diagnostics;

namespace SealForge.Tests.Infrastructure.SoftHsm;

/// <summary>
/// Integration tests for SoftHSM test token — verifies that the test token
/// created by setup.sh is usable for signing via PKCS#11.
/// </summary>
[Collection("SoftHsmColl")]
public sealed class SoftHsmTokenSigningTests : IAsyncLifetime
{
    private readonly SoftHsmTokenFixture _hsm = new();

    public async Task InitializeAsync()
    {
        await _hsm.InitializeAsync();
    }

    public async Task DisposeAsync()
    {
        await _hsm.DisposeAsync();
    }

    // ---- Token Accessibility -----------------------------------------------

    [SoftHsmFact]
    public void TokenIsInitialized()
    {
        Assert.True(File.Exists(_hsm.Softhsm2Conf), "softhsm2.conf must exist");
        Assert.False(string.IsNullOrEmpty(_hsm.TokenLabel));
        Assert.False(string.IsNullOrEmpty(_hsm.TokenPin));
        Assert.False(string.IsNullOrEmpty(_hsm.CertId));
    }

    [SoftHsmFact]
    public void TokenHasPrivateKey()
    {
        var result = RunPkcs11Tool(
            "--login", "--pin", _hsm.TokenPin,
            "--list-objects");

        Assert.Contains("Private Key Object", result);
        Assert.Contains("sealforge-test-key", result);
    }

    [SoftHsmFact]
    public void TokenHasCertificate()
    {
        var result = RunPkcs11Tool(
            "--login", "--pin", _hsm.TokenPin,
            "--list-objects");

        Assert.Contains("Certificate Object", result);
        Assert.Contains("sealforge-test-cert", result);
    }

    // ---- Signing -----------------------------------------------------------

    [SoftHsmFact]
    public void CanSignWithPkcs11()
    {
        // Create test data
        var testData = "sealforge-test-data-" + Guid.NewGuid().ToString("N");
        var dataFile = Path.GetTempFileName();
        var sigFile = Path.GetTempFileName();

        try
        {
            File.WriteAllText(dataFile, testData);

            // Sign
            RunPkcs11Tool(
                "--login", "--pin", _hsm.TokenPin,
                "--sign", "--mechanism", "SHA256-RSA-PKCS",
                "--id", _hsm.CertId,
                "--input", dataFile,
                "--output", sigFile);

            Assert.True(File.Exists(sigFile), "Signature file must exist");
            Assert.True(new FileInfo(sigFile).Length > 0, "Signature must not be empty");

            // Signature length for RSA-2048 is 256 bytes
            var sigLen = new FileInfo(sigFile).Length;
            Assert.Equal(256, sigLen);
        }
        finally
        {
            try { File.Delete(dataFile); } catch { }
            try { File.Delete(sigFile); } catch { }
        }
    }

    // ---- Jsign Integration (if available) ----------------------------------

    [JsignFact]
    public void CanSignAssemblyWithJsign()
    {
        // Jsign only signs formats it understands (PE, MSI, CAB, APK, JAR). A
        // plain text file is rejected, so sign a copy of a real .NET assembly.
        var unsignedAssembly = typeof(SoftHsmTokenSigningTests).Assembly.Location;
        var testFile = Path.Combine(Path.GetTempPath(), $"sealforge-jsign-test-{Guid.NewGuid():N}.dll");
        var configFile = Path.Combine(Path.GetTempPath(), $"sealforge-pkcs11-test-{Guid.NewGuid():N}.cfg");
        var pinFile = Path.Combine(Path.GetTempPath(), $"sealforge-pkcs11-pin-{Guid.NewGuid():N}.txt");
        try
        {
            File.Copy(unsignedAssembly, testFile, overwrite: true);
            var originalLength = new FileInfo(testFile).Length;
            File.WriteAllText(
                configFile,
                $"name = SealForge\nlibrary = {_hsm.Pkcs11ModulePath}\nslotListIndex = 0\n");
            File.WriteAllText(pinFile, _hsm.TokenPin);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(configFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                File.SetUnixFileMode(pinFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            // Jsign command using a SunPKCS11 configuration file and file-backed PIN.
            // Pass SOFTHSM2_CONF explicitly so jsign finds the correct token.
            var env = new Dictionary<string, string> { ["SOFTHSM2_CONF"] = _hsm.Softhsm2Conf };
            var (exitCode, stderr) = RunProcess("jsign", env,
                "--storetype", "PKCS11",
                "--keystore", configFile,
                "--alias", "sealforge-test-cert",
                "--storepass", $"file:{pinFile}",
                testFile);

            Assert.True(exitCode == 0, $"jsign failed (exit {exitCode}):\n{stderr}");
            Assert.True(
                new FileInfo(testFile).Length > originalLength,
                "jsign reported success but the Authenticode signature was not added");
        }
        finally
        {
            try { File.Delete(testFile); } catch { }
            try { File.Delete(configFile); } catch { }
            try { File.Delete(pinFile); } catch { }
        }
    }

    // ---- Helpers -----------------------------------------------------------

    private string RunPkcs11Tool(params string[] args)
    {
        var allArgs = new List<string>
        {
            "--module", _hsm.Pkcs11ModulePath
        };
        allArgs.AddRange(args);

        // Pass SOFTHSM2_CONF explicitly so pkcs11-tool finds the correct
        // token configuration even when other fixtures run in parallel.
        var env = new Dictionary<string, string> { ["SOFTHSM2_CONF"] = _hsm.Softhsm2Conf };
        return RunProcessAndCapture("pkcs11-tool", env, allArgs.ToArray());
    }

    private static string RunProcessAndCapture(string fileName, Dictionary<string, string>? env, params string[] args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        if (env != null)
            foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"Failed to start {fileName}");

        proc.WaitForExit(30_000);
        var stdout = proc.StandardOutput.ReadToEnd();
        var stderr = proc.StandardError.ReadToEnd();

        if (proc.ExitCode != 0)
            throw new InvalidOperationException(
                $"{fileName} failed (exit {proc.ExitCode}):\n{stderr}\n{stdout}");

        return stdout;
    }

    private static (int ExitCode, string StandardError) RunProcess(
        string fileName,
        Dictionary<string, string>? env,
        params string[] args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        if (env != null)
            foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;

        using var proc = Process.Start(psi);
        proc!.WaitForExit(30_000);
        return (proc.ExitCode, proc.StandardError.ReadToEnd());
    }
}

/// <summary>
/// Skips the test instead of silently passing when Jsign is not installed, so
/// a missing signer is visible in the run summary.
/// </summary>
public sealed class JsignFactAttribute : FactAttribute
{
    public JsignFactAttribute()
    {
        if (!IsJsignAvailable())
            Skip = "jsign is not installed; skipping the PKCS#11 signing integration test.";
    }

    private static bool IsJsignAvailable()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "jsign",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.ArgumentList.Add("--help");

            using var proc = Process.Start(psi);
            if (proc is null)
                return false;

            proc.WaitForExit(5_000);
            return proc.HasExited && proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}
