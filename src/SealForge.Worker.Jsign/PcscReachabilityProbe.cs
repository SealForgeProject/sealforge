using System.Diagnostics;
using System.Globalization;
using System.Text;
using SealForge.Application.Dtos;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Reachability plus the number of PC/SC readers visible to the probe.
/// A null count means the child did not report one (old or failed probe).
/// </summary>
public sealed record PcscReachabilityResult(
    PcscDiagnosticStatus Status,
    int? ReaderCount);

/// <summary>
/// Performs the active PC/SC reachability check used by token diagnostics.
/// </summary>
public interface IPcscReachabilityProbe
{
    Task<PcscDiagnosticStatus> ProbeAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Optional extension for probes that need the scanner's resolved socket path.
/// The base interface remains compatible with existing test and host adapters.
/// </summary>
public interface IConfiguredPcscReachabilityProbe : IPcscReachabilityProbe
{
    Task<PcscDiagnosticStatus> ProbeAsync(
        string socketPath,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Optional extension for probes that can report the visible reader count
/// without changing the compatibility contract above.
/// </summary>
public interface IDetailedPcscReachabilityProbe : IConfiguredPcscReachabilityProbe
{
    Task<PcscReachabilityResult> ProbeDetailedAsync(
        string socketPath,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Runs the native PC/SC context probe in a short-lived child process.
/// Native PC/SC calls cannot be cancelled from managed code; the process boundary
/// is therefore the timeout and cancellation boundary for the long-lived worker.
/// </summary>
public sealed class LibPcscReachabilityProbe : IDetailedPcscReachabilityProbe
{
    public const string ChildArgument = "--pcsc-reachability-child";

    private const int MaxChildOutputCharacters = 64;
    private static readonly TimeSpan DefaultParentTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ProcessStopTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan ChildOutputDrainTimeout = TimeSpan.FromSeconds(1);
    private readonly TimeSpan _parentTimeout;

    public LibPcscReachabilityProbe()
        : this(DefaultParentTimeout)
    {
    }

    internal LibPcscReachabilityProbe(TimeSpan parentTimeout)
    {
        if (parentTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(parentTimeout));

        _parentTimeout = parentTimeout;
    }

    public async Task<PcscDiagnosticStatus> ProbeAsync(
        CancellationToken cancellationToken = default)
    {
        var socketPath = Environment.GetEnvironmentVariable("PCSCLITE_CSOCK_NAME");
        return await ProbeAsync(
            string.IsNullOrWhiteSpace(socketPath)
                ? "/run/pcscd/pcscd.comm"
                : socketPath,
            cancellationToken);
    }

    public async Task<PcscDiagnosticStatus> ProbeAsync(
        string socketPath,
        CancellationToken cancellationToken = default)
        => (await ProbeDetailedAsync(socketPath, cancellationToken)).Status;

    public async Task<PcscReachabilityResult> ProbeDetailedAsync(
        string socketPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(socketPath);
        cancellationToken.ThrowIfCancellationRequested();

        using var process = StartChildProcess(socketPath);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_parentTimeout);

        var stdoutTask = ReadBoundedOutputAsync(process.StandardOutput, timeout.Token);
        var stderrTask = DrainOutputAsync(process.StandardError, timeout.Token);

        try
        {
            await process.WaitForExitAsync(timeout.Token);
            var stdout = await stdoutTask.WaitAsync(ChildOutputDrainTimeout);
            await stderrTask.WaitAsync(ChildOutputDrainTimeout);

            if (process.ExitCode != 0)
                return new PcscReachabilityResult(PcscDiagnosticStatus.Unknown, ReaderCount: null);

            return ParseChildResult(stdout) ??
                new PcscReachabilityResult(PcscDiagnosticStatus.Unknown, ReaderCount: null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await StopProcessAsync(process);
            throw;
        }
        catch (OperationCanceledException)
        {
            await StopProcessAsync(process);
            return new PcscReachabilityResult(PcscDiagnosticStatus.ConnectionFailed, ReaderCount: null);
        }
        catch
        {
            await StopProcessAsync(process);
            return new PcscReachabilityResult(PcscDiagnosticStatus.Unknown, ReaderCount: null);
        }
        finally
        {
            await ObserveTaskAsync(stdoutTask);
            await ObserveTaskAsync(stderrTask);
        }
    }

    private static Process StartChildProcess(string socketPath)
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
        // libpcsclite reads the socket contract from this environment variable.
        // Setting it on the child avoids mutating the long-lived worker process.
        startInfo.Environment["PCSCLITE_CSOCK_NAME"] = socketPath;

        return Process.Start(startInfo)
            ?? throw new InvalidOperationException("Unable to start isolated PC/SC child process.");
    }

    internal static PcscReachabilityResult? ParseChildResult(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return null;

        var text = output.Trim();
        var separator = text.IndexOf(' ');
        var statusText = separator < 0 ? text : text[..separator];
        var status = statusText switch
        {
            nameof(PcscDiagnosticStatus.NotApplicable) => PcscDiagnosticStatus.NotApplicable,
            nameof(PcscDiagnosticStatus.NotConfigured) => PcscDiagnosticStatus.NotConfigured,
            nameof(PcscDiagnosticStatus.SocketMissing) => PcscDiagnosticStatus.SocketMissing,
            nameof(PcscDiagnosticStatus.ConnectionFailed) => PcscDiagnosticStatus.ConnectionFailed,
            nameof(PcscDiagnosticStatus.Reachable) => PcscDiagnosticStatus.Reachable,
            nameof(PcscDiagnosticStatus.Unknown) => PcscDiagnosticStatus.Unknown,
            _ => (PcscDiagnosticStatus?)null
        };
        if (status is null)
            return null;

        int? readerCount = null;
        if (separator >= 0)
        {
            const string readerPrefix = "readers=";
            var suffix = text[(separator + 1)..].Trim();
            if (suffix.StartsWith(readerPrefix, StringComparison.Ordinal) &&
                int.TryParse(
                    suffix[readerPrefix.Length..],
                    NumberStyles.Integer,
                    CultureInfo.InvariantCulture,
                    out var parsed) &&
                parsed >= 0)
            {
                readerCount = parsed;
            }
        }

        return new PcscReachabilityResult(status.Value, readerCount);
    }

    private static async Task<string?> ReadBoundedOutputAsync(
        StreamReader reader,
        CancellationToken cancellationToken)
    {
        var retained = new StringBuilder(capacity: MaxChildOutputCharacters);
        var buffer = new char[256];
        var exceededLimit = false;

        while (true)
        {
            var read = await reader.ReadAsync(buffer.AsMemory(), cancellationToken);
            if (read == 0)
                return exceededLimit ? null : retained.ToString();

            if (exceededLimit)
                continue;

            var remaining = MaxChildOutputCharacters - retained.Length;
            if (read > remaining)
            {
                retained.Append(buffer, 0, remaining);
                exceededLimit = true;
            }
            else
            {
                retained.Append(buffer, 0, read);
            }
        }
    }

    private static async Task DrainOutputAsync(
        StreamReader reader,
        CancellationToken cancellationToken)
    {
        var buffer = new char[256];
        while (await reader.ReadAsync(buffer.AsMemory(), cancellationToken) > 0)
        {
        }
    }

    private static async Task StopProcessAsync(Process process)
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

        try
        {
            await process.WaitForExitAsync().WaitAsync(ProcessStopTimeout);
        }
        catch
        {
            // The bounded parent path must not wait indefinitely for a dead child.
        }
    }

    private static async Task ObserveTaskAsync(Task task)
    {
        try
        {
            await task.WaitAsync(ChildOutputDrainTimeout);
        }
        catch
        {
            // The child has already been killed or the output was malformed.
        }
    }
}
