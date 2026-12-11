using System.Diagnostics;
using System.Text;

namespace SealForge.Worker.Jsign;

internal readonly record struct BoundedProcessResult(
    bool Success,
    string StandardOutput,
    string StandardError,
    bool OutputTruncated = false)
{
    public string CombinedOutput => string.IsNullOrWhiteSpace(StandardError)
        ? StandardOutput
        : $"{StandardError}\n{StandardOutput}";
}

/// <summary>
/// Runs a child process with a hard timeout. On timeout or cancellation the
/// whole process tree is killed, the pipes are closed, and every post-kill wait
/// is bounded so a grandchild holding a pipe cannot hang the worker.
/// </summary>
internal static class BoundedProcessRunner
{
    private static readonly TimeSpan KillWaitTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan PipeDrainTimeout = TimeSpan.FromSeconds(10);
    // A noisy child must not be able to exhaust worker memory before the
    // timeout or log sanitization runs. Extra output is drained and dropped.
    private const int MaxCapturedCharacters = 256 * 1024;
    private const string TruncationMarker = "\n[output truncated]";

    public static async Task<BoundedProcessResult> RunAsync(
        ProcessStartInfo startInfo,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(startInfo);
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout), "Process timeout must be positive.");

        using var process = new Process { StartInfo = startInfo };
        process.Start();

        // Drain both pipes while the process runs; a full pipe buffer would
        // deadlock a process that is only waited on.
        var standardOutputTask = ReadBoundedAsync(process.StandardOutput);
        var standardErrorTask = ReadBoundedAsync(process.StandardError);

        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout);

        try
        {
            await process.WaitForExitAsync(timeoutSource.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            await KillAndDrainAsync(process, standardOutputTask, standardErrorTask);
            throw new TimeoutException($"The child process exceeded its {timeout.TotalSeconds:0} second timeout.");
        }
        catch (OperationCanceledException)
        {
            await KillAndDrainAsync(process, standardOutputTask, standardErrorTask);
            throw;
        }

        var (standardOutput, outputTruncated) =
            await DrainBoundedAsync(process.StandardOutput, standardOutputTask);
        var (standardError, errorTruncated) =
            await DrainBoundedAsync(process.StandardError, standardErrorTask);

        return new BoundedProcessResult(
            process.ExitCode == 0,
            standardOutput,
            standardError,
            outputTruncated || errorTruncated);
    }

    private static async Task KillAndDrainAsync(
        Process process,
        Task<(string Text, bool Truncated)> standardOutputTask,
        Task<(string Text, bool Truncated)> standardErrorTask)
    {
        KillProcessTree(process);

        try
        {
            await process.WaitForExitAsync(CancellationToken.None).WaitAsync(KillWaitTimeout);
        }
        catch (TimeoutException)
        {
            CloseReader(process.StandardOutput);
            CloseReader(process.StandardError);
        }
        catch (InvalidOperationException)
        {
            // Already exited.
        }

        _ = await DrainBoundedAsync(process.StandardOutput, standardOutputTask);
        _ = await DrainBoundedAsync(process.StandardError, standardErrorTask);
    }

    internal static async Task<(string Text, bool Truncated)> ReadBoundedAsync(
        StreamReader reader,
        CancellationToken cancellationToken = default)
    {
        var buffer = new char[8192];
        var builder = new StringBuilder();
        var truncated = false;
        while (true)
        {
            var read = await reader.ReadAsync(buffer, cancellationToken);
            if (read == 0)
                break;
            if (builder.Length < MaxCapturedCharacters)
            {
                var take = Math.Min(read, MaxCapturedCharacters - builder.Length);
                builder.Append(buffer, 0, take);
                if (take < read)
                    truncated = true;
            }
            else
            {
                truncated = true;
            }
        }

        if (truncated)
            builder.Append(TruncationMarker);
        return (builder.ToString(), truncated);
    }

    private static async Task<(string Text, bool Truncated)> DrainBoundedAsync(
        StreamReader reader,
        Task<(string Text, bool Truncated)> readTask)
    {
        try
        {
            return await readTask.WaitAsync(PipeDrainTimeout);
        }
        catch (TimeoutException)
        {
            CloseReader(reader);
            return (string.Empty, true);
        }
        catch (ObjectDisposedException)
        {
            return (string.Empty, true);
        }
        catch (IOException)
        {
            return (string.Empty, true);
        }
    }

    private static void CloseReader(StreamReader reader)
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

    private static void KillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // The process exited between the check and the kill.
        }
        catch (NotSupportedException)
        {
            // Process tree kill is unavailable on this platform; the direct
            // process was already covered by the check above.
        }
    }
}
