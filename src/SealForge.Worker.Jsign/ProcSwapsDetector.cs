using SealForge.Application.Interfaces;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Reads /proc/swaps to determine whether the host has active swap.
/// The proc path is injectable so unit tests can supply a fake file.
/// Non-Linux platforms always return false (no /proc/swaps).
/// </summary>
public sealed class ProcSwapsDetector : ISwapDetector
{
    private readonly string _procSwapsPath;

    /// <summary>
    /// Creates a detector that reads the real /proc/swaps.
    /// </summary>
    public ProcSwapsDetector()
        : this("/proc/swaps")
    {
    }

    /// <summary>
    /// Creates a detector that reads from <paramref name="procSwapsPath"/>.
    /// Use this overload in tests to supply fake swap data.
    /// </summary>
    internal ProcSwapsDetector(string procSwapsPath)
    {
        _procSwapsPath = procSwapsPath ?? throw new ArgumentNullException(nameof(procSwapsPath));
    }

    /// <inheritdoc />
    public bool HasActiveSwap()
    {
        if (!OperatingSystem.IsLinux())
            return false;

        try
        {
            if (!File.Exists(_procSwapsPath))
                return false;

            var lines = File.ReadAllLines(_procSwapsPath);
            // /proc/swaps format:
            //   Filename   Type        Size    Used    Priority
            //   /dev/sda2  partition   2097148 0       -2
            //
            // Any line after the header with non-empty content means
            // at least one swap device is active.
            foreach (var line in lines.Skip(1))
            {
                if (!string.IsNullOrWhiteSpace(line))
                    return true;
            }

            return false;
        }
        catch (IOException)
        {
            // Cannot read /proc/swaps — treat as no swap (fail open for
            // observability; swap detection is advisory, not a security gate).
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}
