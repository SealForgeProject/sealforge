namespace SealForge.Application.Interfaces;

/// <summary>
/// Detects whether the host has active swap devices that could
/// page out process memory (including PIN plaintext) to disk.
/// Linux-only; other platforms report no swap silently.
/// </summary>
public interface ISwapDetector
{
    /// <summary>
    /// Returns true when one or more swap devices/files are active on the host.
    /// </summary>
    bool HasActiveSwap();
}
