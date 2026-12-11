using System.Runtime.InteropServices;

namespace SealForge.Tests;

/// <summary>
/// A fact that runs only on Linux or macOS. Skipped automatically on Windows.
/// </summary>
public sealed class UnixFactAttribute : FactAttribute
{
    public UnixFactAttribute()
    {
        if (!(RuntimeInformation.IsOSPlatform(OSPlatform.Linux) ||
              RuntimeInformation.IsOSPlatform(OSPlatform.OSX)))
        {
            Skip = "Test requires a Unix-like operating system (Linux or macOS).";
        }
    }
}
