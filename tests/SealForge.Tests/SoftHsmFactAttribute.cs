using System.Runtime.InteropServices;
using SealForge.Tests.Infrastructure.SoftHsm;

namespace SealForge.Tests;

/// <summary>
/// A fact that runs only on Linux or macOS with SoftHSM2 installed. A missing
/// prerequisite produces an explicit SKIP naming what is missing instead of a
/// failure, so a host without SoftHSM is visibly untested rather than red.
/// CI installs softhsm2, so the native path is still exercised there.
/// </summary>
public sealed class SoftHsmFactAttribute : FactAttribute
{
    public SoftHsmFactAttribute()
    {
        if (!(RuntimeInformation.IsOSPlatform(OSPlatform.Linux) ||
              RuntimeInformation.IsOSPlatform(OSPlatform.OSX)))
        {
            Skip = "Test requires a Unix-like operating system (Linux or macOS).";
        }
        else if (!SoftHsmPkcs11TestToken.IsAvailable())
        {
            Skip = "SoftHSM2 is required (softhsm2-util and libsofthsm2.so).";
        }
    }
}
