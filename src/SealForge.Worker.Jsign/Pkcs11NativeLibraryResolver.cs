using System.Reflection;
using System.Runtime.InteropServices;
using Net.Pkcs11Interop.HighLevelAPI;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Registers the Linux libdl resolver required by Pkcs11Interop in slim images.
/// </summary>
internal static class Pkcs11NativeLibraryResolver
{
    private static readonly Lazy<bool> Registration = new(Register);

    public static void EnsureRegistered()
    {
        _ = Registration.Value;
    }

    private static bool Register()
    {
        try
        {
            NativeLibrary.SetDllImportResolver(
                typeof(Pkcs11InteropFactories).Assembly,
                Resolve);
        }
        catch (InvalidOperationException)
        {
            // Another component registered a resolver for the same assembly first.
        }

        return true;
    }

    private static IntPtr Resolve(
        string libraryName,
        Assembly assembly,
        DllImportSearchPath? searchPath)
    {
        if (OperatingSystem.IsLinux() &&
            string.Equals(libraryName, "libdl", StringComparison.Ordinal) &&
            NativeLibrary.TryLoad("libdl.so.2", out var handle))
        {
            return handle;
        }

        return IntPtr.Zero;
    }
}
