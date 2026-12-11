using System.Runtime.InteropServices;

namespace SealForge.Infrastructure.Ldap;

/// <summary>
/// Linux libldap workaround for .NET's LDAP client. Without
/// LDAP_OPT_RESTART, a handled signal can interrupt the wait for a search
/// response and surface as LDAP result 81 (serverDown) even though the server
/// is healthy. The option must be set on libldap's global defaults before the
/// first LdapConnection is created.
/// </summary>
internal static class LdapLinuxInterop
{
    private const int LdapOptRestart = 0x09;
    private static readonly object Gate = new();
    private static bool _restartEnabled;

    public static void EnableRestartOnInterrupt()
    {
        if (!OperatingSystem.IsLinux() || _restartEnabled)
            return;

        lock (Gate)
        {
            if (_restartEnabled)
                return;

            foreach (var libraryName in new[]
                     {
                         "libldap.so.2",
                         "libldap-2.6.so.0",
                         "libldap-2.5.so.0",
                         "libldap-2.4.so.2"
                     })
            {
                if (!NativeLibrary.TryLoad(libraryName, out var handle) ||
                    !NativeLibrary.TryGetExport(handle, "ldap_set_option", out var export))
                {
                    continue;
                }

                try
                {
                    var setOption = Marshal.GetDelegateForFunctionPointer<LdapSetOption>(export);
                    // LDAP_OPT_ON is any non-null pointer to libldap.
                    setOption(IntPtr.Zero, LdapOptRestart, new IntPtr(1));
                }
                catch (Exception)
                {
                    // Keep the default behavior rather than failing LDAP entirely.
                }

                break;
            }

            // Do not retry a failed library load on every LDAP request.
            _restartEnabled = true;
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int LdapSetOption(IntPtr ld, int option, IntPtr value);
}
