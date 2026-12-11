using System.Runtime.InteropServices;
using SealForge.Application.Dtos;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Executes the native PC/SC probe inside the short-lived probe child.
/// </summary>
internal static class PcscReachabilityChildProcess
{
    private const uint ScardScopeSystem = 2;
    private const int ScardSuccess = 0;
    private const int ScardEInsufficientBuffer = unchecked((int)0x80100008);
    private const int ScardENoReadersAvailable = unchecked((int)0x8010002E);
    private static readonly TimeSpan NativeProbeTimeout = TimeSpan.FromSeconds(2);

    private readonly record struct PcscProbeResult(
        PcscDiagnosticStatus Status,
        int ReaderCount);

    public static int Run(string? socketPath = null)
    {
        if (!string.IsNullOrWhiteSpace(socketPath))
            Environment.SetEnvironmentVariable("PCSCLITE_CSOCK_NAME", socketPath);

        var result = ProbeWithProcessLocalTimeout();
        Console.Out.Write($"{StatusName(result.Status)} readers={result.ReaderCount}");
        return 0;
    }

    private static string StatusName(PcscDiagnosticStatus status) => status switch
    {
        PcscDiagnosticStatus.NotApplicable => nameof(PcscDiagnosticStatus.NotApplicable),
        PcscDiagnosticStatus.NotConfigured => nameof(PcscDiagnosticStatus.NotConfigured),
        PcscDiagnosticStatus.SocketMissing => nameof(PcscDiagnosticStatus.SocketMissing),
        PcscDiagnosticStatus.ConnectionFailed => nameof(PcscDiagnosticStatus.ConnectionFailed),
        PcscDiagnosticStatus.Reachable => nameof(PcscDiagnosticStatus.Reachable),
        _ => nameof(PcscDiagnosticStatus.Unknown)
    };

    private static PcscProbeResult ProbeWithProcessLocalTimeout()
    {
        var result = new PcscProbeResult(PcscDiagnosticStatus.Unknown, ReaderCount: -1);
        var nativeProbe = new Thread(() => result = EstablishContext())
        {
            IsBackground = true,
            Name = "sealforge-pcsc-native-probe"
        };
        nativeProbe.Start();

        // The native call has no cancellation parameter. If it does not return,
        // this background thread is abandoned and the child exits, which is the
        // hard termination boundary for the unmanaged operation.
        return nativeProbe.Join(NativeProbeTimeout)
            ? result
            : new PcscProbeResult(PcscDiagnosticStatus.ConnectionFailed, ReaderCount: -1);
    }

    private static PcscProbeResult EstablishContext()
    {
        try
        {
            var result = SCardEstablishContext(
                ScardScopeSystem,
                IntPtr.Zero,
                IntPtr.Zero,
                out var context);

            if (result != 0 || context == IntPtr.Zero)
                return new PcscProbeResult(PcscDiagnosticStatus.ConnectionFailed, ReaderCount: -1);

            try
            {
                return new PcscProbeResult(
                    PcscDiagnosticStatus.Reachable,
                    CountReaders(context));
            }
            finally
            {
                _ = SCardReleaseContext(context);
            }
        }
        catch (DllNotFoundException)
        {
            return new PcscProbeResult(PcscDiagnosticStatus.Unknown, ReaderCount: -1);
        }
        catch (EntryPointNotFoundException)
        {
            return new PcscProbeResult(PcscDiagnosticStatus.Unknown, ReaderCount: -1);
        }
        catch (BadImageFormatException)
        {
            return new PcscProbeResult(PcscDiagnosticStatus.Unknown, ReaderCount: -1);
        }
        catch
        {
            return new PcscProbeResult(PcscDiagnosticStatus.ConnectionFailed, ReaderCount: -1);
        }
    }

    private static int CountReaders(IntPtr context)
    {
        try
        {
            uint length = 0;
            var result = SCardListReaders(
                context,
                IntPtr.Zero,
                IntPtr.Zero,
                ref length);

            if (result == ScardENoReadersAvailable)
                return 0;
            if (result != ScardSuccess && result != ScardEInsufficientBuffer)
                return -1;
            if (length == 0)
                return 0;
            if (length > int.MaxValue)
                return -1;

            var buffer = Marshal.AllocHGlobal((int)length);
            try
            {
                var actualLength = length;
                result = SCardListReaders(
                    context,
                    IntPtr.Zero,
                    buffer,
                    ref actualLength);

                if (result == ScardENoReadersAvailable)
                    return 0;
                if (result != ScardSuccess || actualLength > length)
                    return -1;
                if (actualLength == 0)
                    return 0;

                var names = new byte[actualLength];
                Marshal.Copy(buffer, names, 0, (int)actualLength);

                // The native reader list is a multi-string: NUL-terminated
                // names followed by an empty name. Count non-empty names.
                var count = 0;
                var start = 0;
                for (var index = 0; index < names.Length; index++)
                {
                    if (names[index] != 0)
                        continue;
                    if (index == start)
                        break;
                    count++;
                    start = index + 1;
                }

                return count;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        catch
        {
            // Reader visibility is diagnostic; reachability remains reported.
            return -1;
        }
    }

    [DllImport(
        "libpcsclite.so.1",
        EntryPoint = "SCardEstablishContext",
        CallingConvention = CallingConvention.Cdecl,
        ExactSpelling = true)]
    private static extern int SCardEstablishContext(
        uint scope,
        IntPtr reserved1,
        IntPtr reserved2,
        out IntPtr context);

    [DllImport(
        "libpcsclite.so.1",
        EntryPoint = "SCardReleaseContext",
        CallingConvention = CallingConvention.Cdecl,
        ExactSpelling = true)]
    private static extern int SCardReleaseContext(IntPtr context);

    [DllImport(
        "libpcsclite.so.1",
        EntryPoint = "SCardListReaders",
        CallingConvention = CallingConvention.Cdecl,
        ExactSpelling = true)]
    private static extern int SCardListReaders(
        IntPtr context,
        IntPtr groups,
        IntPtr readers,
        ref uint readersLength);
}
