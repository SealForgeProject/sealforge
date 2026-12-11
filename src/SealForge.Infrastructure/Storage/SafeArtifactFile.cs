using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SealForge.Infrastructure.Storage;

/// <summary>
/// Linux path traversal guard for artifact storage. Each directory component is
/// opened relative to its parent with O_NOFOLLOW, so a swapped parent symlink
/// cannot redirect a read, create or delete outside the storage root.
/// </summary>
internal static class SafeArtifactFile
{
    private const int O_RDONLY = 0;
    private const int O_WRONLY = 1;
    private const int O_CREAT = 0x40;
    private const int O_EXCL = 0x80;
    private const int O_CLOEXEC = 0x80000;
    // aarch64 uses the arm64 fcntl ABI; x86_64 follows asm-generic.
    private static readonly int O_NOFOLLOW =
        RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 0x8000 : 0x20000;
    private static readonly int O_DIRECTORY =
        RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 0x4000 : 0x10000;
    private const uint OwnerReadWrite = 0x180; // 0600
    private const int ENOENT = 2;
    private const int ELOOP = 40;
    private const int ENOTDIR = 20;

    internal static bool IsSupported => OperatingSystem.IsLinux();

    public static FileStream OpenRead(string root, string relativePath)
    {
        if (!IsSupported)
            return new FileStream(
                Path.Combine(root, relativePath),
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read);

        var (parent, name, _) = OpenParent(root, relativePath);
        try
        {
            var fd = openat(parent.DangerousGetHandle().ToInt32(), name,
                O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
            if (fd < 0)
                throw CreateException("open artifact", root, relativePath);
            return new FileStream(new SafeFileHandle((IntPtr)fd, ownsHandle: true),
                FileAccess.Read, bufferSize: 81920, isAsync: false);
        }
        finally
        {
            parent.Dispose();
        }
    }

    internal static (SafeFileHandle Parent, string Name) OpenParentHandle(
        string root,
        string relativePath)
    {
        if (!IsSupported)
            throw new PlatformNotSupportedException("Directory handles require Linux.");
        var (parent, name, _) = OpenParent(root, relativePath);
        return (parent, name);
    }

    internal static FileStream CreateNew(SafeFileHandle parent, string name)
    {
        var fd = openat(
            parent.DangerousGetHandle().ToInt32(),
            name,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            OwnerReadWrite);
        if (fd < 0)
            throw new IOException("Could not create the artifact temporary file.");
        return new FileStream(
            new SafeFileHandle((IntPtr)fd, ownsHandle: true),
            FileAccess.Write,
            bufferSize: 81920,
            isAsync: false);
    }

    internal static void RenameAt(
        SafeFileHandle parent,
        string fromName,
        string toName)
    {
        var fd = parent.DangerousGetHandle().ToInt32();
        if (renameat(fd, fromName, fd, toName) != 0)
            throw new IOException("Could not publish the artifact output.");
    }

    internal static void SyncAt(SafeFileHandle parent)
    {
        if (fsync(parent.DangerousGetHandle().ToInt32()) != 0)
            throw new IOException("Could not synchronize the artifact output directory.");
    }

    internal static void UnlinkAt(SafeFileHandle parent, string name)
    {
        var fd = parent.DangerousGetHandle().ToInt32();
        if (unlinkat(fd, name, 0) != 0 &&
            Marshal.GetLastPInvokeError() != ENOENT)
            throw new IOException("Could not remove the artifact temporary file.");
    }

    public static FileStream CreateNew(string root, string relativePath)
    {
        if (!IsSupported)
            return new FileStream(
                Path.Combine(root, relativePath),
                FileMode.CreateNew,
                FileAccess.Write);

        var (parent, name, _) = OpenParent(root, relativePath);
        try
        {
            var fd = openat(parent.DangerousGetHandle().ToInt32(), name,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, OwnerReadWrite);
            if (fd < 0)
                throw CreateException("create artifact", root, relativePath);
            return new FileStream(new SafeFileHandle((IntPtr)fd, ownsHandle: true),
                FileAccess.Write, bufferSize: 81920, isAsync: false);
        }
        finally
        {
            parent.Dispose();
        }
    }

    public static void Delete(string root, string relativePath)
    {
        if (!IsSupported)
        {
            File.Delete(Path.Combine(root, relativePath));
            return;
        }

        var (parent, name, _) = OpenParent(root, relativePath);
        try
        {
            if (unlinkat(parent.DangerousGetHandle().ToInt32(), name, 0) != 0 &&
                Marshal.GetLastPInvokeError() != ENOENT)
                throw CreateException("delete artifact", root, relativePath);
        }
        finally
        {
            parent.Dispose();
        }
    }

    private static (SafeFileHandle Parent, string Name, string FullPath) OpenParent(
        string root,
        string relativePath)
    {
        var segments = relativePath.Replace('\\', '/')
            .Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0 ||
            segments.Any(segment => segment is "." or ".."))
            throw new InvalidOperationException(
                $"Artifact reference is not a safe relative path: {relativePath}");

        var rootFullPath = Path.GetFullPath(root);
        var rootFd = open(rootFullPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0);
        if (rootFd < 0)
            throw CreateException("open artifact root", root, relativePath);

        var current = new SafeFileHandle((IntPtr)rootFd, ownsHandle: true);
        try
        {
            for (var index = 0; index < segments.Length - 1; index++)
            {
                var nextFd = openat(
                    current.DangerousGetHandle().ToInt32(),
                    segments[index],
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                    0);
                if (nextFd < 0)
                    throw CreateException("open artifact directory", root, relativePath);
                current.Dispose();
                current = new SafeFileHandle((IntPtr)nextFd, ownsHandle: true);
            }

            var remaining = current;
            current = null!;
            return (remaining, segments[^1],
                Path.Combine(rootFullPath, Path.Combine(segments)));
        }
        finally
        {
            current?.Dispose();
        }
    }

    private static Exception CreateException(string action, string root, string relativePath)
    {
        var error = Marshal.GetLastPInvokeError();
        if (error is ELOOP or ENOTDIR)
            return new InvalidOperationException(
                $"Artifact reference resolves through a symbolic link: {relativePath}");
        return new IOException(
            $"Could not {action} under the artifact storage root: {relativePath}",
            new Win32Exception(error));
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int open(string pathname, int flags, uint mode);

    [DllImport("libc", SetLastError = true)]
    private static extern int openat(int dirfd, string pathname, int flags, uint mode);

    [DllImport("libc", SetLastError = true)]
    private static extern int unlinkat(int dirfd, string pathname, int flags);

    [DllImport("libc", SetLastError = true)]
    private static extern int renameat(int olddirfd, string oldpath, int newdirfd, string newpath);

    [DllImport("libc", SetLastError = true)]
    private static extern int fsync(int fd);
}
