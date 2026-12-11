using System.Runtime.InteropServices;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Enumerates the bundled OpenSC layouts and the read-only vendor module mount
/// for Admin module selection. Candidate discovery never loads a library; only
/// explicitly selected paths are passed to the isolated scanner.
/// </summary>
public static class Pkcs11ModuleCatalog
{
    // Fixed in-container target of the read-only PKCS11_DIR mount.
    public const string VendorModuleDirectory = "/usr/lib/pkcs11";

    /// <summary>Bundled OpenSC module layouts supported by the worker image.</summary>
    private static readonly List<string> ExtraTrustedRoots = new();

    /// <summary>
    /// Test-only seam for synthetic temporary module trees. Production never
    /// calls this; the default allowlist remains the fixed vendor mount plus
    /// the bundled OpenSC layouts.
    /// </summary>
    internal static void AddTrustedRootForTests(string root)
    {
        if (!string.IsNullOrWhiteSpace(root))
            ExtraTrustedRoots.Add(Path.GetFullPath(root));
    }

    internal static IReadOnlyList<string> EffectiveTrustedRoots =>
        [VendorModuleDirectory, .. ExtraTrustedRoots.Distinct(StringComparer.Ordinal)];

    public static readonly IReadOnlyList<string> BundledModuleCandidates =
    [
        "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
        "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so",
        "/usr/lib/opensc-pkcs11.so",
        "/usr/local/lib/opensc-pkcs11.so",
        "/usr/lib64/opensc-pkcs11.so"
    ];

    /// <summary>
    /// Host-architecture OpenSC path used when no bundled module exists. The
    /// release images target linux/amd64 and linux/arm64 only.
    /// </summary>
    public static string DefaultModulePath => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.Arm64 => "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so",
        _ => "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"
    };

    public static IReadOnlyList<string> DiscoverBundledCandidates(IEnumerable<string>? candidates = null)
        => (candidates ?? BundledModuleCandidates)
            .Where(File.Exists)
            .Select(Path.GetFullPath)
            .Distinct(StringComparer.Ordinal)
            .ToArray();

    /// <summary>
    /// A configured module may only be loaded from the fixed read-only vendor
    /// mount or one of the bundled OpenSC layouts. This prevents a config or DB
    /// value from turning the worker into an arbitrary native-library loader.
    /// </summary>
    public static bool IsTrustedModulePath(
        string path,
        IReadOnlyList<string>? allowedRoots = null,
        bool trimInput = true)
    {
        if (TryResolveTrustedModulePath(path, out _, allowedRoots, trimInput))
            return true;

        // The catalogue also accepts a not-yet-present path under a trusted
        // root for preflight/status. Anything that exists but could not be
        // resolved (including a symlinked parent) stays rejected.
        if (string.IsNullOrWhiteSpace(path))
            return false;
        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(trimInput ? path.Trim() : path);
        }
        catch (Exception)
        {
            return false;
        }

        if (File.Exists(fullPath) || Directory.Exists(fullPath))
            return false;

        return IsUnderTrustedRoot(fullPath, allowedRoots) ||
            BundledModuleCandidates
                .Select(Path.GetFullPath)
                .Contains(fullPath, StringComparer.Ordinal);
    }

    /// <summary>
    /// Resolves every component of the module path before checking the trusted
    /// roots. The returned physical path is the only path callers may load:
    /// checking the original path and loading it later would leave a symlinked
    /// parent directory available for a swap.
    /// </summary>
    public static bool TryResolveTrustedModulePath(
        string path,
        out string resolvedPath,
        IReadOnlyList<string>? allowedRoots = null,
        bool trimInput = true)
    {
        resolvedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(path))
            return false;

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(trimInput ? path.Trim() : path);
        }
        catch (Exception)
        {
            return false;
        }

        if (!File.Exists(fullPath) || !TryResolvePhysicalPath(fullPath, out var physicalPath))
            return false;

        if (IsUnderTrustedRoot(physicalPath, allowedRoots))
        {
            resolvedPath = physicalPath;
            return true;
        }

        foreach (var candidate in BundledModuleCandidates)
        {
            if (!TryResolvePhysicalPath(Path.GetFullPath(candidate), out var candidatePath))
                continue;
            if (physicalPath.Equals(candidatePath, StringComparison.Ordinal))
            {
                resolvedPath = physicalPath;
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns the physical, trusted path for a module that must already exist.
    /// Loading code must use this overload; a missing path can be replaced by a
    /// symlink after the check and must never reach Jsign.
    /// </summary>
    public static string ResolveExistingTrustedModulePath(
        string path,
        IReadOnlyList<string>? allowedRoots = null,
        bool trimInput = true)
    {
        if (!TryResolveTrustedModulePath(path, out var resolvedPath, allowedRoots, trimInput))
            throw new InvalidOperationException(
                "The PKCS#11 module path is unavailable or outside the trusted directories.");
        return resolvedPath;
    }

    /// <summary>
    /// Status-only resolver. A missing path under a trusted root remains visible
    /// to the UI, but must not be used to load a module.
    /// </summary>
    public static string ResolveTrustedModulePath(
        string path,
        IReadOnlyList<string>? allowedRoots = null,
        bool trimInput = true)
    {
        if (TryResolveTrustedModulePath(path, out var resolvedPath, allowedRoots, trimInput))
            return resolvedPath;
        if (IsTrustedModulePath(path, allowedRoots, trimInput))
            return Path.GetFullPath(trimInput ? path.Trim() : path);
        throw new InvalidOperationException(
            "The PKCS#11 module path is unavailable or outside the trusted directories.");
    }

    private static bool IsUnderTrustedRoot(
        string physicalPath,
        IReadOnlyList<string>? allowedRoots)
    {
        var effectiveRoots = allowedRoots ?? [VendorModuleDirectory, .. ExtraTrustedRoots];
        foreach (var root in effectiveRoots)
        {
            var rootPath = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
            if (rootPath.Length == 0)
                continue;
            if (physicalPath.Equals(rootPath, StringComparison.Ordinal) ||
                physicalPath.StartsWith(rootPath + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                return true;
        }

        return false;
    }

    private static bool TryResolvePhysicalPath(string fullPath, out string resolvedPath)
    {
        resolvedPath = string.Empty;
        var root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root))
            return false;

        var current = root;
        foreach (var segment in fullPath[root.Length..].Split(
                     [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
                     StringSplitOptions.RemoveEmptyEntries))
        {
            var next = Path.Combine(current, segment);
            FileSystemInfo info = Directory.Exists(next)
                ? new DirectoryInfo(next)
                : new FileInfo(next);
            if (!info.Exists)
                return false;

            try
            {
                var target = info.ResolveLinkTarget(returnFinalTarget: true);
                if (target is not null)
                    next = Path.GetFullPath(target.FullName);
            }
            catch (IOException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }

            current = next;
        }

        resolvedPath = Path.GetFullPath(current);
        return true;
    }

    public static IReadOnlyList<string> DiscoverCandidates(string? directory = null)
    {
        var root = string.IsNullOrWhiteSpace(directory) ? VendorModuleDirectory : directory;
        if (!Directory.Exists(root))
            return Array.Empty<string>();

        try
        {
            return Directory.EnumerateFiles(root, "*.so", SearchOption.TopDirectoryOnly)
                .Where(File.Exists)
                .Select(Path.GetFullPath)
                .Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal)
                .ToArray();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return Array.Empty<string>();
        }
    }
}
