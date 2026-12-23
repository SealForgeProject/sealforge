using System.IO.Compression;
using System.Reflection.PortableExecutable;
using System.Text;
using SealForge.Domain.Enums;

namespace SealForge.Application.Services;

/// <summary>
/// Failure classifications returned by <see cref="NupkgInnerSigningPreflight"/>.
/// They are mapped to <see cref="SigningErrorCode"/> values by the worker.
/// </summary>
public enum NupkgInnerSigningError
{
    None,
    NotApplicable,
    PackageAlreadySigned,
    NoMatchingFiles,
    AlreadySigned,
    NoUnsignedFiles,
    UnsafeEntryPath,
    DuplicateEntryPath,
    LimitExceeded,
    InsufficientDisk,
    MissingEntry,
    InvalidPortableExecutable,
    InvalidArchive
}

/// <summary>
/// Pilot limits for inner-package signing. They guard the worker against zip
/// bombs and pathological packages; raise them only with measurements.
/// </summary>
public sealed record NupkgInnerSigningLimits(
    int MaxEntries,
    int MaxTargets,
    long MaxEntryBytes,
    long MaxTotalBytes)
{
    public static NupkgInnerSigningLimits Default { get; } = new(
        MaxEntries: 50_000,
        MaxTargets: 64,
        MaxEntryBytes: 512L * 1024 * 1024,
        MaxTotalBytes: 1024L * 1024 * 1024);
}

/// <summary>
/// Result of inspecting a package for inner-file signing. <see cref="Entry"/>
/// is a package-relative ZIP entry name, never a worker filesystem path.
/// </summary>
public sealed record NupkgInnerSigningPreflightResult(
    bool Success,
    NupkgInnerSigningError Error,
    string? Entry,
    string? Message,
    IReadOnlyList<string> SelectedEntries,
    IReadOnlyList<string> PreservedEntries)
{
    internal static NupkgInnerSigningPreflightResult Ok(
        IReadOnlyList<string> selected,
        IReadOnlyList<string> preserved) =>
        new(true, NupkgInnerSigningError.None, null, null, selected, preserved);

    internal static NupkgInnerSigningPreflightResult NotApplicable() =>
        new(true, NupkgInnerSigningError.NotApplicable, null, null, [], []);

    internal static NupkgInnerSigningPreflightResult Fail(
        NupkgInnerSigningError error,
        string? entry,
        string message,
        IReadOnlyList<string>? preserved = null) =>
        new(false, error, entry, message, [], preserved ?? []);
}

/// <summary>UI classification of one package-internal .exe/.dll candidate.</summary>
public enum NupkgInnerCandidateStatus
{
    Signable,
    AlreadySigned,
    InvalidPe,
    TooLarge
}

public sealed record NupkgInnerCandidate(
    string EntryName,
    ArtifactType ArtifactType,
    long Length,
    NupkgInnerCandidateStatus Status);

/// <summary>
/// Inspection result for the package picker. It never signs or extracts files.
/// </summary>
public sealed record NupkgInnerInspectionResult(
    bool Success,
    NupkgInnerSigningError Error,
    string? Entry,
    string? Message,
    IReadOnlyList<NupkgInnerCandidate> Candidates);

/// <summary>
/// Reads a NuGet package and decides, without touching the token, which inner
/// files a job would sign and whether that is allowed at all.
///
/// Fail-closed rules:
/// - Only .exe and .dll inside a package can be selected.
/// - A package that already carries an author signature is refused; the NuGet
///   format allows exactly one primary signature.
/// - Exact selected files that already carry an Authenticode signature are
///   refused. Extension selection preserves them untouched. The worker never
///   appends, replaces or silently skips a signature on an exact selection.
/// - Unsafe or case-insensitively duplicated entry paths are refused, because
///   the repack step must reproduce exactly one file per path.
/// </summary>
public sealed class NupkgInnerSigningPreflight
{
    private const string SignatureEntry = ".signature.p7s";
    private const ArtifactType SupportedInnerTypes = ArtifactType.Exe | ArtifactType.Dll;

    // PE headers and the certificate-table directory live at the front of the
    // image; reading this prefix is enough to classify a file without keeping
    // the whole (up to 512 MiB) payload in memory.
    private const int PortableExecutablePrefixBytes = 4 * 1024 * 1024;

    public Task<NupkgInnerSigningPreflightResult> InspectAsync(
        string packagePath,
        ArtifactType innerTypes,
        NupkgInnerSigningLimits? limits = null,
        CancellationToken cancellationToken = default) =>
        InspectCoreAsync(packagePath, innerTypes, exactEntries: null, limits, cancellationToken);

    public Task<NupkgInnerSigningPreflightResult> InspectEntriesAsync(
        string packagePath,
        IReadOnlyList<string> exactEntries,
        NupkgInnerSigningLimits? limits = null,
        CancellationToken cancellationToken = default) =>
        InspectCoreAsync(packagePath, 0, exactEntries, limits, cancellationToken);

    private async Task<NupkgInnerSigningPreflightResult> InspectCoreAsync(
        string packagePath,
        ArtifactType innerTypes,
        IReadOnlyList<string>? exactEntries,
        NupkgInnerSigningLimits? limits,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);
        limits ??= NupkgInnerSigningLimits.Default;

        if ((innerTypes & ~SupportedInnerTypes) != 0)
            throw new ArgumentException(
                "Only .exe and .dll files can be signed inside a NuGet package.", nameof(innerTypes));
        if (exactEntries is not null && innerTypes != 0)
            throw new ArgumentException(
                "Use either extension or exact-entry selection, not both.", nameof(innerTypes));

        var exact = exactEntries is { Count: > 0 };
        if (!exact && innerTypes == 0)
            return NupkgInnerSigningPreflightResult.NotApplicable();
        if (exactEntries is { Count: 0 })
            return NupkgInnerSigningPreflightResult.NotApplicable();

        if (exact)
        {
            if (exactEntries!.Count > limits.MaxTargets)
                return LimitExceeded(
                    null,
                    $"The selection contains {exactEntries.Count} entries; " +
                    $"the inner-signing limit is {limits.MaxTargets}.");

            var requested = new HashSet<string>(StringComparer.Ordinal);
            foreach (var requestedEntry in exactEntries)
            {
                if (IsUnsafeEntryPath(requestedEntry))
                    return NupkgInnerSigningPreflightResult.Fail(
                        NupkgInnerSigningError.UnsafeEntryPath,
                        requestedEntry,
                        $"The selected entry path '{Describe(requestedEntry)}' is not a safe package path.");
                if (!requestedEntry.EndsWith('/') &&
                    !IsSelected(requestedEntry, SupportedInnerTypes))
                    return NupkgInnerSigningPreflightResult.Fail(
                        NupkgInnerSigningError.NoMatchingFiles,
                        requestedEntry,
                        $"The selected entry '{Describe(requestedEntry)}' is not an .exe or .dll file.");
                if (!requested.Add(requestedEntry))
                    return NupkgInnerSigningPreflightResult.Fail(
                        NupkgInnerSigningError.DuplicateEntryPath,
                        requestedEntry,
                        $"The selected entry '{Describe(requestedEntry)}' is listed more than once.");
            }
        }

        if (!File.Exists(packagePath))
            throw new FileNotFoundException("The package to inspect was not found.", packagePath);

        try
        {
            using (var metadataStream = new FileStream(
                       packagePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (!ZipCentralDirectoryGuard.TryValidate(
                        metadataStream,
                        limits.MaxEntries,
                        ZipCentralDirectoryGuard.DefaultMaxCentralDirectoryBytes,
                        out var metadataError))
                {
                    var error = metadataError?.Contains("entries", StringComparison.OrdinalIgnoreCase) == true
                        ? NupkgInnerSigningError.LimitExceeded
                        : NupkgInnerSigningError.InvalidArchive;
                    return NupkgInnerSigningPreflightResult.Fail(
                        error,
                        null,
                        $"The package ZIP metadata is not accepted: {metadataError}");
                }
            }

            using var archive = ZipFile.OpenRead(packagePath);
            var scan = ReadPackageFiles(archive, limits);
            if (scan.Failure is not null)
                return scan.Failure;
            if (scan.HasSignatureFile)
                return NupkgInnerSigningPreflightResult.Fail(
                    NupkgInnerSigningError.PackageAlreadySigned,
                    SignatureEntry,
                    "The package is already author-signed. Upload an unsigned package; " +
                    "a NuGet package accepts one author signature.");

            var files = scan.Files;

            List<ZipArchiveEntry> targets;
            if (exact)
            {
                // Exact mode inspects only the requested files; a package may
                // contain many other binaries without consuming the target cap.
                if (exactEntries!.Count > limits.MaxTargets)
                    return LimitExceeded(
                        null,
                        $"The selection contains {exactEntries.Count} entries; " +
                        $"the inner-signing limit is {limits.MaxTargets}.");

                var byName = files.ToDictionary(file => file.FullName, StringComparer.Ordinal);
                targets = new List<ZipArchiveEntry>(exactEntries.Count);
                foreach (var requestedEntry in exactEntries)
                {
                    if (!byName.TryGetValue(requestedEntry, out var target))
                        return NupkgInnerSigningPreflightResult.Fail(
                            NupkgInnerSigningError.MissingEntry,
                            requestedEntry,
                            $"The package does not contain the selected entry '{Describe(requestedEntry)}'.");

                    targets.Add(target);
                }
            }
            else
            {
                targets = files.Where(entry => IsSelected(entry.FullName, innerTypes)).ToList();
                if (targets.Count == 0)
                    return NupkgInnerSigningPreflightResult.Fail(
                        NupkgInnerSigningError.NoMatchingFiles,
                        null,
                        "No .exe or .dll files matched the inner selection. " +
                        "Select package-only signing or upload a package that contains them.");
                if (targets.Count > limits.MaxTargets)
                    return LimitExceeded(
                        targets[limits.MaxTargets].FullName,
                        $"The package contains {targets.Count} signable .exe/.dll files; " +
                        $"the inner-signing limit is {limits.MaxTargets}.");
            }

            // The total budget covers every file the rebuild step will stream,
            // not only the files selected for signing. Checking the declared
            // uncompressed sizes here makes the upload decision and the worker
            // decision use the same value; the worker still enforces the same
            // budget against the bytes it actually reads.
            var totalFailure = CheckTotalBytes(files, limits);
            if (totalFailure is not null)
                return totalFailure;

            var selected = new List<string>(targets.Count);
            var preserved = new List<string>();

            foreach (var target in targets)
            {
                var prefixBytes = Math.Min(
                    Math.Max(limits.MaxEntryBytes, 4096),
                    PortableExecutablePrefixBytes);
                var content = await ReadEntryPrefixAsync(target, prefixBytes, cancellationToken);

                if (!IsPortableExecutable(content))
                    return NupkgInnerSigningPreflightResult.Fail(
                        NupkgInnerSigningError.InvalidPortableExecutable,
                        target.FullName,
                        $"Selected file '{Describe(target.FullName)}' is not a valid Windows executable.");

                if (HasCertificateTable(content))
                {
                    if (exact)
                        return NupkgInnerSigningPreflightResult.Fail(
                            NupkgInnerSigningError.AlreadySigned,
                            target.FullName,
                            $"Selected file '{Describe(target.FullName)}' is already Authenticode-signed. " +
                            "Exclude it from innerEntries.");

                    preserved.Add(target.FullName);
                    continue;
                }

                if (target.Length > limits.MaxEntryBytes)
                    return LimitExceeded(
                        target.FullName,
                        $"Selected file '{Describe(target.FullName)}' is {target.Length} bytes; " +
                        $"the per-file inner-signing limit is {limits.MaxEntryBytes} bytes.");

                selected.Add(target.FullName);
            }

            if (exactEntries is null && selected.Count == 0)
                return NupkgInnerSigningPreflightResult.Fail(
                    NupkgInnerSigningError.NoUnsignedFiles,
                    null,
                    "All .exe/.dll files selected for inner signing already have " +
                    "Authenticode signatures. Nothing was signed; select package-only " +
                    "signing or include unsigned files.",
                    preserved);

            return NupkgInnerSigningPreflightResult.Ok(selected, preserved);
        }
        catch (InvalidDataException)
        {
            return NupkgInnerSigningPreflightResult.Fail(
                NupkgInnerSigningError.InvalidArchive,
                null,
                "The package could not be read as a NuGet ZIP archive.");
        }
    }

    /// <summary>
    /// Lists package-internal candidates for the Web picker without extracting
    /// or signing anything. More than the target limit is a failure so the UI
    /// can block an invalid default selection.
    /// </summary>
    public async Task<NupkgInnerInspectionResult> InspectCandidatesAsync(
        string packagePath,
        NupkgInnerSigningLimits? limits = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);
        limits ??= NupkgInnerSigningLimits.Default;

        if (!File.Exists(packagePath))
            throw new FileNotFoundException("The package to inspect was not found.", packagePath);

        try
        {
            using (var metadataStream = new FileStream(
                       packagePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (!ZipCentralDirectoryGuard.TryValidate(
                        metadataStream,
                        limits.MaxEntries,
                        ZipCentralDirectoryGuard.DefaultMaxCentralDirectoryBytes,
                        out var metadataError))
                {
                    var error = metadataError?.Contains("entries", StringComparison.OrdinalIgnoreCase) == true
                        ? NupkgInnerSigningError.LimitExceeded
                        : NupkgInnerSigningError.InvalidArchive;
                    return new NupkgInnerInspectionResult(
                        false, error, null,
                        $"The package ZIP metadata is not accepted: {metadataError}", []);
                }
            }

            using var archive = ZipFile.OpenRead(packagePath);
            var scan = ReadPackageFiles(archive, limits);
            if (scan.Failure is not null)
                return new NupkgInnerInspectionResult(
                    false, scan.Failure.Error, scan.Failure.Entry, scan.Failure.Message, []);
            if (scan.HasSignatureFile)
                return new NupkgInnerInspectionResult(
                    false, NupkgInnerSigningError.PackageAlreadySigned, SignatureEntry,
                    "The package is already author-signed.", []);

            var candidates = scan.Files
                .Where(entry => IsSelected(entry.FullName, SupportedInnerTypes))
                .ToList();
            // Listing separates candidates from the selectable target threshold:
            // the picker may show more matching files than the current permission
            // lets the operator select, bounded only by the hard technical ceiling.
            if (candidates.Count > SealForge.Domain.Entities.SigningJob.MaxNupkgInnerEntries)
                return new NupkgInnerInspectionResult(
                    false, NupkgInnerSigningError.LimitExceeded, null,
                    $"The package contains {candidates.Count} .exe/.dll candidates; " +
                    $"the hard inner-signing inspection limit is {SealForge.Domain.Entities.SigningJob.MaxNupkgInnerEntries}.", []);
            if (candidates.Count == 0)
                return new NupkgInnerInspectionResult(
                    true, NupkgInnerSigningError.None, null, null, []);

            var totalFailure = CheckTotalBytes(scan.Files, limits);
            if (totalFailure is not null)
                return new NupkgInnerInspectionResult(
                    false, totalFailure.Error, totalFailure.Entry, totalFailure.Message, []);

            var results = new List<NupkgInnerCandidate>(candidates.Count);
            foreach (var candidate in candidates)
            {
                var artifactType = Path.GetExtension(candidate.FullName).ToLowerInvariant() == ".exe"
                    ? ArtifactType.Exe
                    : ArtifactType.Dll;

                var prefixBytes = Math.Min(
                    Math.Max(limits.MaxEntryBytes, 4096),
                    PortableExecutablePrefixBytes);
                var content = await ReadEntryPrefixAsync(candidate, prefixBytes, cancellationToken);
                var status = !IsPortableExecutable(content)
                    ? NupkgInnerCandidateStatus.InvalidPe
                    : HasCertificateTable(content)
                        ? NupkgInnerCandidateStatus.AlreadySigned
                        : candidate.Length > limits.MaxEntryBytes
                            ? NupkgInnerCandidateStatus.TooLarge
                            : NupkgInnerCandidateStatus.Signable;
                results.Add(new NupkgInnerCandidate(
                    candidate.FullName, artifactType, candidate.Length, status));
            }

            return new NupkgInnerInspectionResult(
                true, NupkgInnerSigningError.None, null, null, results);
        }
        catch (InvalidDataException)
        {
            return new NupkgInnerInspectionResult(
                false, NupkgInnerSigningError.InvalidArchive, null,
                "The package could not be read as a NuGet ZIP archive.", []);
        }
    }

    private static NupkgInnerSigningPreflightResult? CheckTotalBytes(
        IReadOnlyList<ZipArchiveEntry> files,
        NupkgInnerSigningLimits limits)
    {
        long declaredTotalBytes = 0;
        foreach (var entry in files)
        {
            if (declaredTotalBytes > limits.MaxTotalBytes - entry.Length)
                return NupkgInnerSigningPreflightResult.Fail(
                    NupkgInnerSigningError.LimitExceeded,
                    entry.FullName,
                    $"The package expands to more than the total inner-signing limit of " +
                    $"{limits.MaxTotalBytes} bytes.");

            declaredTotalBytes += entry.Length;
        }

        return null;
    }

    private sealed record PackageScan(
        List<ZipArchiveEntry> Files,
        bool HasSignatureFile,
        NupkgInnerSigningPreflightResult? Failure);

    private static PackageScan ReadPackageFiles(ZipArchive archive, NupkgInnerSigningLimits limits)
    {
        var files = new List<ZipArchiveEntry>();
        var filePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var explicitDirectories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var impliedDirectories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hasSignatureFile = false;

        // Every entry, including directories, is counted and validated before
        // it is classified. Rebuild preserves directory names, so an unchecked
        // directory name would reach the signed package.
        var entryCount = 0;
        foreach (var entry in archive.Entries)
        {
            if (++entryCount > limits.MaxEntries)
                return new PackageScan([], false, new NupkgInnerSigningPreflightResult(
                    false,
                    NupkgInnerSigningError.LimitExceeded,
                    entry.FullName,
                    $"The package contains more than {limits.MaxEntries} ZIP entries.",
                    [], []));

            if (IsUnsafeEntryPath(entry.FullName))
                return new PackageScan([], false, NupkgInnerSigningPreflightResult.Fail(
                    NupkgInnerSigningError.UnsafeEntryPath,
                    entry.FullName,
                    $"The package contains an unsafe entry path '{Describe(entry.FullName)}'. " +
                    "Upload a package produced by a standard NuGet pack."));

            var normalizedPath = NormalizeEntryPath(entry.FullName);
            if (IsDirectory(entry))
            {
                if (entry.Length != 0)
                    return new PackageScan([], false, NupkgInnerSigningPreflightResult.Fail(
                        NupkgInnerSigningError.InvalidArchive,
                        entry.FullName,
                        $"The package directory entry '{Describe(entry.FullName)}' contains data. " +
                        "Upload a package produced by a standard NuGet pack."));

                if (filePaths.Contains(normalizedPath) ||
                    !explicitDirectories.Add(normalizedPath))
                    return new PackageScan([], false, NupkgInnerSigningPreflightResult.Fail(
                        NupkgInnerSigningError.DuplicateEntryPath,
                        entry.FullName,
                        $"The package path '{Describe(entry.FullName)}' is used by both a file and a directory."));
            }
            else
            {
                if (explicitDirectories.Contains(normalizedPath) ||
                    impliedDirectories.Contains(normalizedPath) ||
                    !filePaths.Add(normalizedPath))
                    return new PackageScan([], false, NupkgInnerSigningPreflightResult.Fail(
                        NupkgInnerSigningError.DuplicateEntryPath,
                        entry.FullName,
                        $"The package path '{Describe(entry.FullName)}' is used more than once. " +
                        "Upload a package produced by a standard NuGet pack."));

                if (string.Equals(entry.FullName, SignatureEntry, StringComparison.Ordinal))
                    hasSignatureFile = true;

                files.Add(entry);
            }

            if (!AddImpliedDirectories(normalizedPath, impliedDirectories, filePaths))
                return new PackageScan([], false, NupkgInnerSigningPreflightResult.Fail(
                    NupkgInnerSigningError.DuplicateEntryPath,
                    entry.FullName,
                    $"The package path '{Describe(entry.FullName)}' conflicts with a file entry. " +
                    "Upload a package produced by a standard NuGet pack."));

            // Bound the comparison set so deep paths cannot multiply memory.
            if (impliedDirectories.Count > limits.MaxEntries * 2)
                return new PackageScan([], false, new NupkgInnerSigningPreflightResult(
                    false,
                    NupkgInnerSigningError.LimitExceeded,
                    entry.FullName,
                    "The package path set exceeds the inner-signing inspection limit.",
                    [], []));
        }

        return new PackageScan(files, hasSignatureFile, null);
    }

    private static NupkgInnerSigningPreflightResult LimitExceeded(string? entry, string message) =>
        NupkgInnerSigningPreflightResult.Fail(
            NupkgInnerSigningError.LimitExceeded,
            entry,
            message);

    private static bool IsDirectory(ZipArchiveEntry entry) =>
        entry.FullName.EndsWith('/');

    private static bool IsSelected(string entryName, ArtifactType innerTypes)
    {
        var extension = Path.GetExtension(entryName);
        return extension.ToLowerInvariant() switch
        {
            ".exe" => (innerTypes & ArtifactType.Exe) != 0,
            ".dll" => (innerTypes & ArtifactType.Dll) != 0,
            _ => false
        };
    }

    private static bool IsUnsafeEntryPath(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Contains('\\') || name.Contains('\0'))
            return true;
        if (name.Any(char.IsControl) || name.StartsWith('/') || (name.Length > 1 && name[1] == ':'))
            return true;

        // Bound path size and depth: implied-directory tracking and downstream
        // extraction both scale with them.
        if (name.Length > 512)
            return true;

        var segments = name.Split('/');
        var depth = segments.Length - (segments[^1].Length == 0 ? 1 : 0);
        if (depth > 32)
            return true;

        for (var index = 0; index < segments.Length; index++)
        {
            var segment = segments[index];
            if (segment is ".." or ".")
                return true;
            // A trailing empty segment marks a directory entry; any other empty
            // segment is an ambiguous alias for another path.
            if (segment.Length == 0 && index != segments.Length - 1)
                return true;
        }

        return false;
    }

    /// <summary>
    /// Canonical comparison key: directory markers and case are collapsed so a
    /// file and a directory cannot claim the same path, or two spellings the
    /// same file.
    /// </summary>
    private static string NormalizeEntryPath(string name) =>
        name.EndsWith('/') ? name[..^1] : name;

    private static bool AddImpliedDirectories(
        string path,
        HashSet<string> directories,
        HashSet<string> files)
    {
        for (var index = path.IndexOf('/'); index >= 0; index = path.IndexOf('/', index + 1))
        {
            var parent = path[..index];
            if (files.Contains(parent))
                return false;
            directories.Add(parent);
        }

        return true;
    }

    /// <summary>
    /// Strips control characters and caps the length, so an entry name cannot
    /// smuggle log lines or overflow the job failure columns.
    /// </summary>
    private static string Describe(string entryName)
    {
        const int maxLength = 200;
        var builder = new StringBuilder(Math.Min(entryName.Length, maxLength));
        foreach (var character in entryName)
        {
            if (builder.Length == maxLength)
                return builder.Append("...").ToString();
            builder.Append(char.IsControl(character) ? '?' : character);
        }

        return builder.ToString();
    }

    private static async Task<byte[]> ReadEntryPrefixAsync(
        ZipArchiveEntry entry, long maxBytes, CancellationToken cancellationToken)
    {
        var take = (int)Math.Min(maxBytes, entry.Length);
        var buffer = new byte[take];
        if (take == 0)
            return buffer;

        await using var source = entry.Open();
        var offset = 0;
        while (offset < take)
        {
            var read = await source.ReadAsync(buffer.AsMemory(offset, take - offset), cancellationToken);
            if (read == 0)
                break;
            offset += read;
        }

        return offset == take ? buffer : buffer[..offset];
    }

    private static bool IsPortableExecutable(byte[] content)
    {
        try
        {
            using var stream = new MemoryStream(content, writable: false);
            using var reader = new PEReader(stream);
            return reader.PEHeaders.PEHeader is not null;
        }
        catch (BadImageFormatException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static bool HasCertificateTable(byte[] content)
    {
        using var stream = new MemoryStream(content, writable: false);
        using var reader = new PEReader(stream);
        var directory = reader.PEHeaders.PEHeader?.CertificateTableDirectory;
        // A signature may be present even when only the offset is set; never
        // treat such a file as unsigned and append a second signature.
        return directory is { } value && (value.Size > 0 || value.RelativeVirtualAddress > 0);
    }
}
