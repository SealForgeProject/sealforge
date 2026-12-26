using System.IO.Compression;
using System.Xml;

namespace SealForge.Application.Services;

public sealed record VstoBundleLimits(
    int MaxEntries,
    long MaxTotalUncompressedBytes,
    long MaxEntryBytes,
    long MaxManifestBytes)
{
    public static VstoBundleLimits Default { get; } = new(
        MaxEntries: 10_000,
        MaxTotalUncompressedBytes: 2L * 1024 * 1024 * 1024,
        MaxEntryBytes: 1L * 1024 * 1024 * 1024,
        MaxManifestBytes: 16L * 1024 * 1024);
}

public enum VstoBundleError
{
    None,
    InvalidArchive,
    LimitExceeded,
    UnsafeEntryPath,
    DuplicateEntryPath,
    MissingDeploymentManifest,
    AmbiguousDeploymentManifest,
    InvalidManifest,
    MissingApplicationManifest,
    MissingReference,
    InvalidReference
}

public sealed record VstoPayloadReference(
    string Kind,
    string TargetPath,
    string EntryName);

public sealed record VstoBundleLayout(
    string DeploymentManifestEntry,
    string ApplicationManifestEntry,
    bool MapFileExtensions,
    IReadOnlyList<VstoPayloadReference> PayloadReferences);

public sealed record VstoBundleInspectionResult(
    bool Success,
    VstoBundleError Error,
    string? Entry,
    string? Message,
    VstoBundleLayout? Layout)
{
    public static VstoBundleInspectionResult Ok(VstoBundleLayout layout) =>
        new(true, VstoBundleError.None, null, null, layout);

    public static VstoBundleInspectionResult Fail(VstoBundleError error, string? entry, string message) =>
        new(false, error, entry, message, null);
}

/// <summary>
/// Bounded, fail-closed inspection of a VSTO ClickOnce deployment bundle.
/// Supports local WiX install layouts and ClickOnce publish layouts through
/// explicit manifest references and optional .deploy physical file mapping.
/// Manifest signatures and payload hashes are never trusted here.
/// </summary>
public sealed class VstoBundlePreflight
{
    private const int MaxPathLength = 1024;
    private const int MaxReportedEntryLength = 200;

    public async Task<VstoBundleInspectionResult> InspectAsync(
        Stream zipStream,
        VstoBundleLimits? limits = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(zipStream);
        limits ??= VstoBundleLimits.Default;
        if (!zipStream.CanSeek)
            throw new ArgumentException("The VSTO bundle stream must be seekable.", nameof(zipStream));
        var originalPosition = zipStream.Position;
        try
        {
            zipStream.Position = 0;
            if (!ZipCentralDirectoryGuard.TryValidate(
                    zipStream,
                    limits.MaxEntries,
                    ZipCentralDirectoryGuard.DefaultMaxCentralDirectoryBytes,
                    out var zipError))
            {
                var error = zipError?.Contains("limit", StringComparison.OrdinalIgnoreCase) == true ||
                            zipError?.Contains("entries", StringComparison.OrdinalIgnoreCase) == true ||
                            zipError?.Contains("exceeds", StringComparison.OrdinalIgnoreCase) == true
                    ? VstoBundleError.LimitExceeded
                    : VstoBundleError.InvalidArchive;
                return VstoBundleInspectionResult.Fail(
                    error, null, $"The VSTO bundle ZIP is not accepted: {zipError}");
            }

            zipStream.Position = 0;
            using var archive = new ZipArchive(zipStream, ZipArchiveMode.Read, leaveOpen: true);
            return await InspectArchiveAsync(archive, limits, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (InvalidDataException)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidArchive, null, "The VSTO bundle is not a valid ZIP archive.");
        }
        catch (NotSupportedException)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidArchive, null, "The VSTO bundle uses an unsupported ZIP feature.");
        }
        finally
        {
            zipStream.Position = originalPosition;
        }
    }

    private static async Task<VstoBundleInspectionResult> InspectArchiveAsync(
        ZipArchive archive,
        VstoBundleLimits limits,
        CancellationToken cancellationToken)
    {
        var entriesByName = new Dictionary<string, ZipArchiveEntry>(StringComparer.Ordinal);
        var entriesByIgnoreCase = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
        long totalBytes = 0;
        var fileCount = 0;

        foreach (var entry in archive.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var fullName = entry.FullName;
            if (!IsSafeEntryPath(fullName, out var pathError))
            {
                return VstoBundleInspectionResult.Fail(
                    VstoBundleError.UnsafeEntryPath,
                    Shorten(fullName),
                    pathError ?? "The bundle contains an unsafe entry path.");
            }

            if (entriesByName.ContainsKey(fullName) ||
                entriesByIgnoreCase.ContainsKey(fullName))
            {
                return VstoBundleInspectionResult.Fail(
                    VstoBundleError.DuplicateEntryPath,
                    Shorten(fullName),
                    $"The bundle contains a duplicate or case-colliding entry: '{Shorten(fullName)}'.");
            }

            entriesByName.Add(fullName, entry);
            entriesByIgnoreCase.Add(fullName, entry);

            if (fullName.EndsWith('/'))
                continue;

            fileCount++;
            if (entry.Length < 0 || entry.Length > limits.MaxEntryBytes)
            {
                return VstoBundleInspectionResult.Fail(
                    VstoBundleError.LimitExceeded,
                    Shorten(fullName),
                    $"The bundle entry '{Shorten(fullName)}' exceeds the per-file size limit.");
            }

            totalBytes += entry.Length;
            if (totalBytes > limits.MaxTotalUncompressedBytes)
            {
                return VstoBundleInspectionResult.Fail(
                    VstoBundleError.LimitExceeded,
                    null,
                    "The bundle exceeds the total uncompressed size limit.");
            }
        }

        if (fileCount == 0)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidArchive, null, "The VSTO bundle contains no files.");
        }

        var deploymentManifests = entriesByName.Values
            .Where(entry => !entry.FullName.EndsWith('/') &&
                entry.FullName.EndsWith(".vsto", StringComparison.OrdinalIgnoreCase))
            .Select(entry => entry.FullName)
            .ToList();
        if (deploymentManifests.Count == 0)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.MissingDeploymentManifest,
                null,
                "The VSTO bundle does not contain a .vsto deployment manifest.");
        }

        var rootDeploymentManifests = deploymentManifests
            .Where(name => !name.Contains('/'))
            .ToList();
        string deploymentManifestEntry;
        if (rootDeploymentManifests.Count == 1)
        {
            deploymentManifestEntry = rootDeploymentManifests[0];
        }
        else if (rootDeploymentManifests.Count > 1)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.AmbiguousDeploymentManifest,
                null,
                "The VSTO bundle contains more than one root-level .vsto deployment manifest.");
        }
        else if (deploymentManifests.Count == 1)
        {
            deploymentManifestEntry = deploymentManifests[0];
        }
        else
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.AmbiguousDeploymentManifest,
                null,
                "The VSTO bundle contains multiple .vsto deployment manifests and no single root-level manifest.");
        }

        byte[] deploymentBytes;
        try
        {
            deploymentBytes = await ReadBoundedEntryAsync(
                entriesByName[deploymentManifestEntry], limits.MaxManifestBytes, cancellationToken);
        }
        catch (BundleEntryException exception)
        {
            return VstoBundleInspectionResult.Fail(exception.Error, deploymentManifestEntry, exception.Message);
        }

        XmlDocument deploymentDocument;
        try
        {
            deploymentDocument = VstoManifestXml.Load(
                deploymentBytes, Math.Max(1, limits.MaxManifestBytes));
        }
        catch (VstoManifestFormatException exception)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidManifest, deploymentManifestEntry, exception.Message);
        }

        var deploymentElement = VstoManifestXml.FindDeploymentElement(deploymentDocument);
        if (deploymentElement is null)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidManifest,
                deploymentManifestEntry,
                "The deployment manifest has no deployment element.");
        }

        var mapFileExtensions = false;
        var mapAttribute = deploymentElement.GetAttribute("mapFileExtensions");
        if (!string.IsNullOrEmpty(mapAttribute) && !bool.TryParse(mapAttribute, out mapFileExtensions))
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidManifest,
                deploymentManifestEntry,
                "The deployment manifest mapFileExtensions attribute is invalid.");
        }

        var deploymentReferences = VstoManifestXml.FindPayloadReferences(deploymentDocument);
        if (deploymentReferences.Count != 1 ||
            !string.Equals(deploymentReferences[0].Kind, "assembly", StringComparison.Ordinal))
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidManifest,
                deploymentManifestEntry,
                "The deployment manifest must reference exactly one application manifest and no payload files.");
        }

        var deploymentReference = deploymentReferences[0];
        var deploymentDirectory = GetDirectory(deploymentManifestEntry);
        var applicationManifestEntry = ResolveEntry(
            entriesByName,
            entriesByIgnoreCase,
            deploymentDirectory,
            deploymentReference.TargetPath,
            mapFileExtensions);
        if (applicationManifestEntry is null)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.MissingApplicationManifest,
                deploymentManifestEntry,
                "The application manifest referenced by the deployment manifest is missing from the bundle.");
        }

        if (!entriesByName.TryGetValue(applicationManifestEntry, out var applicationEntry) ||
            applicationEntry.FullName.EndsWith('/'))
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.MissingApplicationManifest,
                deploymentManifestEntry,
                "The application manifest referenced by the deployment manifest is not a file.");
        }

        byte[] applicationBytes;
        try
        {
            applicationBytes = await ReadBoundedEntryAsync(
                applicationEntry, limits.MaxManifestBytes, cancellationToken);
        }
        catch (BundleEntryException exception)
        {
            return VstoBundleInspectionResult.Fail(exception.Error, applicationManifestEntry, exception.Message);
        }

        XmlDocument applicationDocument;
        try
        {
            applicationDocument = VstoManifestXml.Load(
                applicationBytes, Math.Max(1, limits.MaxManifestBytes));
        }
        catch (VstoManifestFormatException exception)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidManifest, applicationManifestEntry, exception.Message);
        }

        var applicationIdentity = VstoManifestXml.FindRootAssemblyIdentity(applicationDocument);
        if (applicationIdentity is null)
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidManifest,
                applicationManifestEntry,
                "The application manifest has no root assemblyIdentity element.");
        }

        var dependencyIdentity = FindDependencyAssemblyIdentity(deploymentReference.Element);
        if (dependencyIdentity is not null && !IdentitiesMatch(dependencyIdentity, applicationIdentity))
        {
            return VstoBundleInspectionResult.Fail(
                VstoBundleError.InvalidManifest,
                deploymentManifestEntry,
                "The deployment dependency assemblyIdentity does not match the application manifest.");
        }

        var applicationDirectory = GetDirectory(applicationManifestEntry);
        var payloadReferences = new List<VstoPayloadReference>();
        foreach (var reference in VstoManifestXml.FindPayloadReferences(applicationDocument))
        {
            if (string.IsNullOrWhiteSpace(reference.TargetPath))
            {
                return VstoBundleInspectionResult.Fail(
                    VstoBundleError.InvalidReference,
                    applicationManifestEntry,
                    "The application manifest contains an empty payload reference.");
            }

            var entryName = ResolveEntry(
                entriesByName,
                entriesByIgnoreCase,
                applicationDirectory,
                reference.TargetPath,
                mapFileExtensions);
            if (entryName is null && !string.Equals(applicationDirectory, deploymentDirectory, StringComparison.Ordinal))
            {
                entryName = ResolveEntry(
                    entriesByName,
                    entriesByIgnoreCase,
                    deploymentDirectory,
                    reference.TargetPath,
                    mapFileExtensions);
            }

            if (entryName is null || !entriesByName.TryGetValue(entryName, out var referenceEntry) ||
                referenceEntry.FullName.EndsWith('/'))
            {
                return VstoBundleInspectionResult.Fail(
                    VstoBundleError.MissingReference,
                    Shorten(reference.TargetPath),
                    $"The application manifest reference '{Shorten(reference.TargetPath)}' is missing from the bundle.");
            }

            if (string.Equals(entryName, applicationManifestEntry, StringComparison.Ordinal) ||
                string.Equals(entryName, deploymentManifestEntry, StringComparison.Ordinal))
            {
                return VstoBundleInspectionResult.Fail(
                    VstoBundleError.InvalidReference,
                    Shorten(reference.TargetPath),
                    "An application manifest reference must not resolve to a manifest.");
            }

            payloadReferences.Add(new VstoPayloadReference(
                reference.Kind, reference.TargetPath, entryName));
        }

        return VstoBundleInspectionResult.Ok(new VstoBundleLayout(
            deploymentManifestEntry,
            applicationManifestEntry,
            mapFileExtensions,
            payloadReferences));
    }

    public static async Task<byte[]> ReadBoundedEntryAsync(
        ZipArchiveEntry entry,
        long maxBytes,
        CancellationToken cancellationToken = default)
    {
        if (entry.Length > maxBytes)
            throw new BundleEntryException(
                VstoBundleError.LimitExceeded,
                $"The entry '{Shorten(entry.FullName)}' exceeds the size limit.");

        try
        {
            using var source = entry.Open();
            using var target = new MemoryStream();
            var buffer = new byte[81920];
            long total = 0;
            while (true)
            {
                var read = await source.ReadAsync(buffer, cancellationToken);
                if (read == 0)
                    break;
                total += read;
                if (total > maxBytes)
                    throw new BundleEntryException(
                        VstoBundleError.LimitExceeded,
                        $"The entry '{Shorten(entry.FullName)}' exceeds the size limit.");
                target.Write(buffer, 0, read);
            }

            if (target.Length != entry.Length)
                throw new BundleEntryException(
                    VstoBundleError.InvalidArchive,
                    $"The ZIP entry '{Shorten(entry.FullName)}' has an inconsistent declared length.");
            return target.ToArray();
        }
        catch (InvalidDataException)
        {
            throw new BundleEntryException(
                VstoBundleError.InvalidArchive,
                $"The ZIP entry '{Shorten(entry.FullName)}' could not be read.");
        }
    }

    private static string? ResolveEntry(
        Dictionary<string, ZipArchiveEntry> entriesByName,
        Dictionary<string, ZipArchiveEntry> entriesByIgnoreCase,
        string baseDirectory,
        string rawReference,
        bool mapFileExtensions)
    {
        foreach (var candidate in CandidateReferencePaths(rawReference))
        {
            if (!TryCombinePath(baseDirectory, candidate, out var combined))
                continue;

            if (TryFindEntry(entriesByName, entriesByIgnoreCase, combined, out var found))
                return found;

            if (mapFileExtensions &&
                !combined.EndsWith(".deploy", StringComparison.OrdinalIgnoreCase) &&
                TryFindEntry(entriesByName, entriesByIgnoreCase, combined + ".deploy", out found))
                return found;
        }

        return null;
    }

    private static IEnumerable<string> CandidateReferencePaths(string rawReference)
    {
        var trimmed = rawReference.Trim();
        if (trimmed.Length == 0)
            yield break;
        yield return trimmed;
        if (trimmed.Contains('%', StringComparison.Ordinal))
        {
            string decoded;
            try
            {
                decoded = Uri.UnescapeDataString(trimmed);
            }
            catch (UriFormatException)
            {
                yield break;
            }

            if (!string.Equals(decoded, trimmed, StringComparison.Ordinal))
                yield return decoded;
        }
    }

    private static bool TryCombinePath(string baseDirectory, string reference, out string combined)
    {
        combined = string.Empty;
        if (reference.Length == 0 || reference.Length > MaxPathLength)
            return false;
        // ClickOnce manifests use Windows separators and relative paths.
        var normalizedReference = reference.Replace('\\', '/');
        if (normalizedReference.StartsWith('/') || normalizedReference.Contains(':'))
            return false;
        if (normalizedReference.Contains('?') || normalizedReference.Contains('#'))
            return false;

        var referenceParts = new List<string>();
        foreach (var part in normalizedReference.Split('/'))
        {
            if (part.Length == 0 || part == "..")
                return false;
            if (part == ".")
                continue;
            referenceParts.Add(part);
        }
        if (referenceParts.Count == 0)
            return false;

        if (baseDirectory.Length == 0)
        {
            combined = string.Join('/', referenceParts);
            return combined.Length <= MaxPathLength;
        }

        combined = baseDirectory + "/" + string.Join('/', referenceParts);
        return combined.Length <= MaxPathLength;
    }

    private static bool TryFindEntry(
        Dictionary<string, ZipArchiveEntry> entriesByName,
        Dictionary<string, ZipArchiveEntry> entriesByIgnoreCase,
        string path,
        out string entryName)
    {
        if (entriesByName.ContainsKey(path))
        {
            entryName = path;
            return true;
        }

        if (entriesByIgnoreCase.TryGetValue(path, out var match))
        {
            entryName = match.FullName;
            return true;
        }

        entryName = string.Empty;
        return false;
    }

    private static string GetDirectory(string entryName)
    {
        var slash = entryName.LastIndexOf('/');
        return slash < 0 ? string.Empty : entryName[..slash];
    }

    private static XmlElement? FindDependencyAssemblyIdentity(XmlElement dependency)
    {
        foreach (XmlNode child in dependency.ChildNodes)
        {
            if (child is XmlElement element &&
                string.Equals(element.LocalName, "assemblyIdentity", StringComparison.Ordinal))
                return element;
        }

        return null;
    }

    private static bool IdentitiesMatch(XmlElement left, XmlElement right)
    {
        foreach (var attribute in new[] { "name", "version", "publicKeyToken" })
        {
            var leftValue = left.GetAttribute(attribute);
            var rightValue = right.GetAttribute(attribute);
            if (!string.Equals(leftValue, rightValue, StringComparison.OrdinalIgnoreCase))
                return false;
        }

        return true;
    }

    private static bool IsSafeEntryPath(string? name, out string? error)
    {
        error = null;
        if (string.IsNullOrEmpty(name) || name.Length > MaxPathLength)
        {
            error = "The bundle contains an empty or overlong entry path.";
            return false;
        }

        if (name.Contains('\\') || name.Contains(':') ||
            name.Any(character => char.IsControl(character)))
        {
            error = "The bundle contains an entry path with a prohibited character.";
            return false;
        }

        if (name.StartsWith('/'))
        {
            error = "The bundle contains an absolute entry path.";
            return false;
        }

        var trimmed = name.EndsWith('/') ? name[..^1] : name;
        if (trimmed.Length == 0)
        {
            error = "The bundle contains an invalid root directory entry.";
            return false;
        }

        foreach (var segment in trimmed.Split('/'))
        {
            if (segment.Length == 0 || segment is "." or "..")
            {
                error = "The bundle contains a non-normalized entry path.";
                return false;
            }
        }

        return true;
    }

    private static string Shorten(string value)
    {
        if (value.Length <= MaxReportedEntryLength)
            return value;
        return value[..MaxReportedEntryLength] + "...";
    }

    public sealed class BundleEntryException : Exception
    {
        public BundleEntryException(VstoBundleError error, string message) : base(message)
        {
            Error = error;
        }

        public VstoBundleError Error { get; }
    }
}
