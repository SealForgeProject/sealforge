using SealForge.Application.Interfaces;

namespace SealForge.Infrastructure.Storage;

/// <summary>
/// Local filesystem implementation of IArtifactStorage.
/// Stores artifacts under a base directory. Rejects path traversal references.
/// </summary>
public class LocalArtifactStorage : IArtifactStorage
{
    private readonly string _baseDirectory;
    private readonly string _processingDirectory;

    public LocalArtifactStorage(string baseDirectory, string? processingDirectory = null)
    {
        _baseDirectory = Path.GetFullPath(baseDirectory);
        _processingDirectory = Path.GetFullPath(
            string.IsNullOrWhiteSpace(processingDirectory)
                ? Path.Combine(_baseDirectory, ".processing")
                : processingDirectory);
        Directory.CreateDirectory(_baseDirectory);
        Directory.CreateDirectory(_processingDirectory);
    }

    public async Task<string> StoreAsync(string sourcePath, string category, CancellationToken cancellationToken = default)
    {
        GuardAgainstTraversal(category);
        if (category.Contains('/') || category.Contains('\\') ||
            category is "." or "..")
            throw new InvalidOperationException($"Artifact category must be a single path segment: {category}");

        var fileName = $"{Guid.NewGuid():N}_{Path.GetFileName(sourcePath)}";
        var subDir = Path.Combine(_baseDirectory, category);
        Directory.CreateDirectory(subDir);

        var relativePath = Path.Combine(category, fileName);
        await using var sourceStream = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        await CopyToNewFileAsync(sourceStream, relativePath, cancellationToken);

        // Return relative path as artifact reference
        return relativePath;
    }

    public async Task<string> StoreForJobAsync(
        string sourcePath,
        string category,
        string jobKey,
        CancellationToken cancellationToken = default)
    {
        GuardAgainstTraversal(category);
        if (category.Contains('/') || category.Contains('\\') ||
            category is "." or "..")
            throw new InvalidOperationException($"Artifact category must be a single path segment: {category}");
        if (string.IsNullOrWhiteSpace(jobKey) ||
            jobKey.Any(character => !char.IsAsciiHexDigit(character)))
            throw new InvalidOperationException("The output job key must be hexadecimal.");

        var extension = Path.GetExtension(sourcePath);
        if (extension.Length is 0 or > 32 ||
            extension.Any(character => char.IsControl(character) ||
                character is '/' or '\\'))
            extension = string.Empty;

        var fileName = $"{jobKey}{extension}";
        var subDir = Path.Combine(_baseDirectory, category);
        Directory.CreateDirectory(subDir);
        var relativePath = Path.Combine(category, fileName);
        CleanupTemporaryOutputs(subDir, category, jobKey);

        // Write a complete temporary file first, then replace the deterministic
        // reference with one atomic rename. A crash cannot expose a partial
        // output or delete the previous completed output before publication.
        var temporaryName = $".{jobKey}-{Guid.NewGuid():N}.tmp";
        var finalName = Path.GetFileName(relativePath);
        var (parent, _) = SafeArtifactFile.OpenParentHandle(_baseDirectory, relativePath);
        var renamed = false;
        try
        {
            await using (var sourceStream = new FileStream(
                             sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            await using (var destinationStream = SafeArtifactFile.CreateNew(parent, temporaryName))
            {
                await sourceStream.CopyToAsync(destinationStream, cancellationToken);
                destinationStream.Flush(flushToDisk: true);
            }

            SafeArtifactFile.RenameAt(parent, temporaryName, finalName);
            renamed = true;
            SafeArtifactFile.SyncAt(parent);
            return relativePath;
        }
        catch
        {
            if (renamed)
            {
                try
                {
                    SafeArtifactFile.UnlinkAt(parent, finalName);
                    SafeArtifactFile.SyncAt(parent);
                }
                catch
                {
                }
            }
            throw;
        }
        finally
        {
            try
            {
                SafeArtifactFile.UnlinkAt(parent, temporaryName);
            }
            catch
            {
            }
            parent.Dispose();
        }
    }

    private void CleanupTemporaryOutputs(string directory, string category, string jobKey)
    {
        try
        {
            foreach (var file in Directory.EnumerateFiles(
                         directory, $".{jobKey}-*.tmp", SearchOption.TopDirectoryOnly))
            {
                var relative = Path.Combine(category, Path.GetFileName(file));
                try
                {
                    SafeArtifactFile.Delete(_baseDirectory, NormalizeReference(relative));
                }
                catch
                {
                    // A concurrent cleanup may have removed it already.
                }
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    public Task<int> CleanupAbandonedOutputsAsync(
        IReadOnlySet<string> activeReferences,
        TimeSpan minimumAge,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(activeReferences);
        if (minimumAge < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(minimumAge));

        var outputDirectory = Path.Combine(_baseDirectory, "output");
        if (!Directory.Exists(outputDirectory))
            return Task.FromResult(0);

        var cutoff = DateTimeOffset.UtcNow - minimumAge;
        var removed = 0;
        foreach (var file in Directory.EnumerateFiles(outputDirectory, "*", SearchOption.TopDirectoryOnly))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var name = Path.GetFileName(file);
            var reference = Path.Combine("output", name);
            if (activeReferences.Contains(reference))
                continue;

            try
            {
                if (File.GetLastWriteTimeUtc(file) > cutoff.UtcDateTime)
                    continue;
                SafeArtifactFile.Delete(_baseDirectory, NormalizeReference(reference));
                removed++;
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        return Task.FromResult(removed);
    }

    public async Task<int> CleanupAbandonedInputsAsync(
        IReadOnlySet<string> activeReferences,
        TimeSpan minimumAge,
        CancellationToken cancellationToken = default,
        Func<string, CancellationToken, Task<bool>>? isReferenced = null)
    {
        ArgumentNullException.ThrowIfNull(activeReferences);
        if (minimumAge < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(minimumAge));

        var inputDirectory = Path.Combine(_baseDirectory, "input");
        if (!Directory.Exists(inputDirectory))
            return 0;

        var cutoff = DateTimeOffset.UtcNow - minimumAge;
        var removed = 0;
        foreach (var file in Directory.EnumerateFiles(inputDirectory, "*", SearchOption.TopDirectoryOnly))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var name = Path.GetFileName(file);
            var reference = Path.Combine("input", name);
            if (activeReferences.Contains(reference))
                continue;
            if (isReferenced is not null &&
                await isReferenced(reference, cancellationToken))
                continue;

            try
            {
                if (File.GetLastWriteTimeUtc(file) > cutoff.UtcDateTime)
                    continue;
                SafeArtifactFile.Delete(_baseDirectory, NormalizeReference(reference));
                removed++;
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        return removed;
    }

    public Task CleanupJobOutputsAsync(
        string jobKey,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(jobKey) ||
            jobKey.Any(character => !char.IsAsciiHexDigit(character)))
            throw new InvalidOperationException("The output job key must be hexadecimal.");

        var outputDirectory = Path.Combine(_baseDirectory, "output");
        if (!Directory.Exists(outputDirectory))
            return Task.CompletedTask;

        try
        {
            foreach (var file in Directory.EnumerateFiles(
                         outputDirectory, $"{jobKey}*", SearchOption.TopDirectoryOnly)
                     .Concat(Directory.EnumerateFiles(
                         outputDirectory, $".{jobKey}-*.tmp", SearchOption.TopDirectoryOnly)))
            {
                SafeArtifactFile.Delete(
                    _baseDirectory,
                    NormalizeReference(Path.Combine("output", Path.GetFileName(file))));
            }
            if (!TrySyncDirectory(outputDirectory))
                throw new IOException("Could not synchronize the artifact output directory.");
        }
        catch (IOException ex)
        {
            throw new InvalidOperationException(
                "Artifact output cleanup could not be completed durably.", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new InvalidOperationException(
                "Artifact output cleanup could not be completed.", ex);
        }

        return Task.CompletedTask;
    }

    private static bool TrySyncDirectory(string directory)
    {
        if (!OperatingSystem.IsLinux())
            return true;
        var fd = open(directory, 0);
        if (fd < 0)
            return false;
        try
        {
            return fsync(fd) == 0;
        }
        finally
        {
            close(fd);
        }
    }

    public async Task<string> StoreInputAsync(Stream stream, string fileName, CancellationToken cancellationToken = default)
    {
        // The client-supplied display name must never select a physical path.
        // Keep only a short, safe extension; the stored name is server-generated.
        var extension = Path.GetExtension(fileName ?? string.Empty);
        if (extension.Length is 0 or > 32 ||
            extension.Any(character => char.IsControl(character) ||
                character is '/' or '\\' || character == Path.DirectorySeparatorChar))
        {
            extension = string.Empty;
        }

        var storedName = $"{Guid.NewGuid():N}{extension}";
        Directory.CreateDirectory(Path.Combine(_baseDirectory, "input"));

        var relativePath = Path.Combine("input", storedName);
        await CopyToNewFileAsync(stream, relativePath, cancellationToken);

        return relativePath;
    }

    public Task<string> PrepareForProcessingAsync(string artifactReference, CancellationToken cancellationToken = default)
    {
        var fullPath = ResolveArtifactPath(artifactReference);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException($"Artifact not found: {artifactReference}", fullPath);

        // Validate the complete path with a no-follow open before handing the
        // physical path to the scanner/signing tools.
        using var ignored = SafeArtifactFile.OpenRead(_baseDirectory, NormalizeReference(artifactReference));
        return Task.FromResult(fullPath);
    }

    public async Task<string> CreateProcessingCopyAsync(
        string artifactReference,
        string? processingKey = null,
        CancellationToken cancellationToken = default)
    {
        var key = string.IsNullOrWhiteSpace(processingKey)
            ? Guid.NewGuid().ToString("N")
            : processingKey.Trim();
        if (key.Any(character => !char.IsAsciiHexDigit(character)))
            throw new InvalidOperationException("The processing key must be hexadecimal.");
        var copyName = $"{key}{Path.GetExtension(artifactReference)}";
        var destinationFullPath = Path.Combine(_processingDirectory, copyName);
        if (File.Exists(destinationFullPath))
        {
            // Recovery may find the already-signed worker copy from a crashed
            // process. Opening it with no-follow proves it is not a swapped
            // link; the original input may already be gone.
            using var existing = SafeArtifactFile.OpenRead(_processingDirectory, copyName);
            return destinationFullPath;
        }

        var sourceFullPath = ResolveArtifactPath(artifactReference);
        if (!File.Exists(sourceFullPath))
            throw new FileNotFoundException($"Artifact not found: {artifactReference}", sourceFullPath);

        try
        {
            await using var source = SafeArtifactFile.OpenRead(
                _baseDirectory, NormalizeReference(artifactReference));
            await using var destination = SafeArtifactFile.CreateNew(
                _processingDirectory, copyName);
            await source.CopyToAsync(destination, cancellationToken);
            return destinationFullPath;
        }
        catch
        {
            try
            {
                SafeArtifactFile.Delete(_processingDirectory, copyName);
            }
            catch
            {
                // Preserve the original copy failure.
            }
            throw;
        }
    }

    public async Task DeleteProcessingCopyForJobAsync(
        string artifactReference,
        string processingKey,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(processingKey) ||
            processingKey.Any(character => !char.IsAsciiHexDigit(character)))
            throw new InvalidOperationException("The processing key must be hexadecimal.");

        var copyName = $"{processingKey.Trim()}{Path.GetExtension(artifactReference)}";
        await DeleteProcessingCopyAsync(
            Path.Combine(_processingDirectory, copyName),
            cancellationToken);
        await DeleteProcessingCopyAsync(
            Path.Combine(_processingDirectory, copyName + ".vsto.tmp"),
            cancellationToken);
    }

    public Task DeleteProcessingCopyAsync(
        string processingPath,
        CancellationToken cancellationToken = default)
    {
        var root = Path.GetFullPath(_processingDirectory);
        var candidate = Path.GetFullPath(processingPath);
        var relative = Path.GetRelativePath(root, candidate);
        if (!Path.IsPathRooted(relative) &&
            relative != ".." &&
            !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) &&
            File.Exists(candidate))
            SafeArtifactFile.Delete(root, relative);
        return Task.CompletedTask;
    }

    public Task<Stream> RetrieveAsync(string artifactReference, CancellationToken cancellationToken = default)
    {
        var fullPath = ResolveArtifactPath(artifactReference);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException($"Artifact not found: {artifactReference}", fullPath);

        return Task.FromResult<Stream>(
            SafeArtifactFile.OpenRead(_baseDirectory, NormalizeReference(artifactReference)));
    }

    public Task DeleteAsync(string artifactReference, CancellationToken cancellationToken = default)
    {
        var fullPath = ResolveArtifactPath(artifactReference);
        if (File.Exists(fullPath))
            SafeArtifactFile.Delete(_baseDirectory, NormalizeReference(artifactReference));

        return Task.CompletedTask;
    }

    public Task DeleteInputAsync(string inputPath, CancellationToken cancellationToken = default)
    {
        var root = Path.GetFullPath(_baseDirectory);
        var candidate = Path.GetFullPath(inputPath);
        var relative = Path.GetRelativePath(root, candidate);
        if (!Path.IsPathRooted(relative) &&
            relative != ".." &&
            !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            if (File.Exists(candidate))
                SafeArtifactFile.Delete(root, relative);
        }
        else if (File.Exists(candidate))
        {
            File.Delete(candidate);
        }

        return Task.CompletedTask;
    }

    public Task<long> GetAvailableFreeSpaceAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var driveInfo = new DriveInfo(
                string.IsNullOrEmpty(_baseDirectory)
                    ? Directory.GetCurrentDirectory()
                    : _baseDirectory);
            return Task.FromResult(driveInfo.AvailableFreeSpace);
        }
        catch
        {
            // If DriveInfo fails (e.g. non-rooted path), return max as unknown
            return Task.FromResult(long.MaxValue);
        }
    }

    private async Task CopyToNewFileAsync(
        Stream sourceStream,
        string relativePath,
        CancellationToken cancellationToken)
    {
        var destinationCreated = false;
        try
        {
            await using var destinationStream = SafeArtifactFile.CreateNew(
                _baseDirectory,
                NormalizeReference(relativePath));
            destinationCreated = true;
            await sourceStream.CopyToAsync(destinationStream, cancellationToken);
        }
        catch (Exception copyException) when (destinationCreated)
        {
            try
            {
                SafeArtifactFile.Delete(_baseDirectory, NormalizeReference(relativePath));
            }
            catch (Exception cleanupException)
            {
                throw new AggregateException(
                    "Artifact copy failed and its partial file could not be removed.",
                    copyException,
                    cleanupException);
            }

            throw;
        }
    }

    private static string NormalizeReference(string reference)
        => reference.Replace('\\', '/');

    private string ResolveArtifactPath(string artifactReference)
    {
        GuardAgainstTraversal(artifactReference);

        var normalized = artifactReference.Replace('\\', '/');
        if (Path.IsPathRooted(normalized))
            throw new InvalidOperationException($"Artifact reference must be relative: {artifactReference}");

        var root = Path.GetFullPath(_baseDirectory);
        var candidate = Path.GetFullPath(Path.Combine(root, normalized));
        var rootPrefix = root.EndsWith(Path.DirectorySeparatorChar)
            ? root
            : root + Path.DirectorySeparatorChar;

        if (candidate == root || !candidate.StartsWith(rootPrefix, StringComparison.Ordinal))
            throw new InvalidOperationException($"Path traversal detected in artifact reference: {artifactReference}");

        EnsureNoSymlink(root, candidate);
        return candidate;
    }

    private static void GuardAgainstTraversal(string artifactReference)
    {
        if (string.IsNullOrWhiteSpace(artifactReference))
            throw new ArgumentException("Artifact reference must not be null or empty.", nameof(artifactReference));

        var normalized = artifactReference.Replace('\\', '/');
        if (Path.IsPathRooted(normalized) ||
            normalized.Contains("../", StringComparison.Ordinal) ||
            normalized.Contains("..%2f", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"Path traversal detected in artifact reference: {artifactReference}");
    }

    private static void EnsureNoSymlink(string root, string candidate)
    {
        var relative = Path.GetRelativePath(root, candidate);
        var current = root;
        foreach (var segment in relative.Split(
                     [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
                     StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, segment);
            if (!File.Exists(current) && !Directory.Exists(current))
                continue;

            var attributes = File.GetAttributes(current);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException(
                    $"Artifact reference resolves through a symbolic link: {candidate}");
        }
    }

    [System.Runtime.InteropServices.DllImport("libc", SetLastError = true)]
    private static extern int open(string pathname, int flags);

    [System.Runtime.InteropServices.DllImport("libc", SetLastError = true)]
    private static extern int fsync(int fd);

    [System.Runtime.InteropServices.DllImport("libc", SetLastError = true)]
    private static extern int close(int fd);
}
