using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using SealForge.Application.Interfaces;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Creates and cleans up short-lived owner-only secret files. The configured
/// directory should be a RAM-backed filesystem (the production default is
/// under /dev/shm); a caller can provide a test or deployment-specific path.
/// </summary>
public sealed class SecretFileMaterializer : ISecretFileMaterializer
{
    private readonly string _directory;
    private readonly ILogger<SecretFileMaterializer>? _logger;

    public SecretFileMaterializer(string directory, ILogger<SecretFileMaterializer>? logger = null)
    {
        if (string.IsNullOrWhiteSpace(directory))
            throw new ArgumentException("A secret lease directory is required.", nameof(directory));

        _directory = Path.GetFullPath(directory);
        _logger = logger;
        Directory.CreateDirectory(_directory);
        EnsureUnixMode(_directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    public async Task<SecretFileLease> MaterializeAsync(
        ReadOnlyMemory<byte> secret,
        string purpose,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var filePath = Path.Combine(
            _directory,
            $"sealforge-{SanitizePurpose(purpose)}-{Guid.NewGuid():N}.lease");

        try
        {
            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 4096,
                Options = FileOptions.SequentialScan | FileOptions.Asynchronous
            };
            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
                streamOptions.UnixCreateMode = UnixFileMode.UserRead;

            await using (var stream = new FileStream(filePath, streamOptions))
            {
                await stream.WriteAsync(secret, cancellationToken);
                await stream.FlushAsync(cancellationToken);
                stream.Flush(flushToDisk: true);
            }

            // Re-verify; belt-and-suspenders against umask or filesystem races.
            EnsureUnixMode(filePath, UnixFileMode.UserRead);
            return new SecretFileLease(filePath, CleanupAsync);
        }
        catch
        {
            TryDelete(filePath);
            throw;
        }
    }

    private async ValueTask CleanupAsync(string filePath, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        try
        {
            if (!File.Exists(filePath))
                return;

            // Never follow a symlink during cleanup — the lease is always a
            // regular file created by MaterializeAsync. A symlink at this path
            // means the filesystem has been tampered with.
            if (IsSymlink(filePath))
            {
                TryDelete(filePath);
                return;
            }

            // The lease is owner-readable only. Temporarily add owner-write so
            // the bytes can be overwritten before unlinking the file.
            TrySetUnixMode(
                filePath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite);

            var length = new FileInfo(filePath).Length;
            await using (var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 4096,
                options: FileOptions.SequentialScan | FileOptions.Asynchronous))
            {
                var zeroBuffer = new byte[4096];
                long remaining = length;
                while (remaining > 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var count = (int)Math.Min(remaining, zeroBuffer.Length);
                    await stream.WriteAsync(zeroBuffer.AsMemory(0, count), cancellationToken);
                    remaining -= count;
                }

                await stream.FlushAsync(cancellationToken);
                stream.Flush(flushToDisk: true);
                CryptographicOperations.ZeroMemory(zeroBuffer);
            }
        }
        catch (OperationCanceledException)
        {
            // Cleanup is best effort. Still attempt unlink below.
        }
        catch (IOException ex)
        {
            LogCleanupFailure(filePath, ex);
            // Still attempt unlink below.
        }
        catch (UnauthorizedAccessException ex)
        {
            LogCleanupFailure(filePath, ex);
            // Still attempt unlink below.
        }
        finally
        {
            TryDelete(filePath);
        }
    }

    private static string SanitizePurpose(string purpose)
    {
        if (string.IsNullOrWhiteSpace(purpose))
            return "secret";

        var chars = purpose
            .Trim()
            .Select(character => char.IsLetterOrDigit(character) ? character : '-')
            .ToArray();
        var value = new string(chars).Trim('-');
        return string.IsNullOrWhiteSpace(value) ? "secret" : value[..Math.Min(value.Length, 32)];
    }

    private static void EnsureUnixMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        try
        {
            File.SetUnixFileMode(path, mode);
            if (new FileInfo(path).UnixFileMode != mode)
                throw new IOException("Secret lease permissions could not be enforced.");
        }
        catch (IOException)
        {
            throw;
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException("Secret lease permissions could not be enforced.", ex);
        }
    }

    private static void TrySetUnixMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        try
        {
            File.SetUnixFileMode(path, mode);
        }
        catch (IOException)
        {
            // The actual file access still fails closed if permissions cannot
            // be applied; callers validate the resulting status where needed.
        }
        catch (UnauthorizedAccessException)
        {
            // See above.
        }
    }

    private void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (IOException ex)
        {
            LogCleanupFailure(path, ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            LogCleanupFailure(path, ex);
        }
    }

    private static bool IsSymlink(string path)
    {
        try
        {
            return new FileInfo(path).LinkTarget is not null;
        }
        catch (IOException)
        {
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
    }

    // ── Startup sweep ─────────────────────────────────────────────

    /// <summary>
    /// Scans the lease directory for remaining .lease files and securely
    /// removes them (zero-fill, fsync, unlink). Called once at worker
    /// startup to clean up stale leases from a previous crash or restart.
    /// </summary>
    public async Task SweepAsync(CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(_directory))
            return;

        _logger?.LogInformation(
            "Starting lease directory sweep: {Directory}",
            SanitizeDirectoryPath(_directory));

        string[] staleFiles;
        try
        {
            staleFiles = Directory.GetFiles(_directory, "*.lease");
        }
        catch (IOException ex)
        {
            _logger?.LogWarning(ex,
                "Unable to enumerate lease directory during sweep: {Directory}",
                SanitizeDirectoryPath(_directory));
            return;
        }
        catch (UnauthorizedAccessException ex)
        {
            _logger?.LogWarning(ex,
                "Unable to enumerate lease directory during sweep: {Directory}",
                SanitizeDirectoryPath(_directory));
            return;
        }

        if (staleFiles.Length == 0)
        {
            _logger?.LogInformation(
                "Lease directory sweep complete: no stale leases found in {Directory}",
                SanitizeDirectoryPath(_directory));
            return;
        }

        _logger?.LogWarning(
            "Found {Count} stale lease(s) in {Directory} — cleaning up",
            staleFiles.Length,
            SanitizeDirectoryPath(_directory));

        foreach (var filePath in staleFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var fileName = Path.GetFileName(filePath);

            try
            {
                await CleanupAsync(filePath, cancellationToken);
                _logger?.LogInformation(
                    "Swept stale lease: {FileName}",
                    fileName);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex,
                    "Failed to sweep stale lease: {FileName}",
                    fileName);
            }
        }

        _logger?.LogInformation(
            "Lease directory sweep complete: {Directory}",
            SanitizeDirectoryPath(_directory));
    }

    // ── Sanitized logging helpers ─────────────────────────────────

    /// <summary>
    /// Logs a cleanup failure using only the file name (not the full path
    /// or any file content). PIN values are never logged.
    /// </summary>
    private void LogCleanupFailure(string filePath, Exception ex)
    {
        if (_logger is null)
            return;

        var fileName = Path.GetFileName(filePath);
        _logger.LogWarning(ex,
            "Secret lease cleanup failure (type: {ExceptionType}, file: {FileName})",
            ex.GetType().Name,
            fileName);
    }

    /// <summary>
    /// Returns a redacted directory path for log messages. Shows only the
    /// directory name, not the full path, to avoid disclosing deployment
    /// layout details.
    /// </summary>
    private static string SanitizeDirectoryPath(string fullPath)
    {
        var name = Path.GetFileName(fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        return string.IsNullOrEmpty(name) ? "<root>" : name;
    }
}
