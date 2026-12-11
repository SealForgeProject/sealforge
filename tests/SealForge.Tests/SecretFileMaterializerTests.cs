#pragma warning disable CS8618
#pragma warning disable CA1416 // Validate platform compatibility

using Microsoft.Extensions.Logging;
using SealForge.Application.Interfaces;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>
/// Captures log entries for test verification. Stores LogLevel,
/// EventId, formatted message, exception, and state values.
/// </summary>
public sealed class TestLogger<T> : ILogger<T>
{
    private readonly List<LogEntry> _entries = new();

    public IReadOnlyList<LogEntry> Entries => _entries;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        var entry = new LogEntry(
            logLevel,
            eventId,
            formatter(state, exception),
            exception,
            state as IReadOnlyList<KeyValuePair<string, object?>>);
        _entries.Add(entry);
    }

    public bool IsEnabled(LogLevel logLevel) => true;

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public void Clear() => _entries.Clear();
}

public sealed record LogEntry(
    LogLevel Level,
    EventId EventId,
    string Message,
    Exception? Exception,
    IReadOnlyList<KeyValuePair<string, object?>>? State);

/// <summary>
/// Tests for secret lease startup sweep and cleanup telemetry.
/// Verifies that stale leases are cleaned up on startup and that
/// cleanup failures produce visible log output instead of being
/// silently swallowed.
/// </summary>
public sealed class SecretFileMaterializerTests : IDisposable
{
    private readonly string _tempDir;

    public SecretFileMaterializerTests()
    {
        _tempDir = Path.Combine(
            Path.GetTempPath(),
            $"sealforge-sweep-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [Fact]
    public async Task SweepAsync_DirectoryWithStaleLeases_CleansUpAllFiles()
    {
        // Arrange: create a lease directory with stale .lease files
        var leaseDir = Path.Combine(_tempDir, "leases");
        Directory.CreateDirectory(leaseDir);

        var staleFile1 = Path.Combine(leaseDir, "sealforge-token_pin-abc123.lease");
        var staleFile2 = Path.Combine(leaseDir, "sealforge-token_pin-def456.lease");
        var nonLeaseFile = Path.Combine(leaseDir, "not-a-lease.txt");

        await File.WriteAllTextAsync(staleFile1, "secret-content-1");
        await File.WriteAllTextAsync(staleFile2, "secret-content-2");
        await File.WriteAllTextAsync(nonLeaseFile, "harmless");

        var logger = new TestLogger<SecretFileMaterializer>();
        var materializer = new SecretFileMaterializer(leaseDir, logger);

        // Act
        await materializer.SweepAsync();

        // Assert: stale .lease files are deleted
        Assert.False(File.Exists(staleFile1),
            "Stale lease file should be deleted after sweep.");
        Assert.False(File.Exists(staleFile2),
            "Stale lease file should be deleted after sweep.");

        // Non-.lease files are not touched
        Assert.True(File.Exists(nonLeaseFile),
            "Non-lease files must not be deleted by sweep.");

        // Log messages: sweep completed + stale leases detected
        var hasSweepComplete = logger.Entries.Any(
            e => e.Message.Contains("sweep complete", StringComparison.OrdinalIgnoreCase));
        Assert.True(hasSweepComplete,
            "Sweep should log a completion message.");

        var hasStaleLeases = logger.Entries.Any(
            e => e.Message.Contains("stale lease", StringComparison.OrdinalIgnoreCase));
        Assert.True(hasStaleLeases,
            "Sweep should log detection of stale leases.");
    }

    [Fact]
    public async Task SweepAsync_EmptyDirectory_LogsNoStaleLeases()
    {
        // Arrange
        var leaseDir = Path.Combine(_tempDir, "empty-leases");
        Directory.CreateDirectory(leaseDir);

        var logger = new TestLogger<SecretFileMaterializer>();
        var materializer = new SecretFileMaterializer(leaseDir, logger);

        // Act
        await materializer.SweepAsync();

        // Assert: log confirms no stale leases
        var hasNoStale = logger.Entries.Any(
            e => e.Message.Contains("no stale leases", StringComparison.OrdinalIgnoreCase));
        Assert.True(hasNoStale,
            "Sweep of empty directory should log 'no stale leases'.");
    }

    [Fact]
    public async Task SweepAsync_DirectoryDoesNotExist_ReturnsWithoutError()
    {
        // Arrange: the constructor creates the directory, so we create
        // a materializer first, then delete the directory, then sweep
        // to test the non-existent-directory code path.
        var leaseDir = Path.Combine(_tempDir, "will-be-deleted");
        var logger = new TestLogger<SecretFileMaterializer>();
        var materializer = new SecretFileMaterializer(leaseDir, logger);

        // Delete the directory after construction to test the guard
        Directory.Delete(leaseDir, recursive: true);

        // Act — should not throw
        await materializer.SweepAsync();

        // Assert: no log entries with Error or Critical level
        var hasErrors = logger.Entries.Any(e => e.Level >= LogLevel.Error);
        Assert.False(hasErrors,
            "Sweep of non-existent directory should not produce errors.");
    }

    [Fact]
    public async Task CleanupAsync_WhenUnlinkFails_LogsWarning()
    {
        // Arrange: create a file, then make its parent directory read-only
        // so the subsequent delete in TryDelete fails.
        var leaseDir = Path.Combine(_tempDir, "locked-leases");
        Directory.CreateDirectory(leaseDir);

        var logger = new TestLogger<SecretFileMaterializer>();
        var materializer = new SecretFileMaterializer(leaseDir, logger);

        // Create a lease by materializing a secret
        var secret = "test-pin-1234"u8.ToArray();
        var lease = await materializer.MaterializeAsync(secret, "test_purpose");
        Assert.True(File.Exists(lease.FilePath));

        // Prevent file deletion by removing write permission on the
        // directory (on Linux, deleting a file requires write on the dir).
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            File.SetUnixFileMode(
                leaseDir,
                UnixFileMode.UserRead | UnixFileMode.UserExecute);
        }

        try
        {
            // Act: dispose the lease — this triggers CleanupAsync
            await lease.DisposeAsync();

            // The file may or may not be deleted depending on platform;
            // what matters is that a warning was logged about the failure.
            if (File.Exists(lease.FilePath))
            {
                var hasWarning = logger.Entries.Any(
                    e => e.Level == LogLevel.Warning
                         && e.Message.Contains("cleanup failure", StringComparison.OrdinalIgnoreCase));
                Assert.True(hasWarning,
                    "Cleanup failure should produce a warning log entry.");
            }
        }
        finally
        {
            // Restore permissions for test cleanup
            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                File.SetUnixFileMode(
                    leaseDir,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }

            if (File.Exists(lease.FilePath))
                File.Delete(lease.FilePath);
        }
    }

    [Fact]
    public async Task MaterializeAsync_CleanupThroughLease_NormalDisposalSucceeds()
    {
        // Arrange: create a materializer with a test logger
        var leaseDir = Path.Combine(_tempDir, "normal-leases");
        Directory.CreateDirectory(leaseDir);

        var logger = new TestLogger<SecretFileMaterializer>();
        var materializer = new SecretFileMaterializer(leaseDir, logger);

        var secret = "normal-pin-9999"u8.ToArray();

        // Act: materialize and then dispose normally
        var lease = await materializer.MaterializeAsync(secret, "normal_purpose");
        Assert.True(File.Exists(lease.FilePath));
        await lease.DisposeAsync();

        // Assert: file is cleaned up
        Assert.False(File.Exists(lease.FilePath),
            "Lease file should be deleted after normal disposal.");

        // No cleanup failure warnings for a successful cleanup
        var hasFailureWarning = logger.Entries.Any(
            e => e.Message.Contains("cleanup failure", StringComparison.OrdinalIgnoreCase));
        Assert.False(hasFailureWarning,
            "Normal successful cleanup should not produce failure warnings.");
    }

    [Fact]
    public async Task SweepAsync_StaleLeaseHasSensitiveContent_ContentIsNeverLogged()
    {
        // Arrange
        var leaseDir = Path.Combine(_tempDir, "zero-leases");
        Directory.CreateDirectory(leaseDir);

        // Create a file that mimics a stale lease with known content
        var stalePath = Path.Combine(leaseDir, "sealforge-token_pin-sensitive.lease");
        var sensitiveContent = "SUPER_SECRET_PIN_12345";
        await File.WriteAllTextAsync(stalePath, sensitiveContent);

        var logger = new TestLogger<SecretFileMaterializer>();
        var materializer = new SecretFileMaterializer(leaseDir, logger);

        // Act
        await materializer.SweepAsync();

        // Assert: file is deleted
        Assert.False(File.Exists(stalePath),
            "Stale lease file should be deleted.");

        // Verify log messages contain only the file name, never the content
        foreach (var entry in logger.Entries)
        {
            Assert.DoesNotContain(sensitiveContent, entry.Message);
            Assert.DoesNotContain("SUPER_SECRET", entry.Message);
        }

        // Verify log messages don't contain the full directory path
        foreach (var entry in logger.Entries)
        {
            Assert.DoesNotContain(_tempDir, entry.Message);
        }
    }

    [Fact]
    public async Task SweepAsync_MultipleStaleLeases_AllCleanedUp()
    {
        // Arrange: create multiple stale files
        var leaseDir = Path.Combine(_tempDir, "partial-leases");
        Directory.CreateDirectory(leaseDir);

        var file1 = Path.Combine(leaseDir, "sealforge-token_pin-first.lease");
        var file2 = Path.Combine(leaseDir, "sealforge-token_pin-second.lease");
        var file3 = Path.Combine(leaseDir, "sealforge-token_pin-third.lease");
        await File.WriteAllTextAsync(file1, "first-secret");
        await File.WriteAllTextAsync(file2, "second-secret");
        await File.WriteAllTextAsync(file3, "third-secret");

        var logger = new TestLogger<SecretFileMaterializer>();
        var materializer = new SecretFileMaterializer(leaseDir, logger);

        // Act
        await materializer.SweepAsync();

        // Assert: all files should be deleted
        Assert.False(File.Exists(file1),
            "First stale lease should be deleted.");
        Assert.False(File.Exists(file2),
            "Second stale lease should be deleted.");
        Assert.False(File.Exists(file3),
            "Third stale lease should be deleted.");
    }
}
