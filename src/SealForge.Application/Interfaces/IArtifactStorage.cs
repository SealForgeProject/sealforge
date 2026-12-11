namespace SealForge.Application.Interfaces;

/// <summary>
/// Abstraction for artifact storage. Domain stores neutral artifact references.
/// </summary>
public interface IArtifactStorage
{
    /// <summary>
    /// Store a file from sourcePath, returning an artifact reference.
    /// </summary>
    Task<string> StoreAsync(string sourcePath, string category, CancellationToken cancellationToken = default);

    /// <summary>
    /// Store a final output under a stable job-derived name so a recovery retry
    /// replaces the same reference instead of accumulating orphan outputs.
    /// </summary>
    Task<string> StoreForJobAsync(
        string sourcePath,
        string category,
        string jobKey,
        CancellationToken cancellationToken = default)
        => StoreAsync(sourcePath, category, cancellationToken);

    /// <summary>
    /// Remove an unpublished temporary output and any unreferenced final
    /// output for a failed/retried job.
    /// </summary>
    Task CleanupJobOutputsAsync(
        string jobKey,
        CancellationToken cancellationToken = default)
        => Task.CompletedTask;

    /// <summary>
    /// Delete output files older than the age that no durable job references.
    /// Attempt-unique output names mean a crash can leave an orphan.
    /// </summary>
    Task<int> CleanupAbandonedOutputsAsync(
        IReadOnlySet<string> activeReferences,
        TimeSpan minimumAge,
        CancellationToken cancellationToken = default)
        => Task.FromResult(0);

    /// <summary>
    /// Delete unreferenced input files older than the age. Prepared wizard
    /// uploads have no job row until the operator confirms, so the job-input
    /// cleanup cannot see them.
    /// </summary>
    Task<int> CleanupAbandonedInputsAsync(
        IReadOnlySet<string> activeReferences,
        TimeSpan minimumAge,
        CancellationToken cancellationToken = default,
        Func<string, CancellationToken, Task<bool>>? isReferenced = null)
        => Task.FromResult(0);

    /// <summary>
    /// Store an uploaded input stream, returning a neutral artifact reference.
    /// </summary>
    Task<string> StoreInputAsync(Stream stream, string fileName, CancellationToken cancellationToken = default);

    /// <summary>
    /// Prepare a stored artifact for processing by resolving its reference to a local filesystem path.
    /// The caller can use the returned path with scanner/signing/verification tools.
    /// </summary>
    Task<string> PrepareForProcessingAsync(string artifactReference, CancellationToken cancellationToken = default);

    /// <summary>
    /// Create a worker-private copy for a signing operation. The original path
    /// must not be handed to external tools after validation.
    /// </summary>
    Task<string> CreateProcessingCopyAsync(
        string artifactReference,
        string? processingKey = null,
        CancellationToken cancellationToken = default)
        => PrepareForProcessingAsync(artifactReference, cancellationToken);

    /// <summary>Delete a processing copy created by this storage instance.</summary>
    Task DeleteProcessingCopyAsync(string processingPath, CancellationToken cancellationToken = default)
        => Task.CompletedTask;

    /// <summary>
    /// Delete the job-keyed processing copy after the terminal job state is durable.
    /// Stale recovery depends on the copy surviving until this point.
    /// </summary>
    Task DeleteProcessingCopyForJobAsync(
        string artifactReference,
        string processingKey,
        CancellationToken cancellationToken = default)
        => Task.CompletedTask;

    /// <summary>
    /// Retrieve a stored artifact as a stream.
    /// </summary>
    Task<Stream> RetrieveAsync(string artifactReference, CancellationToken cancellationToken = default);

    /// <summary>
    /// Delete a stored artifact by reference.
    /// </summary>
    Task DeleteAsync(string artifactReference, CancellationToken cancellationToken = default);

    /// <summary>
    /// Delete the original input file after processing.
    /// </summary>
    Task DeleteInputAsync(string inputPath, CancellationToken cancellationToken = default);

    /// <summary>
    /// Returns the available free space (in bytes) under the storage directory/volume.
    /// Returns long.MaxValue if the free space cannot be determined.
    /// </summary>
    Task<long> GetAvailableFreeSpaceAsync(CancellationToken cancellationToken = default);
}
