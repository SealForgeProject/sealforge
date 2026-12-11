namespace SealForge.Application.Interfaces;

/// <summary>
/// Provides short-lived, owner-only files for secrets that must be consumed by
/// an external process. Implementations must never return the secret value in a
/// DTO, log, audit record, or process argument.
/// </summary>
public interface ISecretFileLeaseProvider : ISecretFileMaterializer
{
    /// <summary>
    /// Decrypts/materializes the named secret into a short-lived file lease.
    /// The caller must dispose the lease as soon as the consumer exits.
    /// </summary>
    Task<SecretFileLease?> AcquireLeaseAsync(
        string secretName,
        Guid? registeredTokenId = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Returns sanitized metadata about the secret source. This method never
    /// returns file contents or a secret value.
    /// </summary>
    Task<SecretFileLeaseStatus> GetStatusAsync(
        string secretName,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes the stored secret material without touching the hardware token.
    /// </summary>
    Task<bool> ZeroizeAsync(
        string secretName,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Materializes a byte sequence into a short-lived, owner-only file lease.
/// This low-level contract is internal to the worker secret pipeline; callers
/// must zero their source buffer after the lease has been created.
/// </summary>
public interface ISecretFileMaterializer
{
    Task<SecretFileLease> MaterializeAsync(
        ReadOnlyMemory<byte> secret,
        string purpose,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Sanitized metadata for a secret-file source.
/// </summary>
public sealed record SecretFileLeaseStatus(
    bool Configured,
    bool Exists,
    bool Readable,
    bool OwnerOnly,
    bool HasContent,
    bool Available,
    bool IsEncryptedStore,
    bool IsZeroized,
    string? Source = null,
    string? FailureCode = null,
    bool IsPersistent = false);

/// <summary>
/// A short-lived path lease. The path contains secret material only for the
/// duration of the lease and is deleted during disposal.
/// </summary>
public sealed class SecretFileLease : IAsyncDisposable
{
    private readonly Func<string, CancellationToken, ValueTask>? _cleanup;
    private int _disposed;

    public SecretFileLease(
        string filePath,
        Func<string, CancellationToken, ValueTask>? cleanup = null)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            throw new ArgumentException("A lease file path is required.", nameof(filePath));

        FilePath = filePath;
        _cleanup = cleanup;
    }

    public string FilePath { get; }

    public string Path => FilePath;

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        if (_cleanup is not null)
            await _cleanup(FilePath, CancellationToken.None);
    }
}
