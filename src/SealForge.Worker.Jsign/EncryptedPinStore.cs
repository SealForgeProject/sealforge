using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Configuration for the worker-owned encrypted PIN blob and RAM-backed lease
/// directory. Persisting the RSA key is opt-in and follows the active registered token.
/// </summary>
public sealed class EncryptedPinStoreOptions
{
    public string BlobPath { get; init; } = "/var/lib/sealforge/pin/encrypted-pin.blob";

    /// <summary>
    /// Durable zeroization marker. Production points this at a volume separate
    /// from the PIN blob so a failed delete/truncate on the PIN volume cannot
    /// also lose the fail-closed marker.
    /// </summary>
    public string? ZeroizedMarkerPath { get; init; }

    public string? KeyPath { get; init; }

    /// <summary>
    /// Optional marker in a third, worker-private volume. It keeps a failed
    /// pin-store/pin-state zeroization durable without trusting either volume.
    /// </summary>
    public string? FallbackZeroizedMarkerPath { get; init; }

    public string LeaseDirectory { get; init; } = "/dev/shm/sealforge-leases";

    public bool PersistKey { get; init; }
}

/// <summary>
/// RSA-OAEP + AES-GCM encrypted PIN store.
///
/// The browser generates a random AES-256 key, encrypts the PIN with AES-GCM,
/// and wraps that AES key with this worker's RSA-2048 public key. AES-GCM's
/// authentication tag detects tampering; RSA-OAEP protects the wrapped key.
/// Only the public SPKI key crosses the worker boundary. By default the private
/// key stays in this process memory for the lifetime of the worker. When the
/// registered token enables PIN persistence, the PKCS#8 private key is kept
/// in the worker-owned secret volume with owner-read-only permissions.
/// </summary>
public sealed class EncryptedPinStore : IEncryptedPinStore, IDisposable
{
    private const int CurrentBlobVersion = 1;
    private const int AesKeySizeBytes = 32;
    private const int GcmNonceSizeBytes = 12;
    private const int GcmTagSizeBytes = 16;
    private const int MaxBlobBytes = 128 * 1024;
    private const int MaxPrivateKeyBytes = 64 * 1024;
    private const string SecretName = "token_pin";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false
    };

    private readonly WorkerTokenConfigurationResolver? _configurationResolver;
    private readonly string _blobPath;
    private readonly string _blobDirectory;
    private readonly string _zeroizedMarkerPath;
    private readonly string _pendingActivationMarkerPath;
    private readonly string? _fallbackZeroizedMarkerPath;
    private readonly string _keyPath;
    private readonly string _keyDirectory;
    private readonly bool _defaultPersistKey;
    private readonly SecretFileMaterializer _materializer;
    private readonly object _sync = new();
    private readonly SemaphoreSlim _stateGate = new(1, 1);
    private RSA? _privateKey;
    private PinPublicKeyResponse? _publicKey;
    private bool _persistKeyEnabled;
    private bool _initialized;
    private bool _zeroized;
    private bool _disposed;

    public EncryptedPinStore(
        EncryptedPinStoreOptions options,
        WorkerTokenConfigurationResolver? configurationResolver = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.BlobPath))
            throw new ArgumentException("An encrypted PIN blob path is required.", nameof(options));
        if (string.IsNullOrWhiteSpace(options.LeaseDirectory))
            throw new ArgumentException("A secret lease directory is required.", nameof(options));

        _blobPath = Path.GetFullPath(options.BlobPath);
        _zeroizedMarkerPath = Path.GetFullPath(
            string.IsNullOrWhiteSpace(options.ZeroizedMarkerPath)
                ? _blobPath + ".zeroized"
                : options.ZeroizedMarkerPath);
        _pendingActivationMarkerPath = _zeroizedMarkerPath + ".pending";
        if (string.Equals(_zeroizedMarkerPath, _blobPath, StringComparison.Ordinal))
            throw new ArgumentException(
                "The zeroization marker must use a path separate from the PIN blob.",
                nameof(options));
        var markerDirectory = Path.GetDirectoryName(_zeroizedMarkerPath)
            ?? throw new ArgumentException(
                "The zeroization marker path must include a directory.",
                nameof(options));
        _fallbackZeroizedMarkerPath = string.IsNullOrWhiteSpace(options.FallbackZeroizedMarkerPath)
            ? null
            : Path.GetFullPath(options.FallbackZeroizedMarkerPath);
        if (_fallbackZeroizedMarkerPath is not null)
        {
            if (string.Equals(_fallbackZeroizedMarkerPath, _blobPath, StringComparison.Ordinal) ||
                string.Equals(_fallbackZeroizedMarkerPath, _zeroizedMarkerPath, StringComparison.Ordinal))
                throw new ArgumentException(
                    "The fallback zeroization marker must use a separate path.",
                    nameof(options));
            var fallbackDirectory = Path.GetDirectoryName(_fallbackZeroizedMarkerPath)
                ?? throw new ArgumentException(
                    "The fallback zeroization marker path must include a directory.",
                    nameof(options));
            Directory.CreateDirectory(fallbackDirectory);
            EnsureUnixMode(
                fallbackDirectory,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        _blobDirectory = Path.GetDirectoryName(_blobPath)
            ?? throw new ArgumentException("The encrypted PIN blob path must include a directory.", nameof(options));
        _keyPath = Path.GetFullPath(
            string.IsNullOrWhiteSpace(options.KeyPath)
                ? Path.Combine(_blobDirectory, "private-key.der")
                : options.KeyPath);
        _keyDirectory = Path.GetDirectoryName(_keyPath)
            ?? throw new ArgumentException("The private key path must include a directory.", nameof(options));
        _defaultPersistKey = options.PersistKey;
        _configurationResolver = configurationResolver;
        Directory.CreateDirectory(_blobDirectory);
        EnsureUnixMode(
            _blobDirectory,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        Directory.CreateDirectory(markerDirectory);
        EnsureUnixMode(
            markerDirectory,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        MigrateLegacyZeroizedMarker();
        Directory.CreateDirectory(_keyDirectory);
        EnsureUnixMode(
            _keyDirectory,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        _materializer = new SecretFileMaterializer(options.LeaseDirectory);
    }

    public PinPublicKeyResponse PublicKey
    {
        get
        {
            EnsureReadySynchronously();
            return _publicKey!;
        }
    }

    public async Task StoreEncryptedBlobAsync(
        EncryptedPinBlob blob,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(blob);
        cancellationToken.ThrowIfCancellationRequested();
        await _stateGate.WaitAsync(cancellationToken);
        try
        {
            await EnsureReadyCoreAsync(cancellationToken);
            await StoreEncryptedBlobCoreAsync(blob, cancellationToken);
        }
        finally
        {
            _stateGate.Release();
        }
    }

    private async Task StoreEncryptedBlobCoreAsync(
        EncryptedPinBlob blob,
        CancellationToken cancellationToken)
    {
        ValidateEnvelope(blob);
        var plaintext = DecryptEnvelope(blob);
        try
        {
            var serialized = JsonSerializer.SerializeToUtf8Bytes(blob, JsonOptions);
            try
            {
                // A pending activation record blocks access until the marker
                // cleanup and the final blob publish both succeed.
                if (!TryWriteZeroizedMarkerFile(_pendingActivationMarkerPath) ||
                    !TryGetPathState(_pendingActivationMarkerPath, out var markerExists, out _) ||
                    !markerExists)
                    throw new InvalidOperationException(
                        "The PIN activation marker could not be persisted.");

                var pendingBlobPath = _blobPath + ".pending";
                await WriteAtomicallyAsync(serialized, pendingBlobPath, cancellationToken);
                if (!TrySyncDirectory(_blobDirectory))
                    throw new InvalidOperationException(
                        "The pending PIN blob directory could not be synchronized.");

                TryDelete(_zeroizedMarkerPath);
                TryDelete(_blobPath + ".zeroized");
                TryDelete(_keyPath + ".zeroized");
                if (_fallbackZeroizedMarkerPath is not null)
                    TryDelete(_fallbackZeroizedMarkerPath);
                if (PathExistsOrUnreadable(_zeroizedMarkerPath) ||
                    PathExistsOrUnreadable(_blobPath + ".zeroized") ||
                    PathExistsOrUnreadable(_keyPath + ".zeroized") ||
                    (_fallbackZeroizedMarkerPath is not null &&
                     PathExistsOrUnreadable(_fallbackZeroizedMarkerPath)) ||
                    !TrySyncDirectory(_blobDirectory) ||
                    !TrySyncDirectory(Path.GetDirectoryName(_zeroizedMarkerPath)!) ||
                    !TrySyncDirectory(_keyDirectory) ||
                    (_fallbackZeroizedMarkerPath is not null &&
                     !TrySyncDirectory(Path.GetDirectoryName(_fallbackZeroizedMarkerPath)!)))
                    throw new InvalidOperationException(
                        "PIN zeroization markers could not be cleared durably; the new PIN was not activated.");

                if (!TryGetPathState(
                        _pendingActivationMarkerPath, out markerExists, out _) || !markerExists)
                {
                    RestoreActivationBarrier();
                    throw new InvalidOperationException(
                        "The PIN activation marker disappeared before publication.");
                }

                if (File.Exists(pendingBlobPath) && IsSymlink(pendingBlobPath))
                    throw new InvalidOperationException("Encrypted PIN blob symlinks are not allowed.");
                File.Move(pendingBlobPath, _blobPath, overwrite: true);
                EnsureUnixMode(_blobPath, UnixFileMode.UserRead);
                if (!TrySyncDirectory(_blobDirectory))
                {
                    RestoreActivationBarrier();
                    throw new InvalidOperationException(
                        "The final PIN blob directory could not be synchronized.");
                }

                if (!TryGetPathState(
                        _pendingActivationMarkerPath, out markerExists, out _) || !markerExists)
                {
                    RestoreActivationBarrier();
                    throw new InvalidOperationException(
                        "The PIN activation marker disappeared before activation.");
                }

                if (!TryUnlinkPendingActivationMarker() ||
                    !TrySyncDirectory(Path.GetDirectoryName(_pendingActivationMarkerPath)!))
                {
                    RestoreActivationBarrier();
                    throw new InvalidOperationException(
                        "The PIN activation marker could not be removed durably; the new PIN was not activated.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(serialized);
            }

            lock (_sync)
            {
                _zeroized = false;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Validates and stages a PIN blob for a later atomic activation. The active
    /// blob, its zeroization markers, and the active lease are untouched.
    /// </summary>
    public async Task PrepareEncryptedBlobAsync(
        EncryptedPinBlob blob,
        Guid migrationId,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(blob);
        if (migrationId == Guid.Empty)
            throw new ArgumentException("A migration identifier is required.", nameof(migrationId));
        cancellationToken.ThrowIfCancellationRequested();
        await _stateGate.WaitAsync(cancellationToken);
        try
        {
            await EnsureReadyCoreAsync(cancellationToken);
            ValidateEnvelope(blob);
            var plaintext = DecryptEnvelope(blob);
            try
            {
                var serialized = JsonSerializer.SerializeToUtf8Bytes(blob, JsonOptions);
                try
                {
                    var preparedPath = PreparedBlobPath(migrationId);
                    await WriteAtomicallyAsync(serialized, preparedPath, cancellationToken);
                    if (!TrySyncDirectory(_blobDirectory))
                        throw new InvalidOperationException(
                            "The prepared PIN blob directory could not be synchronized.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(serialized);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            _stateGate.Release();
        }
    }

    /// <summary>
    /// Publishes the staged migration PIN through the same activation barrier as
    /// the normal store path. The database must already point at the new token.
    /// </summary>
    public async Task ActivatePreparedBlobAsync(
        Guid migrationId,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        if (migrationId == Guid.Empty)
            throw new ArgumentException("A migration identifier is required.", nameof(migrationId));
        cancellationToken.ThrowIfCancellationRequested();
        await _stateGate.WaitAsync(cancellationToken);
        try
        {
            await EnsureReadyCoreAsync(cancellationToken);
            // Migration clears the active blob before committing the database.
            // If a PIN appeared after that, another operation won the race and
            // this staged blob must not overwrite it.
            if (!TryGetPathState(_blobPath, out var activeExists, out _))
                throw new InvalidOperationException(
                    "The active PIN blob state could not be read.");
            if (activeExists)
                throw new InvalidOperationException(
                    "An active PIN was stored by another operation. Activation was not applied.");
            var preparedPath = PreparedBlobPath(migrationId);
            if (!TryGetPathState(preparedPath, out var exists, out _) || !exists)
                throw new InvalidOperationException("No prepared PIN blob is available.");
            if (IsSymlink(preparedPath))
                throw new InvalidOperationException("Encrypted PIN blob symlinks are not allowed.");

            var bytes = await File.ReadAllBytesAsync(preparedPath, cancellationToken);
            try
            {
                var blob = JsonSerializer.Deserialize<EncryptedPinBlob>(bytes, JsonOptions)
                    ?? throw new InvalidOperationException("The prepared PIN blob is invalid.");
                await StoreEncryptedBlobCoreAsync(blob, cancellationToken);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }

            // The active PIN is already published. A leftover encrypted staged
            // copy is inert and is removed by the next prepare/discard/zeroize;
            // it must not turn a successful activation into a failure.
            TryDeleteFileStrict(preparedPath);
        }
        finally
        {
            _stateGate.Release();
        }
    }

    /// <summary>Removes a staged migration PIN without touching the active blob.</summary>
    public async Task DiscardPreparedBlobAsync(
        Guid migrationId,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        if (migrationId == Guid.Empty)
            throw new ArgumentException("A migration identifier is required.", nameof(migrationId));
        cancellationToken.ThrowIfCancellationRequested();
        await _stateGate.WaitAsync(cancellationToken);
        try
        {
            var preparedPath = PreparedBlobPath(migrationId);
            if (!TryDeleteFileStrict(preparedPath))
                throw new InvalidOperationException(
                    "The prepared PIN blob could not be removed.");
        }
        finally
        {
            _stateGate.Release();
        }
    }

    /// <summary>
    /// Removes the active PIN blob while keeping the encryption key. A prepared
    /// blob encrypted under that key can still be activated; until then leases
    /// fail closed instead of returning the previous token's PIN.
    /// </summary>
    public async Task InvalidateActiveBlobAsync(
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        await _stateGate.WaitAsync(cancellationToken);
        try
        {
            if (IsSymlink(_blobPath))
                throw new InvalidOperationException(
                    "The active PIN blob symlink is not allowed.");
            if (!TryDeleteFileStrict(_blobPath))
                throw new InvalidOperationException(
                    "The active PIN blob could not be removed.");
        }
        finally
        {
            _stateGate.Release();
        }
    }

    public async Task<SecretFileLease> MaterializeEncryptedBlobAsync(
        EncryptedPinBlob blob,
        string purpose,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(blob);
        ArgumentException.ThrowIfNullOrWhiteSpace(purpose);
        cancellationToken.ThrowIfCancellationRequested();
        await _stateGate.WaitAsync(cancellationToken);
        try
        {
            await EnsureReadyCoreAsync(cancellationToken);
            ValidateEnvelope(blob);
            var plaintext = DecryptEnvelope(blob);
            try
            {
                return await _materializer.MaterializeAsync(
                    plaintext,
                    purpose,
                    cancellationToken);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            _stateGate.Release();
        }
    }

    public async Task<SecretFileLease?> AcquireLeaseAsync(
        string secretName,
        Guid? registeredTokenId = null,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureReadyAsync(cancellationToken);
        if (!string.Equals(secretName, SecretName, StringComparison.Ordinal))
            return null;

        if (IsZeroized())
            return null;

        if (!TryReadStoredBlob(out var blob))
            return null;

        // A PIN provisioned for one registration must not be offered to a job
        // bound to a different token. Unbound blobs remain valid for initial
        // enrollment and for upgrades from earlier releases.
        if (blob.RegisteredTokenId is { } boundTokenId &&
            registeredTokenId is { } expectedTokenId &&
            boundTokenId != expectedTokenId)
            return null;

        if (IsZeroized())
            return null;

        var plaintext = DecryptEnvelope(blob);
        try
        {
            return await _materializer.MaterializeAsync(plaintext, secretName, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public async Task<SecretFileLeaseStatus> GetStatusAsync(
        string secretName,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        await EnsureReadyAsync(cancellationToken);
        if (!string.Equals(secretName, SecretName, StringComparison.Ordinal))
        {
            return new SecretFileLeaseStatus(
                false, false, false, false, false, false, true, false,
                "encrypted-blob", "UNKNOWN_SECRET", _persistKeyEnabled);
        }

        var zeroized = IsZeroized();

        if (!File.Exists(_blobPath))
        {
            return new SecretFileLeaseStatus(
                true, false, false, false, false, false, true, zeroized,
                "encrypted-blob", zeroized ? "PIN_ZEROIZED" : "BLOB_MISSING", _persistKeyEnabled);
        }

        try
        {
            if (IsSymlink(_blobPath))
            {
                return new SecretFileLeaseStatus(
                    true, true, false, false, false, false, true, zeroized,
                    "encrypted-blob", "SYMLINK_NOT_ALLOWED", _persistKeyEnabled);
            }

            var info = new FileInfo(_blobPath);
            var ownerOnly = IsOwnerOnly(info);
            var readable = false;
            var hasContent = info.Length > 0 && info.Length <= MaxBlobBytes;
            EncryptedPinBlob? blob = null;

            if (hasContent)
            {
                await using var stream = new FileStream(
                    _blobPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read,
                    bufferSize: 4096,
                    options: FileOptions.SequentialScan | FileOptions.Asynchronous);
                using var memory = new MemoryStream();
                await stream.CopyToAsync(memory, cancellationToken);
                readable = true;
                blob = JsonSerializer.Deserialize<EncryptedPinBlob>(memory.ToArray(), JsonOptions);
            }

            var available = !zeroized && ownerOnly && readable && blob is not null;
            if (available)
            {
                try
                {
                    var plaintext = DecryptEnvelope(blob!);
                    CryptographicOperations.ZeroMemory(plaintext);
                }
                catch (CryptographicException)
                {
                    available = false;
                }
                catch (FormatException)
                {
                    available = false;
                }
                catch (InvalidOperationException)
                {
                    available = false;
                }
            }

            return new SecretFileLeaseStatus(
                Configured: true,
                Exists: true,
                Readable: readable,
                OwnerOnly: ownerOnly,
                HasContent: hasContent,
                Available: available,
                IsEncryptedStore: true,
                IsZeroized: zeroized,
                Source: "encrypted-blob",
                FailureCode: available
                    ? null
                    : zeroized
                        ? "PIN_ZEROIZED"
                        : "BLOB_INVALID_OR_TAMPERED",
                IsPersistent: _persistKeyEnabled);
        }
        catch (JsonException)
        {
            return new SecretFileLeaseStatus(
                true, true, true, IsOwnerOnly(new FileInfo(_blobPath)), true, false,
                true, zeroized, "encrypted-blob", "BLOB_INVALID_OR_TAMPERED", _persistKeyEnabled);
        }
        catch (UnauthorizedAccessException)
        {
            return new SecretFileLeaseStatus(
                true, true, false, false, false, false, true, zeroized,
                "encrypted-blob", "BLOB_NOT_READABLE", _persistKeyEnabled);
        }
        catch (IOException)
        {
            return new SecretFileLeaseStatus(
                true, true, false, false, false, false, true, zeroized,
                "encrypted-blob", "BLOB_NOT_READABLE", _persistKeyEnabled);
        }
    }

    public async Task<bool> ZeroizeAsync(
        string secretName,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        cancellationToken.ThrowIfCancellationRequested();
        if (!string.Equals(secretName, SecretName, StringComparison.Ordinal))
            return true;

        // Serialize against key generation/persistence and close the in-memory
        // barrier first. Zeroization must not depend on a database-backed
        // PIN-persistence lookup or on successful key setup.
        await _stateGate.WaitAsync(cancellationToken);
        try
        {
            lock (_sync)
            {
                _zeroized = true;
            }

            var removed = true;
        if (!TryGetPathState(_blobPath, out var blobExists, out _))
        {
            // Do not report success when the blob's existence cannot be proven.
            removed = false;
        }
        else if (blobExists)
        {
            try
            {
                if (IsSymlink(_blobPath))
                {
                    removed = false;
                }
                else
                {
                    File.Delete(_blobPath);
                    removed = TryGetPathState(_blobPath, out var stillExists, out _) &&
                        !stillExists && TrySyncDirectory(_blobDirectory);
                }
            }
            catch (IOException)
            {
                removed = TryTruncateBlob();
            }
            catch (UnauthorizedAccessException)
            {
                removed = TryTruncateBlob();
            }
            }

            // Remove unpublished/partial encrypted PIN and key material.
            // A crash can leave these files even though finally did not run.
            removed = TryDeleteFileStrict(_blobPath + ".pending") && removed;
            removed = TryDeleteFileStrict(_blobPath + ".migration.pending") && removed;
            removed = TryDeleteTemporaryFiles(
                _blobDirectory, "*.migration.pending.*") && removed;
            removed = TryDeleteTemporaryFiles(
                _blobDirectory, ".encrypted-pin-*.tmp") && removed;
            removed = TryDeleteTemporaryFiles(
                _keyDirectory, ".private-key-*.tmp") && removed;

            if (!removed && !TryWriteZeroizedMarker())
            {
                var keyDestroyed = TryDestroyPersistedKeyForZeroize();
                if (keyDestroyed)
                {
                    InvalidateInMemoryKey();
                }
                else
                {
                    // pin-state and the key store both refused the primary
                    // zeroization. Leave markers in every independent worker
                    // area; processing is not the PIN or pin-state volume.
                    TryWriteLegacyZeroizedMarker();
                    TryWriteKeyZeroizedMarker();
                    TryWriteFallbackZeroizedMarker();
                }
            }

            removed = TrySyncDirectory(_blobDirectory) &&
                TrySyncDirectory(_keyDirectory) &&
                removed;
            return removed;
        }
        finally
        {
            _stateGate.Release();
        }
    }

    public Task<SecretFileLease> MaterializeAsync(
        ReadOnlyMemory<byte> secret,
        string purpose,
        CancellationToken cancellationToken = default)
        => _materializer.MaterializeAsync(secret, purpose, cancellationToken);

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _privateKey?.Dispose();
        _stateGate.Dispose();
    }

    private void EnsureReadySynchronously()
    {
        ThrowIfDisposed();
        EnsureReadyAsync(CancellationToken.None).GetAwaiter().GetResult();
    }

    private async Task EnsureReadyAsync(CancellationToken cancellationToken)
    {
        ThrowIfDisposed();

        await _stateGate.WaitAsync(cancellationToken);
        try
        {
            await EnsureReadyCoreAsync(cancellationToken);
        }
        finally
        {
            _stateGate.Release();
        }
    }

    private async Task EnsureReadyCoreAsync(CancellationToken cancellationToken)
    {
        // Read and apply policy under the same gate; a stale concurrent read
        // cannot overwrite newer policy.
        var persistKey = _configurationResolver is null
            ? _defaultPersistKey
            : await _configurationResolver.ReadPinPersistencePolicyAsync(cancellationToken);
        if (!_initialized)
        {
            await InitializeKeyAsync(persistKey, cancellationToken);
        }
        else if (_persistKeyEnabled != persistKey)
        {
            await SetPersistenceModeAsync(persistKey, cancellationToken);
        }
    }

    private async Task InitializeKeyAsync(
        bool persistKey,
        CancellationToken cancellationToken)
    {
        var persistedKey = persistKey ? TryLoadPersistedKey() : null;
        var loadedPersistedKey = persistedKey is not null;

        if (!loadedPersistedKey)
        {
            // A stale key file must never survive an opt-out or a failed load.
            DeletePersistedKey();
            persistedKey = RSA.Create(2048);
        }

        var candidateKey = persistedKey!;
        _privateKey = candidateKey;
        try
        {
            UpdatePublicKey();
            if (persistKey && !loadedPersistedKey)
                await PersistPrivateKeyAsync(cancellationToken);

            _persistKeyEnabled = persistKey;
            _initialized = true;
        }
        catch
        {
            candidateKey.Dispose();
            _privateKey = null;
            _publicKey = null;
            _persistKeyEnabled = false;
            _initialized = false;
            throw;
        }
    }

    private async Task SetPersistenceModeAsync(
        bool persistKey,
        CancellationToken cancellationToken)
    {
        if (persistKey)
        {
            await PersistPrivateKeyAsync(cancellationToken);
        }
        else
        {
            DeletePersistedKey();
        }

        _persistKeyEnabled = persistKey;
    }

    private void DeletePersistedKey()
    {
        if (Directory.Exists(_keyPath))
            throw new InvalidOperationException("Persisted PIN private key path is a directory.");

        if (!File.Exists(_keyPath))
            return;

        File.Delete(_keyPath);
        if (File.Exists(_keyPath))
            throw new IOException("Persisted PIN private key could not be removed.");
    }

    private void UpdatePublicKey()
    {
        var publicKey = _privateKey!.ExportSubjectPublicKeyInfo();
        try
        {
            var keyId = Convert.ToHexString(SHA256.HashData(publicKey))[..16];
            _publicKey = new PinPublicKeyResponse(
                KeyId: keyId,
                Algorithm: "RSA-OAEP-SHA256",
                KeySizeBits: _privateKey.KeySize,
                PublicKeySpkiBase64: Convert.ToBase64String(publicKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKey);
        }
    }

    private RSA? TryLoadPersistedKey()
    {
        RSA? key = null;
        try
        {
            if (!File.Exists(_keyPath) || IsSymlink(_keyPath))
                return null;

            var info = new FileInfo(_keyPath);
            if (info.Length <= 0 || info.Length > MaxPrivateKeyBytes || !IsOwnerReadOnly(info))
                return null;

            var bytes = File.ReadAllBytes(_keyPath);
            try
            {
                key = RSA.Create();
                key.ImportPkcs8PrivateKey(bytes, out _);
                return key;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        catch (CryptographicException)
        {
            key?.Dispose();
            return null;
        }
        catch (IOException)
        {
            key?.Dispose();
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            key?.Dispose();
            return null;
        }
    }

    private async Task PersistPrivateKeyAsync(CancellationToken cancellationToken)
    {
        var bytes = _privateKey!.ExportPkcs8PrivateKey();
        try
        {
            await WritePrivateKeyAtomicallyAsync(bytes, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private async Task WriteAtomicallyAsync(
        byte[] serialized,
        string destinationPath,
        CancellationToken cancellationToken)
    {
        if (serialized.Length > MaxBlobBytes)
            throw new InvalidOperationException("Encrypted PIN blob is too large.");

        var temporaryPath = Path.Combine(
            _blobDirectory,
            $".encrypted-pin-{Guid.NewGuid():N}.tmp");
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

            await using (var stream = new FileStream(temporaryPath, streamOptions))
            {
                await stream.WriteAsync(serialized, cancellationToken);
                await stream.FlushAsync(cancellationToken);
                stream.Flush(flushToDisk: true);
            }

            // Re-verify after write; belt-and-suspenders.
            EnsureUnixMode(temporaryPath, UnixFileMode.UserRead);
            if (File.Exists(destinationPath) && IsSymlink(destinationPath))
                throw new InvalidOperationException("Encrypted PIN blob symlinks are not allowed.");
            File.Move(temporaryPath, destinationPath, overwrite: true);
            EnsureUnixMode(destinationPath, UnixFileMode.UserRead);
        }
        finally
        {
            TryDelete(temporaryPath);
        }
    }

    private async Task WritePrivateKeyAtomicallyAsync(
        byte[] serialized,
        CancellationToken cancellationToken)
    {
        if (serialized.Length <= 0 || serialized.Length > MaxPrivateKeyBytes)
            throw new InvalidOperationException("Persisted PIN private key is invalid.");

        var temporaryPath = Path.Combine(
            _keyDirectory,
            $".private-key-{Guid.NewGuid():N}.tmp");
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

            await using (var stream = new FileStream(temporaryPath, streamOptions))
            {
                await stream.WriteAsync(serialized, cancellationToken);
                await stream.FlushAsync(cancellationToken);
                stream.Flush(flushToDisk: true);
            }

            EnsureUnixMode(temporaryPath, UnixFileMode.UserRead);
            if (File.Exists(_keyPath) && IsSymlink(_keyPath))
                throw new InvalidOperationException("Persisted PIN private key symlinks are not allowed.");
            File.Move(temporaryPath, _keyPath, overwrite: true);
            EnsureUnixMode(_keyPath, UnixFileMode.UserRead);
        }
        finally
        {
            TryDelete(temporaryPath);
        }
    }

    private EncryptedPinBlob? ReadStoredBlob()
    {
        if (!File.Exists(_blobPath) || IsSymlink(_blobPath))
            return null;
        var info = new FileInfo(_blobPath);
        if (info.Length <= 0 || info.Length > MaxBlobBytes || !IsOwnerOnly(info))
            return null;

        var bytes = File.ReadAllBytes(_blobPath);
        try
        {
            return JsonSerializer.Deserialize<EncryptedPinBlob>(bytes, JsonOptions);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private bool IsZeroized()
    {
        lock (_sync)
        {
            if (_zeroized)
                return true;
        }

        return PathExistsOrUnreadable(_zeroizedMarkerPath) ||
            PathExistsOrUnreadable(_pendingActivationMarkerPath) ||
            PathExistsOrUnreadable(_blobPath + ".zeroized") ||
            PathExistsOrUnreadable(_keyPath + ".zeroized") ||
            (_fallbackZeroizedMarkerPath is not null &&
             PathExistsOrUnreadable(_fallbackZeroizedMarkerPath));
    }

    private void MigrateLegacyZeroizedMarker()
    {
        var legacyPath = _blobPath + ".zeroized";
        if (string.Equals(legacyPath, _zeroizedMarkerPath, StringComparison.Ordinal) ||
            !File.Exists(legacyPath) || File.Exists(_zeroizedMarkerPath))
            return;
        if (IsSymlink(legacyPath))
            throw new InvalidOperationException("The legacy PIN zeroization marker is a symlink.");

        try
        {
            File.Copy(legacyPath, _zeroizedMarkerPath);
            EnsureUnixMode(_zeroizedMarkerPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            TryDelete(legacyPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException(
                "The legacy PIN zeroization marker could not be migrated to the pin-state volume.",
                ex);
        }
    }

    private bool TryDestroyPersistedKeyForZeroize()
    {
        var probed = TryGetPathState(_keyPath, out var exists, out _);
        if (probed && !exists)
            return true;
        if (probed && IsSymlink(_keyPath))
            return false;

        try
        {
            File.Delete(_keyPath);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        if (TryGetPathState(_keyPath, out exists, out _) && !exists)
            return TrySyncDirectory(_keyDirectory);

        return TryTruncateFileNoFollow(_keyPath, _keyDirectory);
    }

    private bool TryTruncateBlob()
        => TryTruncateFileNoFollow(_blobPath, _blobDirectory);

    private static bool TryTruncateFileNoFollow(string path, string directory)
    {
        if (!OperatingSystem.IsLinux())
        {
            try
            {
                using var stream = new FileStream(
                    path, FileMode.Truncate, FileAccess.Write, FileShare.None);
                stream.SetLength(0);
                stream.Flush(flushToDisk: true);
                return TrySyncDirectory(directory);
            }
            catch (IOException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
        }

        // O_NOFOLLOW blocks symlink redirection; O_NONBLOCK prevents a FIFO
        // from stalling PIN processing during the truncate.
        var fd = open(path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0)
            return false;
        try
        {
            if (ftruncate(fd, 0) != 0 || fsync(fd) != 0)
                return false;
        }
        finally
        {
            close(fd);
        }
        return TrySyncDirectory(directory);
    }

    private static bool TryDeleteFileStrict(string path)
    {
        if (!TryGetPathState(path, out var exists, out _))
            return false;
        if (!exists)
            return true;

        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }

        if (!TryGetPathState(path, out exists, out _) || exists)
            return false;
        var directory = Path.GetDirectoryName(path);
        return directory is null || TrySyncDirectory(directory);
    }

    private string PreparedBlobPath(Guid migrationId) =>
        _blobPath + ".migration.pending." + migrationId.ToString("N");

    private static bool TryDeleteTemporaryFiles(string directory, string pattern)
    {
        try
        {
            var deleted = false;
            foreach (var file in Directory.EnumerateFiles(
                         directory, pattern, SearchOption.TopDirectoryOnly))
            {
                File.Delete(file);
                deleted = true;
            }
            return !deleted || TrySyncDirectory(directory);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    private void InvalidateInMemoryKey()
    {
        lock (_sync)
        {
            _privateKey?.Dispose();
            _privateKey = null;
            _publicKey = null;
            _initialized = false;
        }
    }

    private bool TryUnlinkPendingActivationMarker()
    {
        if (!OperatingSystem.IsLinux())
        {
            try
            {
                File.Delete(_pendingActivationMarkerPath);
                return true;
            }
            catch (IOException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
        }

        return unlink(_pendingActivationMarkerPath) == 0;
    }

    private void RestoreActivationBarrier()
    {
        if (!TryWriteZeroizedMarkerFile(_pendingActivationMarkerPath))
        {
            TryWriteLegacyZeroizedMarker();
            TryWriteKeyZeroizedMarker();
            TryWriteFallbackZeroizedMarker();
        }
        lock (_sync)
        {
            _zeroized = true;
        }
    }

    private void TryWriteLegacyZeroizedMarker()
        => TryWriteZeroizedMarkerFile(_blobPath + ".zeroized");

    private void TryWriteKeyZeroizedMarker()
        => TryWriteZeroizedMarkerFile(_keyPath + ".zeroized");

    private void TryWriteFallbackZeroizedMarker()
    {
        if (_fallbackZeroizedMarkerPath is not null)
            TryWriteZeroizedMarkerFile(_fallbackZeroizedMarkerPath);
    }

    private static bool PathExistsOrUnreadable(string path)
        => !TryGetPathState(path, out var exists, out _) || exists;

    private static bool TryGetPathState(string path, out bool exists, out bool inaccessible)
    {
        exists = false;
        inaccessible = false;
        try
        {
            if (File.Exists(path) || Directory.Exists(path))
            {
                exists = true;
                return true;
            }

            // File.Exists and Directory.Exists swallow access errors. Probe the
            // attributes to distinguish a genuinely absent path from a denied
            // stat; a denied path must never be treated as "not there".
            try
            {
                _ = File.GetAttributes(path);
                exists = true;
                return true;
            }
            catch (FileNotFoundException)
            {
                return true;
            }
            catch (DirectoryNotFoundException)
            {
                return true;
            }
        }
        catch (UnauthorizedAccessException)
        {
            inaccessible = true;
            return false;
        }
        catch (IOException)
        {
            inaccessible = true;
            return false;
        }
    }

    private static bool TryWriteZeroizedMarkerFile(string path)
    {
        try
        {
            if (IsSymlink(path))
                return false;
            using (var stream = new FileStream(
                       path, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                stream.Write("zeroized"u8);
                stream.Flush(flushToDisk: true);
            }
            EnsureUnixMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var directory = Path.GetDirectoryName(path);
            return directory is null || TrySyncDirectory(directory);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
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

    private const int O_WRONLY = 1;
    private const int O_NONBLOCK = 0x800;
    private static readonly int O_NOFOLLOW =
        RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? 0x8000 : 0x20000;

    [DllImport("libc", SetLastError = true)]
    private static extern int open(string pathname, int flags);

    [DllImport("libc", SetLastError = true)]
    private static extern int ftruncate(int fd, long length);

    [DllImport("libc", SetLastError = true)]
    private static extern int unlink(string pathname);

    [DllImport("libc", SetLastError = true)]
    private static extern int fsync(int fd);

    [DllImport("libc", SetLastError = true)]
    private static extern int close(int fd);

    private bool TryWriteZeroizedMarker()
    {
        var directory = Path.GetDirectoryName(_zeroizedMarkerPath)!;
        var temporaryPath = Path.Combine(directory, $".zeroized-{Guid.NewGuid():N}.tmp");
        try
        {
            using (var stream = new FileStream(
                       temporaryPath,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None))
            {
                stream.Write("zeroized"u8);
                stream.Flush(flushToDisk: true);
            }

            EnsureUnixMode(temporaryPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(temporaryPath, _zeroizedMarkerPath, overwrite: true);
            EnsureUnixMode(_zeroizedMarkerPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            return TrySyncDirectory(directory);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        finally
        {
            TryDelete(temporaryPath);
        }
    }

    private bool TryReadStoredBlob(out EncryptedPinBlob blob)
    {
        try
        {
            var candidate = ReadStoredBlob();
            if (candidate is null)
            {
                blob = null!;
                return false;
            }

            ValidateEnvelope(candidate);
            blob = candidate;
            return true;
        }
        catch (IOException)
        {
            blob = null!;
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            blob = null!;
            return false;
        }
        catch (JsonException)
        {
            blob = null!;
            return false;
        }
        catch (FormatException)
        {
            blob = null!;
            return false;
        }
        catch (InvalidOperationException)
        {
            blob = null!;
            return false;
        }
        catch (CryptographicException)
        {
            blob = null!;
            return false;
        }
    }

    private void ValidateEnvelope(EncryptedPinBlob blob)
    {
        if (blob.Version != CurrentBlobVersion)
            throw new InvalidOperationException("Unsupported encrypted PIN blob version.");
        var currentKeyId = _publicKey?.KeyId
            ?? throw new InvalidOperationException("The worker PIN key is not initialized.");
        if (!string.Equals(blob.KeyId, currentKeyId, StringComparison.Ordinal))
            throw new CryptographicException("Encrypted PIN blob belongs to another worker key.");

        // Reject null/empty fields before Convert.FromBase64String so the
        // caller sees a safe ArgumentException instead of an ArgumentNullException
        // or a DecoderFallbackException that could leak through to HTTP 500.
        if (string.IsNullOrEmpty(blob.WrappedKey))
            throw new ArgumentException("Encrypted PIN blob wrapped key is required.");
        if (string.IsNullOrEmpty(blob.Nonce))
            throw new ArgumentException("Encrypted PIN blob nonce is required.");
        if (string.IsNullOrEmpty(blob.Ciphertext))
            throw new ArgumentException("Encrypted PIN blob ciphertext is required.");

        var wrappedKey = Convert.FromBase64String(blob.WrappedKey);
        var nonce = Convert.FromBase64String(blob.Nonce);
        var ciphertext = Convert.FromBase64String(blob.Ciphertext);
        try
        {
            if (wrappedKey.Length != _privateKey!.KeySize / 8 ||
                nonce.Length != GcmNonceSizeBytes ||
                ciphertext.Length <= GcmTagSizeBytes)
            {
                throw new CryptographicException("Encrypted PIN blob has invalid dimensions.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappedKey);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(ciphertext);
        }
    }

    private byte[] DecryptEnvelope(EncryptedPinBlob blob)
    {
        ValidateEnvelope(blob);
        var wrappedKey = Convert.FromBase64String(blob.WrappedKey);
        var nonce = Convert.FromBase64String(blob.Nonce);
        var ciphertextWithTag = Convert.FromBase64String(blob.Ciphertext);
        var aesKey = Array.Empty<byte>();
        var plaintext = Array.Empty<byte>();

        try
        {
            aesKey = _privateKey!.Decrypt(wrappedKey, RSAEncryptionPadding.OaepSHA256);
            if (aesKey.Length != AesKeySizeBytes)
                throw new CryptographicException("Encrypted PIN blob key length is invalid.");

            var ciphertextLength = ciphertextWithTag.Length - GcmTagSizeBytes;
            plaintext = new byte[ciphertextLength];
            var ciphertext = ciphertextWithTag.AsSpan(0, ciphertextLength);
            var tag = ciphertextWithTag.AsSpan(ciphertextLength, GcmTagSizeBytes);
            using var aes = new AesGcm(aesKey, GcmTagSizeBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext);

            var strictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            var pin = strictUtf8.GetString(plaintext).TrimEnd('\r', '\n');
            if (string.IsNullOrWhiteSpace(pin))
                throw new CryptographicException("Encrypted PIN blob contains no usable PIN.");

            var normalized = Encoding.UTF8.GetBytes(pin);
            CryptographicOperations.ZeroMemory(plaintext);
            plaintext = normalized;
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappedKey);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(ciphertextWithTag);
            if (aesKey.Length > 0)
                CryptographicOperations.ZeroMemory(aesKey);
        }
    }

    private static bool IsOwnerOnly(FileInfo info)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return true;

        var mode = info.UnixFileMode;
        return (mode & (UnixFileMode.GroupRead |
            UnixFileMode.GroupWrite |
            UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead |
            UnixFileMode.OtherWrite |
            UnixFileMode.OtherExecute)) == 0;
    }

    private static bool IsOwnerReadOnly(FileInfo info)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return true;

        var mode = info.UnixFileMode;
        return (mode & UnixFileMode.UserRead) != 0
            && (mode & (UnixFileMode.UserWrite |
                UnixFileMode.UserExecute |
                UnixFileMode.GroupRead |
                UnixFileMode.GroupWrite |
                UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead |
                UnixFileMode.OtherWrite |
                UnixFileMode.OtherExecute)) == 0;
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

    private static void EnsureUnixMode(string path, UnixFileMode mode)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        try
        {
            File.SetUnixFileMode(path, mode);
            if (new FileInfo(path).UnixFileMode != mode)
                throw new IOException("Encrypted PIN blob permissions could not be enforced.");
        }
        catch (IOException)
        {
            throw;
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException("Encrypted PIN blob permissions could not be enforced.", ex);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (IOException)
        {
            // Best-effort cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup.
        }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(EncryptedPinStore));
    }
}
