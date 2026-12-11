using SealForge.Application.Dtos;

namespace SealForge.Application.Interfaces;

/// <summary>
/// Worker-owned encrypted PIN store. Consumers receive only a public key,
/// sanitized status, or a short-lived file lease.
/// </summary>
public interface IEncryptedPinStore : ISecretFileLeaseProvider
{
    PinPublicKeyResponse PublicKey { get; }

    Task StoreEncryptedBlobAsync(
        EncryptedPinBlob blob,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Decrypts a caller-supplied encrypted PIN into a short-lived lease without
    /// reading or changing the active PIN blob. Used by migration preview only.
    /// </summary>
    Task<SecretFileLease> MaterializeEncryptedBlobAsync(
        EncryptedPinBlob blob,
        string purpose,
        CancellationToken cancellationToken = default);

    /// <summary>Validates and stages a PIN blob without activating it.</summary>
    Task PrepareEncryptedBlobAsync(
        EncryptedPinBlob blob,
        Guid migrationId,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Publishes a staged PIN blob for one migration. Fails if an active PIN
    /// exists, so a stale migration cannot overwrite a newer PIN.
    /// </summary>
    Task ActivatePreparedBlobAsync(
        Guid migrationId,
        CancellationToken cancellationToken = default);

    /// <summary>Removes one migration's staged blob without touching the active blob.</summary>
    Task DiscardPreparedBlobAsync(
        Guid migrationId,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes the active PIN blob without destroying the encryption key, so a
    /// staged blob for the same key can still be activated. Signing stays
    /// blocked until activation or a new PIN is stored.
    /// </summary>
    Task InvalidateActiveBlobAsync(
        CancellationToken cancellationToken = default);
}
