namespace SealForge.Application.Dtos;

/// <summary>
/// Migration preview request: exact token identity plus a browser-encrypted
/// PIN. The worker decrypts it transiently and never writes the active blob.
/// </summary>
public sealed record TokenEnrollmentInventoryPreviewRequest(
    TokenSlotInfo Selected,
    EncryptedPinBlob EncryptedPin);

/// <summary>
/// Live target validation with a transient encrypted PIN. The target token does
/// not need to be registered; the worker checks the exact live identity.
/// </summary>
public sealed record CertificateKeyValidationPreviewRequest(
    SigningTarget Target,
    EncryptedPinBlob EncryptedPin);
