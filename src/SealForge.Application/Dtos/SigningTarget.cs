namespace SealForge.Application.Dtos;

/// <summary>
/// Immutable signing target authorized by a persisted certificate permission.
/// The token serial, manufacturer, module path and certificate material are
/// exact; <paramref name="SlotId"/> is only the last-seen runtime location and
/// is resolved live before the private key is used.
/// </summary>
/// <param name="CertificateThumbprint">SHA-1 thumbprint (40 hex) for display/audit.</param>
/// <param name="CertificateFingerprint">SHA-256 over the full DER (64 hex); authoritative identity.</param>
/// <param name="KeyId">Full CKA_ID (hex) of the authorized certificate/private key object.</param>
/// <param name="SlotId">Last-seen PKCS#11 slot; never a token identity.</param>
public sealed record SigningTarget(
    Guid RegisteredTokenId,
    Guid TokenCertificateId,
    string ModulePath,
    ulong SlotId,
    string TokenSerial,
    string TokenManufacturer,
    string CertificateThumbprint,
    string CertificateFingerprint,
    string CertificateLabel,
    string KeyId,
    string TimestampUrl = "");
