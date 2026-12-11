using System.Text.Json.Serialization;

namespace SealForge.Application.Dtos;

/// <summary>
/// Encrypted PIN envelope produced in the browser with WebCrypto.
/// It contains a wrapped AES key and AES-GCM authenticated ciphertext; it never
/// contains the plaintext PIN.
/// </summary>
public sealed record EncryptedPinBlob(
    [property: JsonPropertyName("keyId")] string KeyId,
    [property: JsonPropertyName("wrappedKey")] string WrappedKey,
    [property: JsonPropertyName("nonce")] string Nonce,
    [property: JsonPropertyName("ciphertext")] string Ciphertext,
    [property: JsonPropertyName("version")] int Version = 1,
    [property: JsonPropertyName("registeredTokenId")] Guid? RegisteredTokenId = null);

/// <summary>
/// Public RSA key material exposed by the worker. The private key is generated
/// and retained only by the worker process.
/// </summary>
public sealed record PinPublicKeyResponse(
    [property: JsonPropertyName("keyId")] string KeyId,
    [property: JsonPropertyName("algorithm")] string Algorithm,
    [property: JsonPropertyName("keySizeBits")] int KeySizeBits,
    [property: JsonPropertyName("publicKeySpkiBase64")] string PublicKeySpkiBase64);

/// <summary>
/// Sanitized result for a PIN blob operation.
/// </summary>
public sealed record PinStoreOperationResponse(
    [property: JsonPropertyName("success")] bool Success,
    [property: JsonPropertyName("message")] string? Message = null);
