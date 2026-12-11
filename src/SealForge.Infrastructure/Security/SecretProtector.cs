using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// File-based secret protector using AES-256-GCM.
/// The encryption key is read from a file path provided at construction.
/// Production and fail-closed deployments require exactly 32 raw random key bytes.
/// The deterministic fallback is available only when explicitly enabled for development/test use.
/// </summary>
public class FileBasedSecretProtector : ISecretProtector
{
    private const int KeySizeBytes = 32;
    private const int NonceSizeBytes = 12;
    private const int TagSizeBytes = 16;

    private readonly byte[] _key;
    private readonly ILogger? _logger;

    public FileBasedSecretProtector(
        string keyFilePath,
        ILogger<FileBasedSecretProtector>? logger = null,
        bool failOnMissingKey = true,
        bool allowDevelopmentFallback = false)
    {
        _logger = logger;

        if (string.IsNullOrWhiteSpace(keyFilePath))
            throw new ArgumentNullException(nameof(keyFilePath));

        if (File.Exists(keyFilePath))
        {
            var keyMaterial = File.ReadAllBytes(keyFilePath);
            ValidateKeyMaterial(keyMaterial);
            _key = keyMaterial;
            _logger?.LogInformation("SecretProtector initialized from a valid key file.");
        }
        else if (failOnMissingKey || !allowDevelopmentFallback)
        {
            throw new InvalidOperationException(
                "SecretProtector key file was not found. The SecretProtector key is required in production. " +
                "Generate it with: openssl rand -out secrets/sealforge_protector_key 32");
        }
        else
        {
            _logger?.LogWarning(
                "SecretProtector key file was not found. Using the explicitly enabled development fallback; this is not secure for production.");
            _key = CreateDevelopmentFallbackKey();
        }
    }

    public string Protect(string plaintext)
    {
        if (string.IsNullOrEmpty(plaintext))
            return plaintext;

        var plainBytes = Encoding.UTF8.GetBytes(plaintext);

        var nonce = new byte[NonceSizeBytes];
        RandomNumberGenerator.Fill(nonce);

        var ciphertext = new byte[plainBytes.Length];
        var tag = new byte[TagSizeBytes];

        using var aes = new AesGcm(_key, TagSizeBytes);
        aes.Encrypt(nonce, plainBytes, ciphertext, tag);

        var combined = new byte[nonce.Length + tag.Length + ciphertext.Length];
        Buffer.BlockCopy(nonce, 0, combined, 0, nonce.Length);
        Buffer.BlockCopy(tag, 0, combined, nonce.Length, tag.Length);
        Buffer.BlockCopy(ciphertext, 0, combined, nonce.Length + tag.Length, ciphertext.Length);

        return Convert.ToBase64String(combined);
    }

    public string Unprotect(string protectedValue)
    {
        if (string.IsNullOrEmpty(protectedValue))
            return protectedValue;

        var combined = Convert.FromBase64String(protectedValue);
        if (combined.Length < NonceSizeBytes + TagSizeBytes)
            throw new CryptographicException("Protected value is malformed.");

        var nonce = new byte[NonceSizeBytes];
        var tag = new byte[TagSizeBytes];
        var ciphertext = new byte[combined.Length - NonceSizeBytes - TagSizeBytes];

        Buffer.BlockCopy(combined, 0, nonce, 0, NonceSizeBytes);
        Buffer.BlockCopy(combined, NonceSizeBytes, tag, 0, TagSizeBytes);
        Buffer.BlockCopy(combined, NonceSizeBytes + TagSizeBytes, ciphertext, 0, ciphertext.Length);

        var plainBytes = new byte[ciphertext.Length];

        using var aes = new AesGcm(_key, TagSizeBytes);
        aes.Decrypt(nonce, ciphertext, tag, plainBytes);

        return Encoding.UTF8.GetString(plainBytes);
    }

    private static void ValidateKeyMaterial(byte[] keyMaterial)
    {
        if (keyMaterial.Length != KeySizeBytes)
        {
            throw new InvalidOperationException(
                "SecretProtector key file is invalid. It must contain exactly 32 raw random bytes.");
        }

        var isAllZero = keyMaterial.All(static value => value == 0);
        var isRepeatedByte = keyMaterial.All(value => value == keyMaterial[0]);
        var isTextEncoded = keyMaterial.All(static value => value is >= 0x20 and <= 0x7E);
        if (isAllZero || isRepeatedByte || isTextEncoded)
        {
            throw new InvalidOperationException(
                "SecretProtector key file contains weak or text-encoded material. Provide exactly 32 raw random bytes.");
        }
    }

    private static byte[] CreateDevelopmentFallbackKey()
    {
        var fallback = Environment.MachineName + Environment.UserName + "SealForgeV1DevKey";
        using var sha256 = SHA256.Create();
        return sha256.ComputeHash(Encoding.UTF8.GetBytes(fallback));
    }
}
