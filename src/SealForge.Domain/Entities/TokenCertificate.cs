using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SealForge.Domain.Entities;

/// <summary>Immutable public certificate inventory; never contains a PIN or private key.</summary>
public sealed class TokenCertificate
{
    public Guid Id { get; private set; }
    public Guid RegisteredTokenId { get; private set; }
    public RegisteredToken RegisteredToken { get; private set; } = null!;
    public string Label { get; private set; } = null!;
    public string Thumbprint { get; private set; } = null!;
    public string Fingerprint { get; private set; } = null!;
    public string KeyId { get; private set; } = null!;
    public byte[] Der { get; private set; } = null!;
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset? RetiredAt { get; private set; }

    public bool IsRetired => RetiredAt is not null;

    private TokenCertificate() { }

    public TokenCertificate(Guid registeredTokenId, string? label, byte[] der, string? keyId)
    {
        if (registeredTokenId == Guid.Empty)
            throw new ArgumentException("A registered token is required.", nameof(registeredTokenId));
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        Id = Guid.NewGuid();
        RegisteredTokenId = registeredTokenId;
        Label = label ?? string.Empty;
        Der = certificate.RawData;
        Thumbprint = Convert.ToHexString(SHA1.HashData(Der));
        Fingerprint = Convert.ToHexString(SHA256.HashData(Der));
        KeyId = keyId ?? string.Empty;
        if (KeyId.Length % 2 != 0 || !KeyId.All(Uri.IsHexDigit))
            throw new ArgumentException("The PKCS#11 key ID must be complete hexadecimal bytes.", nameof(keyId));
        CreatedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Removes this certificate from the active selection set without deleting
    /// its permission or audit history. A later inventory refresh can reactivate
    /// the same durable identity by fingerprint.
    /// </summary>
    public void Retire()
    {
        RetiredAt ??= DateTimeOffset.UtcNow;
    }

    /// <summary>Reactivates a certificate that reappeared in a fresh inventory.</summary>
    public void Reactivate() => RetiredAt = null;
}
