using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SealForge.Domain.Entities;

namespace SealForge.Tests;

internal static class SigningTestInventory
{
    public static RegisteredToken Token() => new(0, "/usr/lib/pkcs11/vendor.so", "Test token", "test-serial", "Test vendor");

    public static TokenCertificate Certificate(RegisteredToken token, string label = "Release", bool codeSigning = true)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={label}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
        {
            new(codeSigning ? "1.3.6.1.5.5.7.3.3" : "1.3.6.1.5.5.7.3.1")
        }, true));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return new TokenCertificate(token.Id, label, cert.RawData, "01");
    }

    public static TokenCertificate EcdsaCertificate(RegisteredToken token, string label = "Release ECDSA")
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={label}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
        {
            new("1.3.6.1.5.5.7.3.3")
        }, true));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return new TokenCertificate(token.Id, label, cert.RawData, "01");
    }

    public static SigningAssignment Permission(TokenCertificate certificate, Guid? userId = null, Guid? apiClientId = null)
    {
        var permission = new SigningAssignment("Release");
        permission.Configure("Release", userId, apiClientId, certificate.Id, true);
        return permission;
    }
}
