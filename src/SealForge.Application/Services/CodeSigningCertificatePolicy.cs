using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SealForge.Domain.Enums;

namespace SealForge.Application.Services;

/// <summary>
/// Eligibility policy for an enrolled X.509 certificate: a readable certificate
/// is only a candidate until this policy returns null ("eligible"). Detection is
/// never treated as eligibility.
/// </summary>
public static class CodeSigningCertificatePolicy
{
    private const string CodeSigningEkuOid = "1.3.6.1.5.5.7.3.3";

    /// <summary>
    /// VSTO ClickOnce manifests require an RSA certificate. The policy keeps
    /// ECDSA certificates eligible for other signing formats only.
    /// </summary>
    public static bool SupportsVsto(byte[] der)
    {
        if (der is not { Length: > 0 })
            return false;
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            return certificate.GetRSAPublicKey() is not null;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>
    /// Returns null when the DER is a usable code-signing certificate at
    /// <paramref name="now"/>, otherwise a sanitized rejection reason.
    /// </summary>
    public static string? Validate(byte[] der, DateTimeOffset now)
    {
        if (der is not { Length: > 0 })
            return "Certificate data is empty.";

        X509Certificate2 certificate;
        try
        {
            certificate = X509CertificateLoader.LoadCertificate(der);
        }
        catch (CryptographicException)
        {
            return "Certificate DER is malformed.";
        }

        using (certificate)
        {
            var keyUsage = certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            if (keyUsage is not null &&
                (keyUsage.KeyUsages & X509KeyUsageFlags.DigitalSignature) == 0)
            {
                return "Certificate KeyUsage does not allow digital signatures.";
            }

            var enhancedKeyUsage = certificate.Extensions
                .OfType<X509EnhancedKeyUsageExtension>()
                .FirstOrDefault();
            if (enhancedKeyUsage is null)
                return "Certificate has no extended key usage extension.";

            if (!enhancedKeyUsage.EnhancedKeyUsages
                    .OfType<Oid>()
                    .Any(oid => string.Equals(oid.Value, CodeSigningEkuOid, StringComparison.Ordinal)))
            {
                return "Certificate extended key usage does not include code signing.";
            }

            if (now < certificate.NotBefore.ToUniversalTime())
                return "Certificate is not yet valid.";
            if (now > certificate.NotAfter.ToUniversalTime())
                return "Certificate has expired.";

            var basicConstraints = certificate.Extensions
                .OfType<X509BasicConstraintsExtension>()
                .FirstOrDefault();
            if (basicConstraints is { CertificateAuthority: true })
                return "Certificate is a certificate authority certificate.";

            if (certificate.GetRSAPublicKey() is { } rsa)
            {
                return rsa.KeySize >= 2048
                    ? null
                    : "Certificate RSA key size is below 2048 bits.";
            }

            if (certificate.GetECDsaPublicKey() is { } ecdsa)
            {
                var curveOid = ecdsa.ExportParameters(false).Curve.Oid.Value;
                var supported = curveOid is "1.2.840.10045.3.1.7"   // P-256
                    or "1.3.132.0.34"                                // P-384
                    or "1.3.132.0.35";                               // P-521
                return supported
                    ? null
                    : "Certificate ECDSA curve is not supported.";
            }

            return "Certificate public key type is not supported.";
        }
    }
}
