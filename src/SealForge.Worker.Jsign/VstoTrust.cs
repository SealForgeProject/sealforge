using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace SealForge.Worker.Jsign;

internal static class VstoTrust
{
    public const string CodeSigningEkuOid = "1.3.6.1.5.5.7.3.3";
    public const string TimeStampingEkuOid = "1.3.6.1.5.5.7.3.8";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    public const int MaxTimestampTokenBytes = 4 * 1024 * 1024;

    public static X509Certificate2Collection LoadBundle(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            throw new FileNotFoundException("The configured trust bundle is unavailable.", path);
        var roots = new X509Certificate2Collection();
        roots.ImportFromPemFile(path);
        if (roots.Count == 0)
            throw new InvalidOperationException("The configured trust bundle contains no certificates.");
        return roots;
    }

    public static bool TryVerifySignerChain(
        X509Certificate2 certificate,
        X509Certificate2Collection trustedRoots,
        DateTimeOffset verificationTime,
        out string? error)
    {
        var extra = new X509Certificate2Collection();
        foreach (var item in trustedRoots)
            extra.Add(item);
        return TryBuildChain(
            certificate,
            trustedRoots,
            extra,
            verificationTime,
            CodeSigningEkuOid,
            out error);
    }

    public static bool TryVerifyTimestampToken(
        byte[] encodedToken,
        byte[] signatureValue,
        X509Certificate2Collection timestampRoots,
        out DateTimeOffset timestamp,
        out string? error)
    {
        timestamp = default;
        error = null;
        if (encodedToken.Length == 0 || encodedToken.Length > MaxTimestampTokenBytes)
        {
            error = "The RFC 3161 timestamp token is empty or exceeds the size limit.";
            return false;
        }

        if (!Rfc3161TimestampToken.TryDecode(encodedToken, out var token, out var consumed) ||
            token is null || consumed != encodedToken.Length)
        {
            error = "The RFC 3161 timestamp token is malformed.";
            return false;
        }

        var info = token.TokenInfo;
        if (!string.Equals(info.HashAlgorithmId.Value, Sha256Oid, StringComparison.OrdinalIgnoreCase))
        {
            error = "The RFC 3161 timestamp does not use SHA-256.";
            return false;
        }

        var expectedHash = SHA256.HashData(signatureValue);
        if (!info.GetMessageHash().Span.SequenceEqual(expectedHash))
        {
            error = "The RFC 3161 timestamp message imprint does not match the manifest signature.";
            return false;
        }

        var extra = new X509Certificate2Collection();
        try
        {
            var cms = token.AsSignedCms();
            if (!token.VerifySignatureForData(signatureValue, out var tsaCertificate, extra) ||
                tsaCertificate is null)
            {
                error = "The RFC 3161 timestamp signature is invalid.";
                return false;
            }

            var cmsCertificates = new X509Certificate2Collection();
            cmsCertificates.AddRange(cms.Certificates);
            cmsCertificates.AddRange(extra);
            timestamp = info.Timestamp;
            if (!TryBuildChain(
                    tsaCertificate,
                    timestampRoots,
                    cmsCertificates,
                    timestamp,
                    TimeStampingEkuOid,
                    out error))
            {
                error = "The RFC 3161 timestamp authority is not trusted: " + error;
                return false;
            }

            return true;
        }
        catch (Exception exception) when (exception is CryptographicException or InvalidOperationException)
        {
            error = "The RFC 3161 timestamp token could not be verified.";
            return false;
        }
    }

    private static bool TryBuildChain(
        X509Certificate2 leaf,
        X509Certificate2Collection trustedRoots,
        X509Certificate2Collection extra,
        DateTimeOffset verificationTime,
        string enhancedKeyUsageOid,
        out string? error)
    {
        error = null;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(trustedRoots);
        chain.ChainPolicy.ExtraStore.AddRange(extra);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(enhancedKeyUsageOid));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = verificationTime.UtcDateTime;
        if (chain.Build(leaf))
            return true;

        error = string.Join(", ", chain.ChainStatus.Select(status => status.Status.ToString()));
        return false;
    }
}
