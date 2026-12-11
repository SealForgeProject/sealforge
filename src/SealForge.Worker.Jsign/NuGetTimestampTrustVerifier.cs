using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Validates the NuGet author-signature RFC 3161 timestamp against the
/// operator's timestamp trust bundle. `dotnet nuget verify` validates the
/// package signature but uses SDK timestamp roots, so this binds the timestamp
/// policy to the configured bundle as well.
/// </summary>
internal static class NuGetTimestampTrustVerifier
{
    private const string Rfc3161TimestampOid = "1.2.840.113549.1.9.16.2.14";
    // The CMS decoder copies the input, so keep the allocation bounded well
    // below the worker memory reservation.
    private const int MaxSignatureBytes = 16 * 1024 * 1024;
    private const string TimestampingEkuOid = "1.3.6.1.5.5.7.3.8";

    public static bool TryVerify(string packagePath, string timestampBundlePath, out string? error)
    {
        try
        {
            error = null;
            var roots = LoadBundle(timestampBundlePath);
            var signature = ReadSignature(packagePath);
            var cms = new SignedCms();
            cms.Decode(signature);
            if (cms.SignerInfos.Count == 0)
            {
                error = "The package signature has no signer.";
                return false;
            }

            foreach (SignerInfo signer in cms.SignerInfos)
            {
                var attribute = signer.UnsignedAttributes
                    .Cast<CryptographicAttributeObject>()
                    .FirstOrDefault(item => item.Oid.Value == Rfc3161TimestampOid);
                if (attribute is null || attribute.Values.Count == 0)
                {
                    error = "The package signature has no RFC 3161 timestamp.";
                    return false;
                }

                var encodedToken = attribute.Values[0].RawData;
                if (!Rfc3161TimestampToken.TryDecode(encodedToken, out var token, out var consumed) ||
                    token is null ||
                    consumed != encodedToken.Length)
                {
                    error = "The RFC 3161 timestamp token is malformed.";
                    return false;
                }

                if (!token.VerifySignatureForSignerInfo(signer, out var tsaCertificate) ||
                    tsaCertificate is null)
                {
                    error = "The RFC 3161 timestamp does not match the package signature.";
                    return false;
                }

                // The token carries its own intermediates. Adding them keeps
                // verification offline and avoids issuer downloads.
                var tokenCms = token.AsSignedCms();
                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.AddRange(roots);
                chain.ChainPolicy.ExtraStore.AddRange(tokenCms.Certificates);
                chain.ChainPolicy.ApplicationPolicy.Add(new Oid(TimestampingEkuOid));
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.DisableCertificateDownloads = true;
                // A timestamp is judged at issuance time, not at verification
                // time; a TSA certificate may legitimately be expired now.
                chain.ChainPolicy.VerificationTime = token.TokenInfo.Timestamp.UtcDateTime;
                if (!chain.Build(tsaCertificate))
                {
                    error = "The RFC 3161 timestamp authority is not in the configured trust bundle: " +
                        string.Join(", ", chain.ChainStatus.Select(status => status.Status.ToString()));
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static X509Certificate2Collection LoadBundle(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException("Timestamp trust bundle not found.", path);

        var roots = new X509Certificate2Collection();
        roots.ImportFromPemFile(path);
        if (roots.Count == 0)
            throw new InvalidOperationException("Timestamp trust bundle contains no certificates.");
        return roots;
    }

    private static byte[] ReadSignature(string packagePath)
    {
        using var archive = ZipFile.OpenRead(packagePath);
        var entry = archive.GetEntry(".signature.p7s")
            ?? throw new InvalidOperationException("The package has no .signature.p7s entry.");
        if (entry.Length > MaxSignatureBytes)
            throw new InvalidOperationException("The package signature is larger than the verifier accepts.");

        using var stream = entry.Open();
        var buffer = new byte[(int)entry.Length];
        stream.ReadExactly(buffer);
        // The central directory length must match the actual entry. A longer
        // stream could hide a second payload from the size check.
        if (stream.ReadByte() != -1)
            throw new InvalidOperationException("The package signature length is inconsistent.");
        return buffer;
    }
}
