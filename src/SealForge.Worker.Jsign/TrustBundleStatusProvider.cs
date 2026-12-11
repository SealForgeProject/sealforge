using System.Security.Cryptography;
using System.Text;
using SealForge.Application.Dtos;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Produces a read-only summary of the trust bundle used for artifact
/// signature verification. The bundle is the PEM CA material at
/// <see cref="AuthenticodeVerificationOptions.TrustedCertificateBundlePath"/>
/// (rebuilt by the sealforge-worker-ca-init container on every deployment).
///
/// The summary exposes only aggregate metadata — CA count, bundle
/// fingerprint, and last reload time. It never exposes certificate contents
/// and is served exclusively through the worker's internal status API
/// (admin-only surface; never a public API scope).
/// </summary>
public sealed class TrustBundleStatusProvider
{
    private static readonly string CertificateBeginMarker = "-----BEGIN CERTIFICATE-----";

    private readonly AuthenticodeVerificationOptions _options;

    public TrustBundleStatusProvider(AuthenticodeVerificationOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>
    /// Reads the trust bundle and returns its aggregate summary. When the
    /// bundle is missing, unreadable, or not configured, an
    /// <see cref="TrustBundleSummary.Unavailable"/> result is returned with
    /// a reason string — the caller never receives a partial summary.
    /// </summary>
    public async Task<TrustBundleSummary> GetSummaryAsync(
        CancellationToken cancellationToken = default)
    {
        var bundlePath = _options.TrustedCertificateBundlePath;
        if (string.IsNullOrWhiteSpace(bundlePath))
        {
            return TrustBundleSummary.Unavailable("Trust bundle path is not configured.");
        }

        if (!File.Exists(bundlePath))
        {
            return TrustBundleSummary.Unavailable($"Trust bundle file was not found: {bundlePath}");
        }

        try
        {
            var content = await File.ReadAllTextAsync(bundlePath, cancellationToken);
            var fingerprint = ComputeFingerprint(content);
            var caCount = CountCertificates(content);

            return new TrustBundleSummary(
                Available: true,
                CaCount: caCount,
                FingerprintSha256: fingerprint,
                LastReloadUtc: File.GetLastWriteTimeUtc(bundlePath),
                BundlePath: bundlePath,
                Reason: null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return TrustBundleSummary.Unavailable(
                $"Trust bundle could not be read: {ex.GetType().Name}");
        }
    }

    private static string ComputeFingerprint(string content)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(content));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static int CountCertificates(string content)
    {
        var count = 0;
        var index = 0;
        while ((index = content.IndexOf(
                   CertificateBeginMarker,
                   index,
                   StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += CertificateBeginMarker.Length;
        }

        return count;
    }
}
