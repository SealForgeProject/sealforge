using System.Security.Cryptography;
using System.Text;
using SealForge.Application.Dtos;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

public sealed class TrustBundleStatusProviderTests : IDisposable
{
    private readonly string _tempDirectory = Path.Combine(
        Path.GetTempPath(),
        $"sealforge-trust-bundle-{Guid.NewGuid():N}");

    public TrustBundleStatusProviderTests()
    {
        Directory.CreateDirectory(_tempDirectory);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDirectory))
            Directory.Delete(_tempDirectory, recursive: true);
    }

    // Two PEM certificates with a known SHA-256 fingerprint (verified against
    // sha256sum of the exact fixture bytes).
    private const string TwoCaBundle =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBtest\n" +
        "-----END CERTIFICATE-----\n" +
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBtest2\n" +
        "-----END CERTIFICATE-----\n";

    private const string KnownFingerprint = "89ed7395317e7706b48dd7770a076d1392faafb2550a87a054c6316c1545b581";

    [Fact]
    public async Task GetSummaryAsync_ReadsCaCountFingerprintAndLastReload()
    {
        var bundlePath = Path.Combine(_tempDirectory, "ca-certificates.crt");
        await File.WriteAllTextAsync(bundlePath, TwoCaBundle);

        var provider = new TrustBundleStatusProvider(new AuthenticodeVerificationOptions
        {
            TrustedCertificateBundlePath = bundlePath
        });

        var summary = await provider.GetSummaryAsync(CancellationToken.None);

        Assert.True(summary.Available);
        Assert.Equal(2, summary.CaCount);
        Assert.Equal(KnownFingerprint, summary.FingerprintSha256);
        Assert.Equal(
            File.GetLastWriteTimeUtc(bundlePath),
            summary.LastReloadUtc);
        Assert.Equal(bundlePath, summary.BundlePath);
        Assert.Null(summary.Reason);
    }

    [Fact]
    public async Task GetSummaryAsync_EmptyBundle_ReportsZeroCaCount()
    {
        var bundlePath = Path.Combine(_tempDirectory, "empty.crt");
        await File.WriteAllTextAsync(bundlePath, string.Empty);

        var provider = new TrustBundleStatusProvider(new AuthenticodeVerificationOptions
        {
            TrustedCertificateBundlePath = bundlePath
        });

        var summary = await provider.GetSummaryAsync(CancellationToken.None);

        Assert.True(summary.Available);
        Assert.Equal(0, summary.CaCount);
        Assert.NotNull(summary.FingerprintSha256);
    }

    [Fact]
    public async Task GetSummaryAsync_MissingBundle_ReturnsUnavailableWithReason()
    {
        var bundlePath = Path.Combine(_tempDirectory, "missing.crt");

        var provider = new TrustBundleStatusProvider(new AuthenticodeVerificationOptions
        {
            TrustedCertificateBundlePath = bundlePath
        });

        var summary = await provider.GetSummaryAsync(CancellationToken.None);

        Assert.False(summary.Available);
        Assert.Equal(0, summary.CaCount);
        Assert.Null(summary.FingerprintSha256);
        Assert.NotNull(summary.Reason);
        Assert.Contains("not found", summary.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetSummaryAsync_UnconfiguredPath_ReturnsUnavailable()
    {
        var provider = new TrustBundleStatusProvider(new AuthenticodeVerificationOptions());

        var summary = await provider.GetSummaryAsync(CancellationToken.None);

        Assert.False(summary.Available);
        Assert.NotNull(summary.Reason);
        Assert.Contains("not configured", summary.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Unavailable_ProducesEmptySummary()
    {
        var summary = TrustBundleSummary.Unavailable("test reason");

        Assert.False(summary.Available);
        Assert.Equal(0, summary.CaCount);
        Assert.Null(summary.FingerprintSha256);
        Assert.Null(summary.LastReloadUtc);
        Assert.Equal("test reason", summary.Reason);
    }

    [Fact]
    public void ComputeFingerprint_MatchesSha256OfExactBytes()
    {
        var expected = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(TwoCaBundle)))
            .ToLowerInvariant();

        Assert.Equal(KnownFingerprint, expected);
    }
}
