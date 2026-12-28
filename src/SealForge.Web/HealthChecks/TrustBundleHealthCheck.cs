using Microsoft.Extensions.Diagnostics.HealthChecks;
using SealForge.Web.Localization;
using SealForge.Web.Services;

namespace SealForge.Web.HealthChecks;

/// <summary>
/// Fetches the trust bundle summary from the worker status API and derives
/// a composite health status. A missing or unreadable trust bundle degrades
/// the system (fail-closed verification would reject every signature).
/// </summary>
public sealed class TrustBundleHealthCheck : IHealthCheck
{
    private readonly TrustBundleStatusService _service;

    public TrustBundleHealthCheck(TrustBundleStatusService service)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
    }

    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        var summary = await _service.GetSummaryAsync(cancellationToken);

        var available = summary.Available;
        var data = new Dictionary<string, object>
        {
            ["caCount"] = summary.CaCount,
            ["fingerprintSha256"] = summary.FingerprintSha256 ?? string.Empty,
            ["lastReloadUtc"] = summary.LastReloadUtc?.ToString("O") ?? string.Empty,
            ["bundlePath"] = summary.BundlePath ?? string.Empty,
            ["reason"] = summary.Reason ?? string.Empty,
            [HealthTextCatalog.DescriptionCodeKey] = available
                ? HealthTextCatalog.TrustBundleAvailable
                : HealthTextCatalog.TrustBundleUnavailable
        };
        if (available)
        {
            data[HealthTextCatalog.DescriptionArgumentsKey] = new object[] { summary.CaCount };
        }
        else if (!string.IsNullOrWhiteSpace(summary.Reason))
        {
            data[HealthTextCatalog.DescriptionArgumentsKey] = new object[] { summary.Reason };
        }

        return available
            ? HealthCheckResult.Healthy(
                $"Trust bundle is available ({summary.CaCount} CA(s)).",
                data: data)
            : HealthCheckResult.Degraded(
                summary.Reason ?? "Trust bundle is unavailable.",
                data: data);
    }
}
