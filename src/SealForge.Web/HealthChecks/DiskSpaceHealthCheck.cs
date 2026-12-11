using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;

namespace SealForge.Web.HealthChecks;

/// <summary>Configuration for the storage volumes covered by the health check.</summary>
public sealed class DiskSpaceHealthCheckOptions
{
    public string ArtifactStoragePath { get; set; } = "/var/lib/sealforge/artifacts";
    public string? PgDataPath { get; set; }
    public double DegradedUsageThreshold { get; set; } = 0.90d;
}

public sealed record DiskSpaceSnapshot(long TotalBytes, long AvailableBytes)
{
    public double UsedFraction => TotalBytes <= 0
        ? 1d
        : Math.Clamp(1d - (double)AvailableBytes / TotalBytes, 0d, 1d);
}

/// <summary>Provides disk capacity information and is replaceable in unit tests.</summary>
public interface IDiskSpaceProbe
{
    DiskSpaceSnapshot GetSnapshot(string path);
}

public sealed class DriveInfoDiskSpaceProbe : IDiskSpaceProbe
{
    public DiskSpaceSnapshot GetSnapshot(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("Disk path cannot be empty.", nameof(path));

        var fullPath = Path.GetFullPath(path);
        var existingPath = fullPath;
        while (!Directory.Exists(existingPath) && !File.Exists(existingPath))
        {
            var parent = Directory.GetParent(existingPath);
            if (parent is null)
                throw new IOException($"Disk path could not be resolved: {path}");
            existingPath = parent.FullName;
        }

        var drive = new DriveInfo(existingPath);
        if (!drive.IsReady)
            throw new IOException($"Disk is not ready: {existingPath}");

        return new DiskSpaceSnapshot(drive.TotalSize, drive.AvailableFreeSpace);
    }
}

/// <summary>
/// Checks artifact storage capacity. Reaching 90% usage is degraded;
/// inability to inspect a volume is unhealthy.
/// </summary>
public sealed class DiskSpaceHealthCheck : IHealthCheck
{
    private readonly DiskSpaceHealthCheckOptions _options;
    private readonly IDiskSpaceProbe _probe;

    public DiskSpaceHealthCheck(
        IOptions<DiskSpaceHealthCheckOptions> options,
        IDiskSpaceProbe probe)
    {
        _options = options.Value;
        _probe = probe;
    }

    public Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        var volumes = new Dictionary<string, object>();
        var unavailableVolumes = new List<string>();
        var degraded = false;

        foreach (var (name, path) in new[] { ("artifactStorage", _options.ArtifactStoragePath) })
        {
            try
            {
                var snapshot = _probe.GetSnapshot(path);
                var usedFraction = snapshot.UsedFraction;
                degraded |= usedFraction >= _options.DegradedUsageThreshold;
                volumes[name] = new Dictionary<string, object>
                {
                    ["path"] = path,
                    ["totalBytes"] = snapshot.TotalBytes,
                    ["availableBytes"] = snapshot.AvailableBytes,
                    ["usedPercentage"] = Math.Round(usedFraction * 100d, 2)
                };
            }
            catch (Exception exception)
            {
                unavailableVolumes.Add(name);
                volumes[name] = new Dictionary<string, object>
                {
                    ["path"] = path,
                    ["errorType"] = exception.GetType().Name
                };
            }
        }

        var data = new Dictionary<string, object>
        {
            ["thresholdPercentage"] = Math.Round(_options.DegradedUsageThreshold * 100d, 2),
            ["volumes"] = volumes
        };

        HealthCheckResult result;
        if (unavailableVolumes.Count > 0)
        {
            result = HealthCheckResult.Unhealthy(
                $"Disk capacity could not be checked: {string.Join(", ", unavailableVolumes)}.",
                data: data);
        }
        else if (degraded)
        {
            result = HealthCheckResult.Degraded(
                $"Disk usage has reached or exceeded {_options.DegradedUsageThreshold * 100:0}% threshold.",
                data: data);
        }
        else
        {
            result = HealthCheckResult.Healthy(
                "Sufficient space available on artifact disk.",
                data: data);
        }

        return Task.FromResult(result);
    }
}
