using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.HealthChecks;
using SealForge.Web.Localization;

namespace SealForge.Tests;

public class DetailedHealthCheckTests
{
    [Fact]
    public async Task NpgsqlHealthCheck_WithReachableConfiguredContext_ReturnsHealthy()
    {
        await using var provider = BuildDbProvider();
        var options = Options.Create(new DiskSpaceHealthCheckOptions());
        var check = new NpgsqlHealthCheck(
            provider.GetRequiredService<IServiceScopeFactory>(),
            options,
            new FakeDiskSpaceProbe(new Dictionary<string, DiskSpaceSnapshot>()));

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Healthy, result.Status);
        Assert.Equal("Npgsql", result.Data["provider"]);
        Assert.Equal(
            HealthTextCatalog.PostgresHealthy,
            result.Data[HealthTextCatalog.DescriptionCodeKey]);
    }

    [Fact]
    public async Task WorkerLivenessHealthCheck_WithActiveLease_ReturnsHealthy()
    {
        await using var provider = BuildDbProvider();
        using (var scope = provider.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var job = CreateLeasedJob(TimeSpan.FromMinutes(5));
            db.SigningJobs.Add(job);
            await db.SaveChangesAsync();
        }

        var check = new WorkerLivenessHealthCheck(provider.GetRequiredService<IServiceScopeFactory>());
        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Healthy, result.Status);
        Assert.Equal(1, result.Data["activeLeases"]);
        Assert.Equal(0, result.Data["staleLeases"]);
        Assert.Equal(
            HealthTextCatalog.WorkerActiveLeases,
            result.Data[HealthTextCatalog.DescriptionCodeKey]);
    }

    [Fact]
    public async Task WorkerLivenessHealthCheck_WithExpiredLease_ReturnsDegraded()
    {
        await using var provider = BuildDbProvider();
        using (var scope = provider.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var job = CreateLeasedJob(TimeSpan.FromMilliseconds(1));
            db.SigningJobs.Add(job);
            await db.SaveChangesAsync();
        }

        await Task.Delay(25);
        var check = new WorkerLivenessHealthCheck(provider.GetRequiredService<IServiceScopeFactory>());
        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Equal(0, result.Data["activeLeases"]);
        Assert.Equal(1, result.Data["staleLeases"]);
        Assert.Equal(
            HealthTextCatalog.WorkerLeasesExpired,
            result.Data[HealthTextCatalog.DescriptionCodeKey]);
    }

    [Fact]
    public async Task DiskSpaceHealthCheck_WhenUsageReachesNinetyPercent_ReturnsDegraded()
    {
        var options = Options.Create(new DiskSpaceHealthCheckOptions
        {
            ArtifactStoragePath = "/artifacts",
            DegradedUsageThreshold = 0.90d
        });
        var probe = new FakeDiskSpaceProbe(new Dictionary<string, DiskSpaceSnapshot>
        {
            ["/artifacts"] = new(100, 10)
        });
        var check = new DiskSpaceHealthCheck(options, probe);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Equal(90d, ((Dictionary<string, object>)((Dictionary<string, object>)result.Data["volumes"])["artifactStorage"])["usedPercentage"]);
    }

    [Fact]
    public async Task DiskSpaceHealthCheck_WhenVolumeCannotBeInspected_ReturnsUnhealthy()
    {
        var options = Options.Create(new DiskSpaceHealthCheckOptions
        {
            ArtifactStoragePath = "/artifacts"
        });
        var check = new DiskSpaceHealthCheck(options, new ThrowingDiskSpaceProbe());

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Unhealthy, result.Status);
    }

    private static SigningJob CreateLeasedJob(TimeSpan leaseDuration)
    {
        var job = new SigningJob("artifact.exe", ArtifactType.Exe);
        job.Enqueue();
        Assert.True(job.TryAcquireLease("worker-health-check", leaseDuration));
        job.StartProcessing();
        return job;
    }

    private static ServiceProvider BuildDbProvider()
    {
        var services = new ServiceCollection();
        var databaseName = $"DetailedHealthChecks-{Guid.NewGuid():N}";
        services.AddDbContext<SealForgeDbContext>(options => options.UseSealForgeInMemoryDatabase(databaseName));
        var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        scope.ServiceProvider.GetRequiredService<SealForgeDbContext>().Database.EnsureCreated();
        return provider;
    }

    private sealed class FakeDiskSpaceProbe : IDiskSpaceProbe
    {
        private readonly IReadOnlyDictionary<string, DiskSpaceSnapshot> _snapshots;

        public FakeDiskSpaceProbe(IReadOnlyDictionary<string, DiskSpaceSnapshot> snapshots)
        {
            _snapshots = snapshots;
        }

        public DiskSpaceSnapshot GetSnapshot(string path) => _snapshots[path];
    }

    private sealed class ThrowingDiskSpaceProbe : IDiskSpaceProbe
    {
        public DiskSpaceSnapshot GetSnapshot(string path) => throw new IOException("probe failure");
    }
}
