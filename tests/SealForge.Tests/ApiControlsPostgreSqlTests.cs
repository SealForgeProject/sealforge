using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

public sealed class ApiControlsPostgreSqlTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container = PostgreSqlFixture.CreateContainer();

    public Task InitializeAsync() => _container.StartAsync();
    public Task DisposeAsync() => _container.DisposeAsync().AsTask();

    private SealForgeDbContext Context(string? connection = null) =>
        new(new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseNpgsql(connection ?? _container.GetConnectionString()).Options);

    [Fact]
    public async Task UpgradeFromPreviousMigration_PreservesOldRowsAndAppliesNewConstraints()
    {
        var connectionString = _container.GetConnectionString();
        await using var db = Context();
        var migrator = db.GetService<IMigrator>();
        await migrator.MigrateAsync("20261214195010_CleanupIncompleteAuditEvents");
        var legacyId = Guid.NewGuid();
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO signing_jobs ("Id", "FileName", "ArtifactType", "Status", "CreatedAt", "AttemptCount")
            VALUES ({legacyId}, 'legacy.exe', 'Exe', 'Failed', now(), 0);
            """);

        await migrator.MigrateAsync();

        var legacy = await db.SigningJobs.AsNoTracking().SingleAsync(job => job.Id == legacyId);
        Assert.Equal("legacy.exe", legacy.FileName);
        Assert.Null(legacy.OutputSha256);
        Assert.Null(legacy.IdempotencyKey);
        Assert.Null(legacy.NupkgInnerMaxTargets);
        var seeded = await db.RuntimeConfigurations.AsNoTracking()
            .SingleOrDefaultAsync(row => row.Key == "api.rate_limit.requests_per_minute");
        Assert.NotNull(seeded);
        Assert.Equal("100", seeded!.Value);

        var invalidDigest = await Assert.ThrowsAsync<PostgresException>(() =>
            db.Database.ExecuteSqlInterpolatedAsync(
                $"UPDATE signing_jobs SET \"OutputSha256\" = 'not-a-hash' WHERE \"Id\" = {legacyId}"));
        Assert.Equal(PostgresErrorCodes.CheckViolation, invalidDigest.SqlState);
        var incompletePair = await Assert.ThrowsAsync<PostgresException>(() =>
            db.Database.ExecuteSqlInterpolatedAsync(
                $"UPDATE signing_jobs SET \"IdempotencyKey\" = {Guid.NewGuid()} WHERE \"Id\" = {legacyId}"));
        Assert.Equal(PostgresErrorCodes.CheckViolation, incompletePair.SqlState);

        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var client = new ApiClient("idem", "prefix-001", "hash", "submit");
        var user = new User("Owner");
        var permission = SigningTestInventory.Permission(certificate, userId: user.Id);
        db.AddRange(token, certificate, client, user, permission);
        await db.SaveChangesAsync();

        var key = Guid.NewGuid();
        var digest = new string('a', 64);
        foreach (var index in new[] { 1, 2 })
        {
            var job = new SigningJob($"key-{index}.exe", ArtifactType.Exe);
            job.AssignToUser(user.Id);
            job.BindIdempotency(key, digest);
            job.BindPermission(permission, certificate, token);
            job.Enqueue();
            db.SigningJobs.Add(job);
        }
        await db.SaveChangesAsync();
        // Client jobs must carry ApiClientId; verify the partial index only
        // covers rows where both key columns are present by using raw inserts.
        var duplicateClientId = client.Id;
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO signing_jobs ("Id", "FileName", "ArtifactType", "Status", "CreatedAt", "AttemptCount", "ApiClientId", "IdempotencyKey", "IdempotencyRequestDigest")
            VALUES ({first}, 'a.exe', 'Exe', 'Created', now(), 0, {duplicateClientId}, {key}, {digest});
            """);
        var unique = await Assert.ThrowsAsync<PostgresException>(() =>
            db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT INTO signing_jobs ("Id", "FileName", "ArtifactType", "Status", "CreatedAt", "AttemptCount", "ApiClientId", "IdempotencyKey", "IdempotencyRequestDigest")
                VALUES ({second}, 'b.exe', 'Exe', 'Created', now(), 0, {duplicateClientId}, {key}, {digest});
                """));
        Assert.Equal(PostgresErrorCodes.UniqueViolation, unique.SqlState);

        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO signing_jobs ("Id", "FileName", "ArtifactType", "Status", "CreatedAt", "AttemptCount", "ApiClientId", "IdempotencyKey", "IdempotencyRequestDigest")
            VALUES ({second}, 'b.exe', 'Exe', 'Created', now(), 0, {duplicateClientId}, NULL, NULL);
            """);
    }

    [Fact]
    public async Task RuntimeConfigurationBatch_RollsBackEverythingOnFailureAndRejectsStaleForm()
    {
        var services = new ServiceCollection();
        services.AddLogging(builder => builder.SetMinimumLevel(LogLevel.Warning));
        services.AddDbContext<SealForgeDbContext>(options => options.UseNpgsql(_container.GetConnectionString()));
        services.AddSingleton<IDatabaseLockService, PostgresDatabaseLockService>();
        services.AddSingleton<IRuntimeConfigurationService, RuntimeConfigurationService>();
        await using var provider = services.BuildServiceProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.MigrateAsync();
        }

        var runtime = provider.GetRequiredService<IRuntimeConfigurationService>();
        await runtime.RefreshAsync();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.ExecuteSqlRawAsync("""
                CREATE OR REPLACE FUNCTION reject_api_limit_update() RETURNS trigger AS $$
                BEGIN
                    IF NEW."Key" = 'api.rate_limit.requests_per_minute' THEN
                        RAISE EXCEPTION 'forced batch failure';
                    END IF;
                    RETURN NEW;
                END;
                $$ LANGUAGE plpgsql;
                CREATE TRIGGER trg_reject_api_limit_update
                    BEFORE INSERT OR UPDATE ON runtime_configuration
                    FOR EACH ROW EXECUTE FUNCTION reject_api_limit_update();
                """);
        }

        await Assert.ThrowsAsync<DbUpdateException>(() => runtime.SetValuesAsync(
        [
            new RuntimeConfigurationValueEdit(RuntimeConfigurationDefaults.MfaFreshnessWindowKey, "5", "10"),
            new RuntimeConfigurationValueEdit(RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "100", "150")
        ], Guid.NewGuid()));

        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var apiKey = await db.RuntimeConfigurations.AsNoTracking()
                .SingleAsync(row => row.Key == RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey);
            Assert.Equal("100", apiKey.Value);
            Assert.Equal("5", await db.RuntimeConfigurations.AsNoTracking()
                .Where(row => row.Key == RuntimeConfigurationDefaults.MfaFreshnessWindowKey)
                .Select(row => row.Value).SingleAsync());
            Assert.Empty(await db.AuditEvents.AsNoTracking().ToListAsync());
            await db.Database.ExecuteSqlRawAsync("DROP TRIGGER trg_reject_api_limit_update ON runtime_configuration; DROP FUNCTION reject_api_limit_update();");
        }

        var firstAdmin = await runtime.SetValuesAsync(
        [
            new RuntimeConfigurationValueEdit(RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "100", "150")
        ], Guid.NewGuid());
        Assert.True(firstAdmin.Succeeded);
        Assert.Equal(150, runtime.Current.ApiRateLimitRequestsPerMinute);

        var staleAdmin = await runtime.SetValuesAsync(
        [
            new RuntimeConfigurationValueEdit(RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "100", "200")
        ], Guid.NewGuid());
        Assert.False(staleAdmin.Succeeded);
        Assert.True(staleAdmin.Conflict);
        Assert.Equal(150, runtime.Current.ApiRateLimitRequestsPerMinute);

        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var row = await db.RuntimeConfigurations.AsNoTracking()
                .SingleAsync(item => item.Key == RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey);
            Assert.Equal("150", row.Value);
            var audit = Assert.Single(await db.AuditEvents.AsNoTracking().ToListAsync());
            Assert.Contains("api.rate_limit.requests_per_minute", audit.SanitizedData);
        }
    }
}
