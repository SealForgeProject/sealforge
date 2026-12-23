using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;

namespace SealForge.Tests;

public sealed class RuntimeConfigurationTests
{
    [Fact]
    public void Catalog_contains_bounded_runtime_settings_with_required_defaults()
    {
        Assert.Equal(17, RuntimeConfigurationDefaults.Definitions.Count);
        Assert.Equal(15, RuntimeConfigurationDefaults.SessionIdleTimeoutDefaultMinutes);
        Assert.Equal(60, RuntimeConfigurationDefaults.SessionAbsoluteLifetimeDefaultMinutes);
        Assert.Equal(5, RuntimeConfigurationDefaults.MfaFreshnessWindowDefaultMinutes);
        Assert.Equal(15, RuntimeConfigurationDefaults.SweepIntervalDefaultMinutes);
        Assert.All(
            RuntimeConfigurationDefaults.Definitions.Where(definition => !definition.IsBoolean && !definition.IsText),
            definition =>
            {
                Assert.NotNull(definition.Minimum);
                Assert.NotNull(definition.Maximum);
                Assert.True(definition.Minimum <= int.Parse(definition.DefaultValue));
                Assert.True(definition.Maximum >= int.Parse(definition.DefaultValue));
            });

        var textDefinitions = RuntimeConfigurationDefaults.Definitions.Where(definition => definition.IsText).ToList();
        Assert.Equal(2, textDefinitions.Count);
        Assert.All(textDefinitions, definition =>
        {
            Assert.NotNull(definition.MaximumLength);
            Assert.True(definition.DefaultValue.Length <= definition.MaximumLength);
        });

        Assert.Equal("", RuntimeConfigurationDefaults.DefaultSnapshot.Pkcs11Modules);
        Assert.True(RuntimeConfigurationDefaults.DefaultSnapshot.IncludeOpenSc);
        Assert.Equal("UTC", RuntimeConfigurationDefaults.DefaultSnapshot.DisplayTimeZone);
        Assert.Equal(50_000, RuntimeConfigurationDefaults.DefaultSnapshot.NupkgInnerMaxEntries);
        Assert.Equal(
            ZipCentralDirectoryGuard.DefaultMaxEntries,
            RuntimeConfigurationDefaults.NupkgInnerMaxEntriesMaximum);
        Assert.Equal(64, RuntimeConfigurationDefaults.DefaultSnapshot.NupkgInnerMaxTargets);
        Assert.Equal(512, RuntimeConfigurationDefaults.DefaultSnapshot.NupkgInnerMaxEntryMiB);
        Assert.Equal(1024, RuntimeConfigurationDefaults.DefaultSnapshot.NupkgInnerMaxTotalMiB);

        // Legacy V1 preview alias keys are gone from the catalog; they are not readable or writable.
        Assert.DoesNotContain(
            RuntimeConfigurationDefaults.Definitions,
            definition => definition.Key is "session.idle_timeout" or "session.absolute_lifetime"
                or "mfa.freshness_window" or "artifacts.per_job_post_download_expiry");
    }

    [Fact]
    public void Snapshot_constructor_defaults_expose_the_module_defaults()
    {
        var snapshot = new RuntimeConfigurationSnapshot(
            DebugRetention: false,
            NeverDownloadedTtl: TimeSpan.FromMinutes(1),
            PostDownloadTtl: TimeSpan.FromMinutes(1),
            FailedInputTtl: TimeSpan.FromMinutes(1),
            PerJobPostDownloadExpiry: TimeSpan.FromMinutes(1),
            SweepInterval: TimeSpan.FromMinutes(1),
            SessionIdleTimeout: TimeSpan.FromMinutes(1),
            SessionAbsoluteLifetime: TimeSpan.FromMinutes(1),
            MfaFreshnessWindow: TimeSpan.FromMinutes(1));

        Assert.Equal("", snapshot.Pkcs11Modules);
        Assert.Equal("UTC", snapshot.DisplayTimeZone);
    }

    [Fact]
    public async Task Refresh_reads_database_values_and_falls_back_for_invalid_values()
    {
        await using var provider = BuildProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.EnsureCreatedAsync();
            db.RuntimeConfigurations.AddRange(
                new RuntimeConfiguration(RuntimeConfigurationDefaults.SessionIdleTimeoutKey, "30", isRuntimeModifiable: true),
                new RuntimeConfiguration(RuntimeConfigurationDefaults.SessionAbsoluteLifetimeKey, "not-a-number", isRuntimeModifiable: true),
                new RuntimeConfiguration(RuntimeConfigurationDefaults.DisplayTimeZoneKey, "Invalid/Zone", isRuntimeModifiable: true),
                new RuntimeConfiguration(RuntimeConfigurationDefaults.DebugRetentionKey, "true", isRuntimeModifiable: true));
            await db.SaveChangesAsync();
            Assert.Equal(4, await db.RuntimeConfigurations.CountAsync());
            Assert.Equal("30", await db.RuntimeConfigurations
                .Where(configuration => configuration.Key == RuntimeConfigurationDefaults.SessionIdleTimeoutKey)
                .Select(configuration => configuration.Value)
                .SingleAsync());
        }

        var service = provider.GetRequiredService<IRuntimeConfigurationService>();
        var snapshot = await service.RefreshAsync();

        Assert.Equal(TimeSpan.FromMinutes(30), snapshot.SessionIdleTimeout);
        Assert.Equal(RuntimeConfigurationDefaults.DefaultSnapshot.SessionAbsoluteLifetime, snapshot.SessionAbsoluteLifetime);
        Assert.Equal("UTC", snapshot.DisplayTimeZone);
        Assert.True(snapshot.DebugRetention);
    }

    [Fact]
    public async Task Refresh_reads_canonical_module_values_and_ignores_legacy_alias_rows()
    {
        await using var provider = BuildProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.EnsureCreatedAsync();
            db.RuntimeConfigurations.AddRange(
                new RuntimeConfiguration(
                    RuntimeConfigurationDefaults.Pkcs11ModulesKey,
                    "/usr/lib/pkcs11/vendor-one.so\n/usr/lib/pkcs11/vendor-two.so",
                    isRuntimeModifiable: true),
                new RuntimeConfiguration(
                    RuntimeConfigurationDefaults.IncludeOpenScKey,
                    "false",
                    isRuntimeModifiable: true),
                // Legacy alias row: must not be read by the snapshot builder.
                new RuntimeConfiguration("mfa.freshness_window", "45", isRuntimeModifiable: true));
            await db.SaveChangesAsync();
        }

        var service = provider.GetRequiredService<IRuntimeConfigurationService>();
        var snapshot = await service.RefreshAsync();

        Assert.Equal("/usr/lib/pkcs11/vendor-one.so\n/usr/lib/pkcs11/vendor-two.so", snapshot.Pkcs11Modules);
        Assert.False(snapshot.IncludeOpenSc);
        Assert.Equal(RuntimeConfigurationDefaults.DefaultSnapshot.MfaFreshnessWindow, snapshot.MfaFreshnessWindow);
    }

    [Fact]
    public async Task SetValue_validates_bounds_updates_snapshot_and_returns_old_new_values()
    {
        await using var provider = BuildProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.EnsureCreatedAsync();
        }

        var service = provider.GetRequiredService<IRuntimeConfigurationService>();
        var change = await service.SetValueAsync(
            RuntimeConfigurationDefaults.MfaFreshnessWindowKey,
            "10");

        Assert.True(change.Changed);
        Assert.Equal("5", change.OldValue);
        Assert.Equal("10", change.NewValue);
        Assert.Equal(TimeSpan.FromMinutes(10), service.Current.MfaFreshnessWindow);

        var timeZoneChange = await service.SetValueAsync(
            RuntimeConfigurationDefaults.DisplayTimeZoneKey,
            " Europe/Istanbul ");
        Assert.Equal("UTC", timeZoneChange.OldValue);
        Assert.Equal("Europe/Istanbul", timeZoneChange.NewValue);
        Assert.Equal("Europe/Istanbul", service.Current.DisplayTimeZone);
        await Assert.ThrowsAsync<ArgumentException>(() => service.SetValueAsync(
            RuntimeConfigurationDefaults.DisplayTimeZoneKey,
            "Not/A-Time-Zone"));

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.SetValueAsync(
            RuntimeConfigurationDefaults.MfaFreshnessWindowKey,
            "61"));
    }

    [Fact]
    public async Task SetValue_validates_pkcs11_modules()
    {
        await using var provider = BuildProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.EnsureCreatedAsync();
        }

        var service = provider.GetRequiredService<IRuntimeConfigurationService>();

        var modulesChange = await service.SetValueAsync(
            RuntimeConfigurationDefaults.Pkcs11ModulesKey,
            "/usr/lib/pkcs11/vendor-one.so\r\n\r\n/usr/lib/pkcs11/vendor-two.so\n");
        Assert.True(modulesChange.Changed);
        Assert.Equal("/usr/lib/pkcs11/vendor-one.so\n/usr/lib/pkcs11/vendor-two.so", modulesChange.NewValue);
        Assert.Equal(modulesChange.NewValue, service.Current.Pkcs11Modules);

        await Assert.ThrowsAsync<ArgumentException>(() => service.SetValueAsync(
            RuntimeConfigurationDefaults.Pkcs11ModulesKey, "relative/vendor.so"));
        await Assert.ThrowsAsync<ArgumentException>(() => service.SetValueAsync(
            RuntimeConfigurationDefaults.Pkcs11ModulesKey, "/opt/vendor/custom.so"));
        await Assert.ThrowsAsync<ArgumentException>(() => service.SetValueAsync(
            RuntimeConfigurationDefaults.Pkcs11ModulesKey, "/usr/lib/pkcs11/../evil.so"));
        await Assert.ThrowsAsync<ArgumentException>(() => service.SetValueAsync(
            RuntimeConfigurationDefaults.Pkcs11ModulesKey,
            "\n/usr/lib/pkcs11/vendor.so\n/usr/lib/pkcs11/not-a-library.txt\n"));
        await Assert.ThrowsAsync<ArgumentException>(() => service.SetValueAsync(
            RuntimeConfigurationDefaults.Pkcs11ModulesKey, "/usr/lib/pkcs11/vendor'.so"));
        await Assert.ThrowsAsync<ArgumentException>(() => service.SetValueAsync(
            RuntimeConfigurationDefaults.Pkcs11ModulesKey, "/usr/lib/pkcs11/vendor\u0000.so"));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.SetValueAsync(
            RuntimeConfigurationDefaults.Pkcs11ModulesKey,
            "/usr/lib/pkcs11/" + new string('a', RuntimeConfigurationDefaults.Pkcs11ModulesMaximumLength) + ".so"));

        // Module list default is empty: an empty write is valid and normalized to empty.
        var emptyModulesChange = await service.SetValueAsync(
            RuntimeConfigurationDefaults.Pkcs11ModulesKey,
            "\n  \n");
        Assert.Equal("", emptyModulesChange.NewValue);
        Assert.Equal("", service.Current.Pkcs11Modules);
    }

    [Fact]
    public async Task SetValue_rejects_unknown_and_legacy_alias_keys_without_writing_rows()
    {
        await using var provider = BuildProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.EnsureCreatedAsync();
        }

        var service = provider.GetRequiredService<IRuntimeConfigurationService>();
        foreach (var key in new[]
        {
            "session.idle_timeout",
            "session.absolute_lifetime",
            "mfa.freshness_window",
            "artifacts.per_job_post_download_expiry",
            "no.such.key"
        })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => service.SetValueAsync(key, "5"));
        }

        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            Assert.Empty(await db.RuntimeConfigurations.ToListAsync());
        }
    }

    [Fact]
    public async Task SetValues_writes_only_changed_keys_with_atomic_audits()
    {
        await using var provider = BuildProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.EnsureCreatedAsync();
        }

        var service = provider.GetRequiredService<IRuntimeConfigurationService>();
        await service.SetValueAsync(RuntimeConfigurationDefaults.MfaFreshnessWindowKey, "10");

        var result = await service.SetValuesAsync(
        [
            new RuntimeConfigurationValueEdit(
                RuntimeConfigurationDefaults.MfaFreshnessWindowKey, "10", "10"),
            new RuntimeConfigurationValueEdit(
                RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "100", "150")
        ], Guid.NewGuid());

        Assert.True(result.Succeeded);
        Assert.False(result.Conflict);
        Assert.Single(result.Changes);
        Assert.Equal(150, service.Current.ApiRateLimitRequestsPerMinute);

        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            Assert.Equal(2, await db.RuntimeConfigurations.CountAsync());
            var audit = Assert.Single(await db.AuditEvents.ToListAsync());
            Assert.Equal(AuditEventTypes.RuntimeConfigurationChanged, audit.EventType);
            Assert.Equal(AuditOutcomes.Success, audit.Outcome);
            Assert.Equal(AuditActorTypes.AdminUser, audit.ActorType);
            Assert.Contains(RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, audit.SanitizedData);
        }
    }

    [Fact]
    public async Task SetValues_rejects_stale_expected_value_without_writing()
    {
        await using var provider = BuildProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.EnsureCreatedAsync();
        }

        var service = provider.GetRequiredService<IRuntimeConfigurationService>();
        var first = await service.SetValuesAsync(
        [
            new RuntimeConfigurationValueEdit(
                RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "100", "150")
        ], Guid.NewGuid());
        Assert.True(first.Succeeded);

        var stale = await service.SetValuesAsync(
        [
            new RuntimeConfigurationValueEdit(
                RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "100", "200")
        ], Guid.NewGuid());

        Assert.False(stale.Succeeded);
        Assert.True(stale.Conflict);
        Assert.Empty(stale.Changes);
        Assert.Equal(150, service.Current.ApiRateLimitRequestsPerMinute);

        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var row = await db.RuntimeConfigurations.SingleAsync();
            Assert.Equal("150", row.Value);
            Assert.Single(await db.AuditEvents.ToListAsync());
        }
    }

    [Fact]
    public async Task SetValues_rejects_invalid_edit_before_writing_any_key()
    {
        await using var provider = BuildProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.EnsureCreatedAsync();
        }

        var service = provider.GetRequiredService<IRuntimeConfigurationService>();
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => service.SetValuesAsync(
        [
            new RuntimeConfigurationValueEdit(
                RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "100", "150"),
            new RuntimeConfigurationValueEdit(
                RuntimeConfigurationDefaults.MfaFreshnessWindowKey, "5", "61")
        ], Guid.NewGuid()));

        Assert.Equal(100, service.Current.ApiRateLimitRequestsPerMinute);
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            Assert.Empty(await db.RuntimeConfigurations.ToListAsync());
            Assert.Empty(await db.AuditEvents.ToListAsync());
        }
    }

    [Fact]
    public void ApiRateLimit_setting_is_bounded_and_zero_is_not_unlimited()
    {
        var definition = RuntimeConfigurationDefaults.GetDefinition(
            RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey);
        Assert.Equal("100", definition.DefaultValue);
        Assert.Equal(1, definition.Minimum);
        Assert.Equal(10_000, definition.Maximum);
        Assert.Equal(60, RuntimeConfigurationDefaults.ApiRateLimitWindowSeconds);
        Assert.Equal(100, RuntimeConfigurationDefaults.DefaultSnapshot.ApiRateLimitRequestsPerMinute);
    }

    private static ServiceProvider BuildProvider()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        var dbName = Guid.NewGuid().ToString("N");
        services.AddDbContext<SealForgeDbContext>(options =>
            options.UseInMemoryDatabase(dbName));
        services.AddSingleton<IRuntimeConfigurationService, RuntimeConfigurationService>();
        return services.BuildServiceProvider();
    }
}
