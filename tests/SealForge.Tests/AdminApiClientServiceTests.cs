using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Application.Policies;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class ApiClientOwnershipDomainTests
{
    [Fact]
    public void AssignOwner_DoesNotChangeEnabledState()
    {
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");

        client.AssignOwner(Guid.NewGuid());

        Assert.NotNull(client.OwnerUserId);
        Assert.True(client.Enabled);
    }

    [Fact]
    public void AssignOwner_EmptyGuidClearsOwner()
    {
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        client.AssignOwner(Guid.NewGuid());

        client.AssignOwner(Guid.Empty);

        Assert.Null(client.OwnerUserId);
    }

    [Fact]
    public void DisabledOwner_DoesNotRevokeApiClientAccess()
    {
        var owner = new User("Owner");
        owner.Disable();
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        client.AssignOwner(owner.Id);

        var result = new ApiClientAccessPolicy().ValidateAccess(client, "submit", "10.0.0.1");

        Assert.True(result.IsAllowed);
        Assert.True(client.Enabled);
    }

    [Fact]
    public void Delete_RevokesKeyDisablesClientAndArchivesIt()
    {
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        var previousHash = client.KeyHash;
        var previousPrefix = client.KeyPrefix;

        client.Delete();

        Assert.True(client.IsDeleted);
        Assert.NotNull(client.DeletedAt);
        Assert.False(client.Enabled);
        Assert.Null(client.Scopes);
        Assert.Null(client.IpAllowlist);
        Assert.Equal("revoked", client.KeyPrefix);
        Assert.NotEqual(previousPrefix, client.KeyPrefix);
        Assert.NotEqual(previousHash, client.KeyHash);

        client.Enable();
        Assert.False(client.Enabled);
        Assert.Throws<InvalidOperationException>(() => client.SetScopes("submit"));
        Assert.False(new ApiClientAccessPolicy().ValidateAccess(client, "submit", "10.0.0.1").IsAllowed);
    }

    [Fact]
    public void SetScopes_TrimsAndCanClear()
    {
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");

        client.SetScopes(" submit;status ");

        Assert.Equal("submit;status", client.Scopes);

        client.SetScopes(" ");

        Assert.Null(client.Scopes);
    }
}

public sealed class AdminApiClientServiceTests
{
    [Fact]
    public async Task CreateAsync_RequiresEnabledOwner()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var disabledOwner = new User("Disabled Owner");
        disabledOwner.Disable();
        db.Users.AddRange(admin, disabledOwner);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var missingOwner = await service.CreateAsync(
            "CI Pipeline", Guid.NewGuid(), "submit", null, null);
        var disabledOwnerResult = await service.CreateAsync(
            "CI Pipeline", disabledOwner.Id, "submit", null, null);

        Assert.Null(missingOwner);
        Assert.Null(disabledOwnerResult);
        Assert.Empty(db.ApiClients);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task CreateAsync_AssignsOwnerAndAuditsIt()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var owner = new User("Owner");
        db.Users.AddRange(admin, owner);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.CreateAsync(
            "CI Pipeline", owner.Id, "submit", null, null);

        Assert.NotNull(result);
        Assert.Equal(owner.Id, result.Value.Client.OwnerUserId);
        var stored = await db.ApiClients.SingleAsync();
        Assert.Equal(owner.Id, stored.OwnerUserId);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.ApiClientCreated &&
            record.Metadata != null &&
            Equals(record.Metadata["OwnerUserId"], owner.Id));
    }

    [Fact]
    public async Task AssignOwnerAsync_ChangesMetadataOnlyAndAuditsPreviousOwner()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var previousOwner = new User("Previous Owner");
        var newOwner = new User("New Owner");
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        client.AssignOwner(previousOwner.Id);
        db.AddRange(admin, previousOwner, newOwner, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var changed = await service.AssignOwnerAsync(client.Id, newOwner.Id);

        Assert.True(changed);
        Assert.Equal(newOwner.Id, client.OwnerUserId);
        Assert.True(client.Enabled);
        Assert.Single(db.ApiClients);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.ApiClientOwnerAssigned &&
            record.Metadata != null &&
            Equals(record.Metadata["PreviousOwnerUserId"], previousOwner.Id) &&
            Equals(record.Metadata["OwnerUserId"], newOwner.Id));
    }

    [Fact]
    public async Task AssignOwnerAsync_StaleMfaIsDeniedWithoutMutation()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var owner = new User("Owner");
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        db.AddRange(admin, owner, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, StaleAdmin(admin.Id), audit);

        var changed = await service.AssignOwnerAsync(client.Id, owner.Id);

        Assert.False(changed);
        Assert.Null(client.OwnerUserId);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task AssignOwnerAsync_RejectsDisabledOwner()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var disabledOwner = new User("Disabled Owner");
        disabledOwner.Disable();
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        db.AddRange(admin, disabledOwner, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var changed = await service.AssignOwnerAsync(client.Id, disabledOwner.Id);

        Assert.False(changed);
        Assert.Null(client.OwnerUserId);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task UpdateSettingsAsync_UpdatesScopesExpiryAndIpAllowlistAndAudits()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        db.AddRange(admin, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);
        var expiresAt = DateTimeOffset.UtcNow.AddDays(30);

        var result = await service.UpdateSettingsAsync(
            client.Id,
            " submit;status;submit ",
            expiresAt,
            "10.0.0.1;2001:db8::1");

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.Equal("submit;status", client.Scopes);
        Assert.Equal(expiresAt, client.ExpiresAt);
        Assert.Equal("10.0.0.1;2001:db8::1", client.IpAllowlist);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.ApiClientSettingsUpdated &&
            record.Outcome == AuditOutcomes.Success);
    }

    [Fact]
    public async Task UpdateSettingsAsync_RenamesClientAndAuditsOldAndNewName()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        db.AddRange(admin, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.UpdateSettingsAsync(
            client.Id,
            "Release Pipeline",
            "submit",
            null,
            null);

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.Equal("Release Pipeline", client.Name);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.ApiClientSettingsUpdated &&
            record.Metadata is not null &&
            Equals(record.Metadata["OldName"], "CI Pipeline") &&
            Equals(record.Metadata["NewName"], "Release Pipeline"));
    }

    [Fact]
    public async Task UpdateSettingsAsync_RejectsBlankName()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        db.AddRange(admin, client);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var result = await service.UpdateSettingsAsync(
            client.Id,
            "   ",
            "submit",
            null,
            null);

        Assert.False(result.Succeeded);
        Assert.Equal("CI Pipeline", client.Name);
    }

    [Fact]
    public async Task UpdateSettingsAsync_RejectsUnknownScopesAndMalformedIps()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        db.AddRange(admin, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var unknownScope = await service.UpdateSettingsAsync(client.Id, "submit;admin", null, null);
        var badIp = await service.UpdateSettingsAsync(client.Id, "submit", null, "10.0.0.1;not-an-ip");

        Assert.False(unknownScope.Succeeded);
        Assert.Contains("admin", unknownScope.Error, StringComparison.OrdinalIgnoreCase);
        Assert.False(badIp.Succeeded);
        Assert.Contains("not-an-ip", badIp.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("submit", client.Scopes);
        Assert.Null(client.IpAllowlist);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task DeleteAsync_SoftDeletesRevokesKeyAndAudits()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        db.AddRange(admin, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var deleted = await service.DeleteAsync(client.Id);

        Assert.True(deleted);
        Assert.True(client.IsDeleted);
        Assert.False(client.Enabled);
        Assert.Equal("revoked", client.KeyPrefix);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.ApiClientDeleted &&
            record.Outcome == AuditOutcomes.Success);
        Assert.Single(db.ApiClients);
    }

    [Fact]
    public async Task DeleteAsync_RejectsStaleMfaAndAlreadyDeletedClient()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        db.AddRange(admin, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();

        var stale = await CreateService(db, StaleAdmin(admin.Id), audit).DeleteAsync(client.Id);
        client.Delete();
        await db.SaveChangesAsync();
        var alreadyDeleted = await CreateService(db, FreshAdmin(admin.Id), audit).DeleteAsync(client.Id);

        Assert.False(stale);
        Assert.False(alreadyDeleted);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public void ApiClient_ResolveRequestsPerMinute_ExplicitValueStaysAuthoritative()
    {
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        Assert.Equal(150, client.ResolveRequestsPerMinute(150, out var inherited));
        Assert.False(inherited);

        client.SetRequestsPerMinuteOverride(100);

        Assert.Equal(100, client.ResolveRequestsPerMinute(150, out var overridden));
        Assert.True(overridden);
        client.SetRequestsPerMinuteOverride(null);
        Assert.Equal(150, client.ResolveRequestsPerMinute(150, out inherited));
        Assert.False(inherited);
        Assert.Throws<ArgumentOutOfRangeException>(() => client.SetRequestsPerMinuteOverride(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => client.SetRequestsPerMinuteOverride(10001));
    }

    [Fact]
    public async Task CreateAsync_PersistsValidatedOverrideAndAuditsIt()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var owner = new User("Owner");
        db.Users.AddRange(admin, owner);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var created = await service.CreateAsync("CI Pipeline", owner.Id, "submit", null, null, 42);
        var invalidLow = await service.CreateAsync("Bad Low", owner.Id, "submit", null, null, 0);
        var invalidHigh = await service.CreateAsync("Bad High", owner.Id, "submit", null, null, 10001);

        Assert.NotNull(created);
        Assert.Equal(42, created.Value.Client.RequestsPerMinuteOverride);
        Assert.Null(invalidLow);
        Assert.Null(invalidHigh);
        Assert.Single(db.ApiClients);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.ApiClientCreated &&
            Equals(record.Metadata!["RequestsPerMinuteOverride"], 42));
    }

    [Fact]
    public async Task UpdateSettingsAsync_SetsClearsAndPreservesOverrideAcrossLegacyOverload()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
        db.AddRange(admin, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var set = await service.UpdateSettingsAsync(client.Id, "submit", null, null, 25);
        Assert.True(set.Succeeded);
        Assert.True(set.Changed);
        Assert.Equal(25, client.RequestsPerMinuteOverride);

        var legacy = await service.UpdateSettingsAsync(client.Id, "submit", null, null);
        Assert.True(legacy.Succeeded);
        Assert.False(legacy.Changed);
        Assert.Equal(25, client.RequestsPerMinuteOverride);

        var clear = await service.UpdateSettingsAsync(client.Id, "submit", null, null, (int?)null);
        Assert.True(clear.Succeeded);
        Assert.True(clear.Changed);
        Assert.Null(client.RequestsPerMinuteOverride);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.ApiClientSettingsUpdated &&
            Equals(record.Metadata!["RateLimitOverrideChanged"], true));
    }

    [Fact]
    public async Task UpdateSettingsAsync_PartialPatchKeepsOtherAdminChangesAndDetectsSameFieldConflict()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"AdminApiClientPatch-{Guid.NewGuid()}")
            .Options;
        Guid clientId;
        Guid adminId;
        var auditA = new StubAuditService();
        await using (var seed = new SealForgeDbContext(options))
        {
            var admin = new User("Admin", isAdmin: true);
            var client = new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit");
            seed.AddRange(admin, client);
            await seed.SaveChangesAsync();
            clientId = client.Id;
            adminId = admin.Id;
        }

        await using var dbA = new SealForgeDbContext(options);
        await using var dbB = new SealForgeDbContext(options);
        var serviceA = CreateService(dbA, FreshAdmin(adminId), auditA);
        var serviceB = CreateService(dbB, FreshAdmin(adminId), new StubAuditService());

        var quota = await serviceB.UpdateSettingsAsync(clientId, "submit", null, null, 50);
        Assert.True(quota.Succeeded);

        var renamed = await serviceA.UpdateSettingsAsync(clientId, new ApiClientSettingsPatch(
            NameChanged: true,
            Name: "Renamed Pipeline",
            ExpectedName: "CI Pipeline"));

        Assert.True(renamed.Succeeded);
        Assert.True(renamed.Changed);
        await using (var check = new SealForgeDbContext(options))
        {
            var stored = await check.ApiClients.SingleAsync(item => item.Id == clientId);
            Assert.Equal("Renamed Pipeline", stored.Name);
            Assert.Equal(50, stored.RequestsPerMinuteOverride);
        }

        var staleQuota = await serviceA.UpdateSettingsAsync(clientId, new ApiClientSettingsPatch(
            RateLimitChanged: true,
            RequestsPerMinuteOverride: 25,
            ExpectedRequestsPerMinuteOverride: null));

        Assert.False(staleQuota.Succeeded);
        Assert.True(staleQuota.Conflict);
        Assert.Single(auditA.Records);
        await using (var check = new SealForgeDbContext(options))
        {
            var stored = await check.ApiClients.SingleAsync(item => item.Id == clientId);
            Assert.Equal(50, stored.RequestsPerMinuteOverride);
        }

        var reset = await serviceA.UpdateSettingsAsync(clientId, new ApiClientSettingsPatch(
            RateLimitChanged: true,
            RequestsPerMinuteOverride: null,
            ExpectedRequestsPerMinuteOverride: 50));

        Assert.True(reset.Succeeded);
        Assert.True(reset.Changed);
        await using (var check = new SealForgeDbContext(options))
        {
            var stored = await check.ApiClients.SingleAsync(item => item.Id == clientId);
            Assert.Null(stored.RequestsPerMinuteOverride);
            Assert.Equal("Renamed Pipeline", stored.Name);
        }
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"AdminApiClientService-{Guid.NewGuid()}")
            .Options;
        return new SealForgeDbContext(options);
    }

    private static AdminApiClientService CreateService(
        SealForgeDbContext db,
        AdminActionAuthorization authorization,
        IAuditService auditService) =>
        new(db, new StubApiKeyCredentialService(),
            new StubAdminActionAuthorizationService(authorization),
            new StubSessionAuthorizationGuard(), auditService,
            new TestDatabaseLockService());

    private static AdminActionAuthorization FreshAdmin(Guid adminId) => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = true,
        AdminUserId = adminId.ToString()
    };

    private static AdminActionAuthorization StaleAdmin(Guid adminId) => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = false,
        AdminUserId = adminId.ToString()
    };

    private sealed class StubApiKeyCredentialService : IApiKeyCredentialService
    {
        public ApiKeyCredentialResult CreateKey(string name, string? scopes = null)
        {
            var client = new ApiClient(name, "sf_test_prefix", "hash", scopes);
            return new ApiKeyCredentialResult("plaintext-key", "sf_test_prefix", "hash", client);
        }

        public ApiKeyCredentialResult RotateKey(ApiClient client)
            => throw new NotSupportedException();
    }
}
