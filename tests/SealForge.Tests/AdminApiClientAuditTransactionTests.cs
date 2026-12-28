using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

/// <summary>
/// PostgreSQL proof that a failed API-client audit write rolls the key change
/// back instead of leaving an unaudited plaintext credential in the database.
/// </summary>
public sealed class AdminApiClientAuditTransactionTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container = PostgreSqlFixture.CreateContainer();
    private SealForgeDbContext _db = null!;

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        _db = new SealForgeDbContext(PostgreSqlFixture.CreateOptions(_container.GetConnectionString()));
        await _db.Database.EnsureCreatedAsync();
    }

    public async Task DisposeAsync()
    {
        await _db.DisposeAsync();
        await _container.DisposeAsync();
    }

    [Fact]
    public async Task CreateAsync_AuditFailureRollsBackClientAndKey()
    {
        var admin = new User("Admin", isAdmin: true);
        var owner = new User("Owner");
        _db.Users.AddRange(admin, owner);
        await _db.SaveChangesAsync();
        var service = new AdminApiClientService(
            _db,
            new CredentialService(),
            new StubAdminActionAuthorizationService(new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = true,
                AdminUserId = admin.Id.ToString()
            }),
            new StubSessionAuthorizationGuard(),
            new FailingAuditService(),
            new PostgresDatabaseLockService());

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.CreateAsync("CI Pipeline", owner.Id, "submit", null, null));

        Assert.Empty(await _db.ApiClients.ToListAsync());
    }

    [Fact]
    public async Task UpdateSettingsAsync_ConcurrentSameFieldConflictsAndDifferentFieldsBothCommit()
    {
        var admin = new User("Admin", isAdmin: true);
        var owner = new User("Owner");
        var sameFieldClient = new ApiClient("Same Field", "sf_same", "hash", "submit");
        sameFieldClient.SetRequestsPerMinuteOverride(100);
        var differentFieldClient = new ApiClient("Different Field", "sf_diff", "hash", "submit");
        differentFieldClient.SetRequestsPerMinuteOverride(100);
        _db.AddRange(admin, owner, sameFieldClient, differentFieldClient);
        await _db.SaveChangesAsync();

        var options = PostgreSqlFixture.CreateOptions(_container.GetConnectionString());
        var auditA = new StubAuditService();
        var auditB = new StubAuditService();
        await using (var dbA = new SealForgeDbContext(options))
        await using (var dbB = new SealForgeDbContext(options))
        {
            var serviceA = CreateService(dbA, admin.Id, auditA);
            var serviceB = CreateService(dbB, admin.Id, auditB);
            var sameField = await Task.WhenAll(
                serviceA.UpdateSettingsAsync(sameFieldClient.Id, new ApiClientSettingsPatch(
                    RateLimitChanged: true,
                    RequestsPerMinuteOverride: 50,
                    ExpectedRequestsPerMinuteOverride: 100)),
                serviceB.UpdateSettingsAsync(sameFieldClient.Id, new ApiClientSettingsPatch(
                    RateLimitChanged: true,
                    RequestsPerMinuteOverride: 25,
                    ExpectedRequestsPerMinuteOverride: 100)));

            Assert.Equal(1, sameField.Count(result => result.Succeeded));
            Assert.Equal(1, sameField.Count(result => !result.Succeeded && result.Conflict));
            Assert.Equal(1, auditA.Records.Count + auditB.Records.Count);

            var differentFields = await Task.WhenAll(
                serviceA.UpdateSettingsAsync(differentFieldClient.Id, new ApiClientSettingsPatch(
                    NameChanged: true,
                    Name: "Renamed Client",
                    ExpectedName: "Different Field")),
                serviceB.UpdateSettingsAsync(differentFieldClient.Id, new ApiClientSettingsPatch(
                    RateLimitChanged: true,
                    RequestsPerMinuteOverride: 25,
                    ExpectedRequestsPerMinuteOverride: 100)));

            Assert.All(differentFields, result => Assert.True(result.Succeeded, result.Error));
        }

        await using var check = new SealForgeDbContext(options);
        var storedSame = await check.ApiClients.SingleAsync(item => item.Id == sameFieldClient.Id);
        Assert.True(storedSame.RequestsPerMinuteOverride is 50 or 25);
        var storedDifferent = await check.ApiClients.SingleAsync(item => item.Id == differentFieldClient.Id);
        Assert.Equal("Renamed Client", storedDifferent.Name);
        Assert.Equal(25, storedDifferent.RequestsPerMinuteOverride);
    }

    [Fact]
    public async Task UpdateSettingsAsync_AuditFailureRollsBackSettingsAndOwnerTogether()
    {
        var admin = new User("Admin", isAdmin: true);
        var previousOwner = new User("Previous Owner");
        var newOwner = new User("New Owner");
        var client = new ApiClient("Transactional", "sf_tx", "hash", "submit");
        client.AssignOwner(previousOwner.Id);
        client.SetRequestsPerMinuteOverride(100);
        _db.AddRange(admin, previousOwner, newOwner, client);
        await _db.SaveChangesAsync();

        var service = CreateService(_db, admin.Id, new FailingAuditService());

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.UpdateSettingsAsync(client.Id, new ApiClientSettingsPatch(
                NameChanged: true,
                Name: "Must Roll Back",
                ExpectedName: "Transactional",
                RateLimitChanged: true,
                RequestsPerMinuteOverride: 25,
                ExpectedRequestsPerMinuteOverride: 100,
                OwnerChanged: true,
                OwnerUserId: newOwner.Id,
                ExpectedOwnerUserId: previousOwner.Id)));

        await using var check = new SealForgeDbContext(
            PostgreSqlFixture.CreateOptions(_container.GetConnectionString()));
        var stored = await check.ApiClients.SingleAsync(item => item.Id == client.Id);
        Assert.Equal("Transactional", stored.Name);
        Assert.Equal(100, stored.RequestsPerMinuteOverride);
        Assert.Equal(previousOwner.Id, stored.OwnerUserId);
    }

    [Fact]
    public async Task UpdateSettingsAsync_DisabledOwnerRejectsWholeFormAndKeepsAuditEmpty()
    {
        var admin = new User("Admin", isAdmin: true);
        var owner = new User("Disabled Owner");
        owner.Disable();
        var client = new ApiClient("Owner Guard", "sf_guard", "hash", "submit");
        client.SetRequestsPerMinuteOverride(100);
        _db.AddRange(admin, owner, client);
        await _db.SaveChangesAsync();

        var audit = new StubAuditService();
        var service = CreateService(_db, admin.Id, audit);

        var result = await service.UpdateSettingsAsync(client.Id, new ApiClientSettingsPatch(
            NameChanged: true,
            Name: "Must Not Persist",
            ExpectedName: "Owner Guard",
            RateLimitChanged: true,
            RequestsPerMinuteOverride: 25,
            ExpectedRequestsPerMinuteOverride: 100,
            OwnerChanged: true,
            OwnerUserId: owner.Id,
            ExpectedOwnerUserId: null));

        Assert.False(result.Succeeded);
        Assert.Equal(AdminApiClientService.OwnerAssignmentError, result.Error);
        Assert.Empty(audit.Records);
        await using var check = new SealForgeDbContext(
            PostgreSqlFixture.CreateOptions(_container.GetConnectionString()));
        var stored = await check.ApiClients.SingleAsync(item => item.Id == client.Id);
        Assert.Equal("Owner Guard", stored.Name);
        Assert.Equal(100, stored.RequestsPerMinuteOverride);
        Assert.Null(stored.OwnerUserId);
    }

    private static AdminApiClientService CreateService(
        SealForgeDbContext db,
        Guid adminId,
        IAuditService auditService) =>
        new(
            db,
            new CredentialService(),
            new StubAdminActionAuthorizationService(new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = true,
                AdminUserId = adminId.ToString()
            }),
            new StubSessionAuthorizationGuard(),
            auditService,
            new PostgresDatabaseLockService());

    private sealed class CredentialService : IApiKeyCredentialService
    {
        public ApiKeyCredentialResult CreateKey(string name, string? scopes = null) =>
            new("plaintext-key", "sf_test_prefix", "hash",
                new ApiClient(name, "sf_test_prefix", "hash", scopes));

        public ApiKeyCredentialResult RotateKey(ApiClient client) =>
            throw new NotSupportedException();
    }

    private sealed class FailingAuditService : IAuditService
    {
        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Audit store unavailable.");

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;
    }
}
