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
            new FailingAuditService());

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.CreateAsync("CI Pipeline", owner.Id, "submit", null, null));

        Assert.Empty(await _db.ApiClients.ToListAsync());
    }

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
