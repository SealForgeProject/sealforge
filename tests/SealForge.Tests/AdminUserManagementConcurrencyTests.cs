using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

/// <summary>
/// Two administrators demoting each other at the same time must not remove the
/// last enabled administrator. The advisory lock serializes both transactions.
/// </summary>
public sealed class AdminUserManagementConcurrencyTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container = PostgreSqlFixture.CreateContainer();
    private string _connectionString = null!;

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        _connectionString = _container.GetConnectionString();
        await using var db = new SealForgeDbContext(PostgreSqlFixture.CreateOptions(_connectionString));
        await db.Database.EnsureCreatedAsync();
    }

    public async Task DisposeAsync() => await _container.DisposeAsync();

    [Fact]
    public async Task ConcurrentMutualDemotion_LeavesAtLeastOneAdministrator()
    {
        Guid adminAId;
        Guid adminBId;
        await using (var seed = new SealForgeDbContext(PostgreSqlFixture.CreateOptions(_connectionString)))
        {
            var adminA = new User("Admin A", isAdmin: true);
            var adminB = new User("Admin B", isAdmin: true);
            var local = new AuthRealm("Local", SealForge.Domain.Enums.AuthRealmProviderType.Local);
            adminA.AddIdentity(new UserIdentity("admin.a", local, "hash-a"));
            adminB.AddIdentity(new UserIdentity("admin.b", local, "hash-b"));
            adminAId = adminA.Id;
            adminBId = adminB.Id;
            seed.Users.AddRange(adminA, adminB);
            seed.AuthRealms.Add(local);
            await seed.SaveChangesAsync();
        }

        await using var dbA = new SealForgeDbContext(PostgreSqlFixture.CreateOptions(_connectionString));
        await using var dbB = new SealForgeDbContext(PostgreSqlFixture.CreateOptions(_connectionString));
        var serviceA = CreateService(dbA, adminAId);
        var serviceB = CreateService(dbB, adminBId);

        var results = await Task.WhenAll(
            serviceA.SetAdminRoleAsync(adminBId, false),
            serviceB.SetAdminRoleAsync(adminAId, false));

        Assert.Single(results, result => result.Succeeded);
        await using var verify = new SealForgeDbContext(PostgreSqlFixture.CreateOptions(_connectionString));
        Assert.True(await verify.Users.CountAsync(user =>
            user.Enabled && user.IsAdmin && user.DeletedAt == null) >= 1);
    }

    private static AdminUserManagementService CreateService(SealForgeDbContext db, Guid adminId) =>
        new(
            db,
            new StubAdminActionAuthorizationService(new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = true,
                AdminUserId = adminId.ToString()
            }),
            new StubSessionAuthorizationGuard(),
            new StubAuditService(),
            new StubSessionActivityStore(),
            new PostgresDatabaseLockService());
}
