using Microsoft.EntityFrameworkCore;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

/// <summary>
/// Real PostgreSQL evidence for the bootstrap boundary: the password must not be
/// stored in plaintext and the unique SetupCompleted key must close the
/// two-operator race.
/// </summary>
public sealed class FirstAdminPostgreSqlTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container = PostgreSqlFixture.CreateContainer();
    private DbContextOptions<SealForgeDbContext> _options = null!;

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        _options = PostgreSqlFixture.CreateOptions(_container.GetConnectionString());
        await using var db = new SealForgeDbContext(_options);
        await db.Database.MigrateAsync();
    }

    public async Task DisposeAsync() => await _container.DisposeAsync();

    [Fact]
    public async Task Create_StoresAHashAndOneAdministratorUnderConcurrentAttempts()
    {
        await using (var seed = new SealForgeDbContext(_options))
        {
            seed.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
            await seed.SaveChangesAsync();
        }

        async Task<FirstAdminResult> Attempt(string username)
        {
            await using var db = new SealForgeDbContext(_options);
            return await FirstAdminService.CreateAsync(db, "Admin", username, "SecureP@ssw0rd!");
        }

        var results = await Task.WhenAll(Attempt("admin.one"), Attempt("admin.two"));

        Assert.Single(results, result => result.Succeeded);
        await using var verify = new SealForgeDbContext(_options);
        var identity = await verify.UserIdentities.SingleAsync();
        Assert.DoesNotContain("SecureP@ssw0rd!", identity.PasswordHash);
        Assert.Single(await verify.Users.ToListAsync());
        Assert.Single(await verify.MfaStates.ToListAsync());
        Assert.Equal("true", (await verify.RuntimeConfigurations.SingleAsync(rc => rc.Key == "SetupCompleted")).Value);
    }
}
