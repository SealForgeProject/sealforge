using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;
using SealForge.Web.Auth;
using SealForge.Web.Services;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

public sealed class UserLifecyclePostgreSqlTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container = PostgreSqlFixture.CreateContainer();
    private SealForgeDbContext _db = null!;

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        _db = new SealForgeDbContext(PostgreSqlFixture.CreateOptions(_container.GetConnectionString()));
        await _db.Database.MigrateAsync();
    }

    public async Task DisposeAsync()
    {
        await _db.DisposeAsync();
        await _container.DisposeAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeleteAndRegisterAgain_PreservesHistoryButNotAccess(bool ldap)
    {
        Assert.False(_db.Database.HasPendingModelChanges());
        var admin = new User("Administrator", true);
        var realm = new AuthRealm("Test Realm", ldap ? AuthRealmProviderType.Ldap : AuthRealmProviderType.Local);
        admin.AddIdentity(ldap
            ? new UserIdentity("administrator", realm, "CN=Administrator,DC=corp,DC=test", isLdap: true)
            : new UserIdentity("administrator", realm, "admin-hash"));
        _db.AddRange(admin, realm);
        await _db.SaveChangesAsync();
        var sessions = new StubSessionActivityStore();
        var resolver = ldap
            ? new StubLdapDirectoryService
            {
                ResolveResult = new LdapDirectoryResult(true, null, "CN=Same User,DC=corp,DC=test")
            }
            : null;
        var service = Service(admin.Id, new DefaultAuditService(_db), sessions, resolver);
        var created = await service.CreateUserAsync("Old Account", "same.user", null, true, realm.Id,
            ldap ? "CN=Same User,DC=corp,DC=test" : null);
        var oldUser = Assert.IsType<User>(created.User);
        var oldStamp = oldUser.SecurityStamp;
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var permission = SigningTestInventory.Permission(certificate, oldUser.Id);
        var job = new SigningJob("app.exe", ArtifactType.Exe);
        job.BindPermission(permission, certificate, token);
        job.Enqueue();
        _db.AddRange(token, certificate, permission, job);
        await _db.SaveChangesAsync();
        var auth = new SigningPermissionAuthorizationService(_db);
        Assert.True((await auth.AuthorizeJobAsync(job)).IsAuthorized);

        Assert.True((await service.DeleteAsync(oldUser.Id)).Succeeded);
        var recreated = await service.CreateUserAsync("New Account", "SAME.USER", null, false, realm.Id,
            ldap ? "CN=Same User,DC=corp,DC=test" : null);
        var newUser = Assert.IsType<User>(recreated.User);
        _db.ChangeTracker.Clear();

        Assert.NotEqual(oldUser.Id, newUser.Id);
        Assert.NotNull((await _db.Users.SingleAsync(user => user.Id == oldUser.Id)).DeletedAt);
        Assert.False((await auth.AuthorizeJobAsync(job)).IsAuthorized);
        Assert.False((await auth.AuthorizeAsync(permission.Id, newUser.Id, null)).IsAuthorized);
        Assert.Equal(oldUser.Id, (await _db.SigningJobs.SingleAsync()).UserId);
        Assert.Equal(oldUser.Id, (await _db.SigningAssignments.SingleAsync()).UserId);
        Assert.Equal(3, await _db.UserIdentities.CountAsync());
        Assert.False((await _db.MfaStates.SingleAsync(state => state.UserId == newUser.Id)).Enrolled);
        Assert.Contains(sessions.Revocations, item => item.UserId == oldUser.Id && item.Reason == "user-deleted");
        Assert.Contains(await _db.AuditEvents.ToListAsync(), audit => audit.EventType == AuditEventTypes.UserDeleted);
        var principal = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim(AuthConstants.AdminUserIdClaim, oldUser.Id.ToString()),
            new Claim(AuthConstants.SecurityStampClaim, oldStamp)
        }, "Test"));
        Assert.False((await new SecurityStampValidator(_db).ValidateAsync(principal)).IsValid);
    }

    [Fact]
    public async Task IdentityUniqueness_IsCaseInsensitiveAndStillReservesDisabledAccounts()
    {
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        var first = new User("First");
        first.AddIdentity(new UserIdentity("Same.User", realm, "hash"));
        first.Disable();
        _db.Users.Add(first);
        await _db.SaveChangesAsync();
        var duplicate = new User("Second");
        duplicate.AddIdentity(new UserIdentity("SAME.USER", realm, "hash"));
        _db.Users.Add(duplicate);

        var exception = await Assert.ThrowsAsync<DbUpdateException>(() => _db.SaveChangesAsync());

        var postgres = Assert.IsType<Npgsql.PostgresException>(exception.InnerException);
        Assert.Equal(Npgsql.PostgresErrorCodes.UniqueViolation, postgres.SqlState);
        Assert.Equal("IX_user_identities_AuthRealmId_NormalizedUsername", postgres.ConstraintName);
    }

    [Fact]
    public async Task DeleteAsync_AuditFailureRollsBackUserAndIdentity()
    {
        var admin = new User("Administrator", true);
        var target = new User("Target");
        target.AddIdentity(new UserIdentity("target", new AuthRealm("Local", AuthRealmProviderType.Local), "hash"));
        _db.Users.AddRange(admin, target);
        await _db.SaveChangesAsync();
        var sessions = new StubSessionActivityStore();
        var service = Service(admin.Id, new FailingAuditService(), sessions);

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.DeleteAsync(target.Id));

        var persisted = await _db.Users.AsNoTracking().SingleAsync(user => user.Id == target.Id);
        Assert.Null(persisted.DeletedAt);
        Assert.True(persisted.Enabled);
        Assert.Null((await _db.UserIdentities.AsNoTracking().SingleAsync()).DeletedAt);
        Assert.Empty(sessions.Revocations);
    }

    private AdminUserManagementService Service(
        Guid adminId,
        IAuditService audit,
        ISessionActivityStore sessions,
        ILdapDirectoryService? resolver = null) =>
        new(_db, new StubAdminActionAuthorizationService(new AdminActionAuthorization
        {
            IsAdmin = true,
            IsMfaAuthenticated = true,
            IsMfaFresh = true,
            AdminUserId = adminId.ToString()
        }), new StubSessionAuthorizationGuard(), audit, sessions, new PostgresDatabaseLockService(), resolver);

    private sealed class FailingAuditService : IAuditService
    {
        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Audit persistence failed.");

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;
    }
}
