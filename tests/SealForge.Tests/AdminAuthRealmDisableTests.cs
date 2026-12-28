using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class AdminAuthRealmDisableTests
{
    [Fact]
    public async Task Disable_RefusesAdminWithNoUsableIdentityInAnotherRealm()
    {
        await using var db = CreateDbContext();
        var realm = CreateLdapRealm();
        var admin = new User("LDAP Admin", isAdmin: true);
        admin.AddIdentity(new UserIdentity(
            "ldap.admin", realm, "CN=LDAP Admin,DC=corp,DC=test", isLdap: true));
        db.Users.Add(admin);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        var sessions = new StubSessionActivityStore();
        var audit = new StubAuditService();
        var service = CreateService(db, admin.Id, sessions, audit);

        var result = await service.SetRealmEnabledAsync(realm.Id, enabled: false);

        Assert.False(result.Succeeded);
        Assert.Contains("usable identity", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.True(realm.Enabled);
        Assert.Empty(sessions.Revocations);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task Disable_AllowsAdminWithLocalIdentity_AndRevokesAllAffectedSessions()
    {
        await using var db = CreateDbContext();
        var local = new AuthRealm("Local", AuthRealmProviderType.Local);
        var ldap = CreateLdapRealm();
        var admin = new User("Admin", isAdmin: true);
        admin.AddIdentity(new UserIdentity("admin", local, "local-hash"));
        admin.AddIdentity(new UserIdentity(
            "ldap.admin", ldap, "CN=Admin,DC=corp,DC=test", isLdap: true));
        var user = new User("Directory User");
        user.AddIdentity(new UserIdentity(
            "directory.user", ldap, "CN=Directory User,DC=corp,DC=test", isLdap: true));
        db.Users.AddRange(admin, user);
        db.AuthRealms.AddRange(local, ldap);
        await db.SaveChangesAsync();
        var sessions = new StubSessionActivityStore();
        var audit = new StubAuditService();
        var service = CreateService(db, admin.Id, sessions, audit);
        var oldStamp = admin.SecurityStamp;

        var result = await service.SetRealmEnabledAsync(ldap.Id, enabled: false);

        Assert.True(result.Succeeded, result.Error);
        Assert.NotEqual(oldStamp, admin.SecurityStamp);
        var survivingCookie = new ClaimsPrincipal(new ClaimsIdentity([
            new Claim(AuthConstants.AdminUserIdClaim, admin.Id.ToString()),
            new Claim(AuthConstants.SecurityStampClaim, oldStamp)
        ], "Test"));
        Assert.False((await new SecurityStampValidator(db).ValidateAsync(survivingCookie)).IsValid);
        Assert.False(ldap.Enabled);
        Assert.Contains(sessions.Revocations, entry =>
            entry.UserId == admin.Id && entry.Reason == "realm-disabled");
        Assert.Contains(sessions.Revocations, entry =>
            entry.UserId == user.Id && entry.Reason == "realm-disabled");
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.AuthRealmStateChanged &&
            record.Metadata is not null &&
            Equals(record.Metadata["Enabled"], false));
    }

    private static AdminAuthRealmService CreateService(
        SealForgeDbContext db,
        Guid adminId,
        ISessionActivityStore sessions,
        IAuditService audit) =>
        new(
            db,
            new StubAdminActionAuthorizationService(new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = true,
                AdminUserId = adminId.ToString()
            }),
            audit,
            new StubSessionAuthorizationGuard(),
            new StubLdapDirectoryService(),
            sessions);

    private static AuthRealm CreateLdapRealm()
    {
        var realm = new AuthRealm("Corporate Directory", AuthRealmProviderType.Ldap);
        realm.ConfigureLdap(
            "ldap.corp.test",
            636,
            "DC=corp,DC=test",
            null,
            null,
            null);
        return realm;
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"AdminAuthRealmDisable-{Guid.NewGuid()}")
            .Options;
        return new SealForgeDbContext(options);
    }
}
