using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class AdminUserManagementServiceTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Administrator_CannotDisableOrDemoteSelfEvenWithAnotherAdmin(bool demote)
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        db.Users.AddRange(admin, new User("Other Admin", isAdmin: true));
        await db.SaveChangesAsync();
        var stamp = admin.SecurityStamp;
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = demote
            ? await service.SetAdminRoleAsync(admin.Id, false)
            : await service.SetEnabledAsync(admin.Id, false);

        Assert.False(result.Succeeded);
        Assert.Contains("own", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.True(admin.Enabled);
        Assert.True(admin.IsAdmin);
        Assert.Equal(stamp, admin.SecurityStamp);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task SetEnabledAsync_RefusesWhenOnlyOtherAdminHasNoUsableIdentity()
    {
        await using var db = CreateDbContext();
        var actor = new User("Actor Admin", isAdmin: true);
        var target = new User("Target Admin", isAdmin: true);
        var local = new AuthRealm("Local", AuthRealmProviderType.Local);
        var disabledLdap = CreateLdapRealm();
        disabledLdap.SetEnabled(false);
        actor.AddIdentity(new UserIdentity(
            "actor.admin", disabledLdap, "CN=Actor Admin,DC=corp,DC=test", isLdap: true));
        target.AddIdentity(new UserIdentity("target.admin", local, "local-hash"));
        db.Users.AddRange(actor, target);
        db.AuthRealms.AddRange(local, disabledLdap);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(actor.Id), audit);

        var result = await service.SetEnabledAsync(target.Id, enabled: false);

        Assert.False(result.Succeeded);
        Assert.Contains("last enabled administrator", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.True(target.Enabled);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task SetEnabledAsync_AllowsAdminWithUsableIdentityInAnotherEnabledRealm()
    {
        await using var db = CreateDbContext();
        var actor = new User("Actor Admin", isAdmin: true);
        var target = new User("Target Admin", isAdmin: true);
        var local = new AuthRealm("Local", AuthRealmProviderType.Local);
        actor.AddIdentity(new UserIdentity("actor.admin", local, "actor-hash"));
        target.AddIdentity(new UserIdentity("target.admin", local, "target-hash"));
        db.Users.AddRange(actor, target);
        db.AuthRealms.Add(local);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(actor.Id), audit);

        var result = await service.SetEnabledAsync(target.Id, enabled: false);

        Assert.True(result.Succeeded);
        Assert.False(target.Enabled);
        Assert.Contains(audit.Records, record => record.EventType == AuditEventTypes.UserDisabled);
    }

    [Fact]
    public async Task SetAdminRoleAsync_RefusesWhenOnlyOtherAdminHasNoUsableIdentity()
    {
        await using var db = CreateDbContext();
        var actor = new User("Actor Admin", isAdmin: true);
        var target = new User("Target Admin", isAdmin: true);
        var local = new AuthRealm("Local", AuthRealmProviderType.Local);
        var disabledLdap = CreateLdapRealm();
        disabledLdap.SetEnabled(false);
        actor.AddIdentity(new UserIdentity(
            "actor.admin", disabledLdap, "CN=Actor Admin,DC=corp,DC=test", isLdap: true));
        target.AddIdentity(new UserIdentity("target.admin", local, "local-hash"));
        db.Users.AddRange(actor, target);
        db.AuthRealms.AddRange(local, disabledLdap);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(actor.Id), audit);

        var result = await service.SetAdminRoleAsync(target.Id, isAdmin: false);

        Assert.False(result.Succeeded);
        Assert.True(target.IsAdmin);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task DeleteAsync_CannotDeleteSelf()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        db.Users.AddRange(admin, new User("Other Admin", isAdmin: true));
        await db.SaveChangesAsync();
        var audit = new StubAuditService();

        var result = await CreateService(db, FreshAdmin(admin.Id), audit).DeleteAsync(admin.Id);

        Assert.False(result.Succeeded);
        Assert.Null(admin.DeletedAt);
        Assert.True(admin.Enabled);
        Assert.Empty(audit.Records);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeleteAsync_PreservesRecordsAndAllowsFreshRegistration(bool ldap)
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var realm = ldap ? CreateLdapRealm() : new AuthRealm("Local", AuthRealmProviderType.Local);
        var adminIdentity = ldap
            ? new UserIdentity("admin", realm, "CN=Admin,DC=corp,DC=test", isLdap: true)
            : new UserIdentity("admin", realm, "admin-hash");
        admin.AddIdentity(adminIdentity);
        db.Users.Add(admin);
        db.AuthRealms.Add(realm);
        db.UserIdentities.Add(adminIdentity);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var resolver = new StubLdapDirectoryService
        {
            ResolveResult = new LdapDirectoryResult(
                true, null, "CN=Same User,DC=corp,DC=test")
        };
        var service = CreateService(db, FreshAdmin(admin.Id), audit, ldap ? resolver : null);
        var created = await service.CreateUserAsync("Old User", "same.user", null, true, realm.Id,
            ldap ? "CN=Same User,DC=corp,DC=test" : null);
        var oldUser = Assert.IsType<User>(created.User);
        var stamp = oldUser.SecurityStamp;
        var oldMfa = await db.MfaStates.SingleAsync(state => state.UserId == oldUser.Id);
        oldMfa.MarkEnrolled("protected-totp");
        db.RecoveryCodes.Add(new RecoveryCode(oldUser.Id, "old-recovery-hash"));
        var resetCode = new PasswordResetCode(oldUser.Id, "old-reset-hash", admin.Id, TimeSpan.FromMinutes(30));
        db.PasswordResetCodes.Add(resetCode);
        var client = new ApiClient("Owned Client", "prefix", "key-hash");
        client.AssignOwner(oldUser.Id);
        db.ApiClients.Add(client);
        await db.SaveChangesAsync();

        var deleted = await service.DeleteAsync(oldUser.Id);
        var recreated = await service.CreateUserAsync("New User", "SAME.USER", null, false, realm.Id,
            ldap ? "CN=Same User,DC=corp,DC=test" : null);

        Assert.True(deleted.Succeeded);
        Assert.NotNull(oldUser.DeletedAt);
        Assert.False(oldUser.Enabled);
        Assert.NotEqual(stamp, oldUser.SecurityStamp);
        var oldIdentity = await db.UserIdentities.SingleAsync(identity => identity.UserId == oldUser.Id);
        Assert.NotNull(oldIdentity.DeletedAt);
        Assert.False(oldIdentity.Enabled);
        Assert.Equal("same.user", oldIdentity.Username);
        Assert.Null(oldMfa.MfaProtectedData);
        Assert.Empty(await db.RecoveryCodes.Where(code => code.UserId == oldUser.Id).ToListAsync());
        Assert.True(resetCode.IsUsed);
        Assert.True(recreated.Succeeded);
        var newUser = Assert.IsType<User>(recreated.User);
        Assert.NotEqual(oldUser.Id, newUser.Id);
        Assert.False(newUser.IsAdmin);
        Assert.False((await db.MfaStates.SingleAsync(state => state.UserId == newUser.Id)).Enrolled);
        Assert.True(client.Enabled);
        Assert.Equal(oldUser.Id, client.OwnerUserId);
        Assert.False((await service.SetEnabledAsync(oldUser.Id, true)).Succeeded);
        Assert.False((await service.SetAdminRoleAsync(oldUser.Id, true)).Succeeded);
        Assert.Contains(audit.Records, record => record.EventType == AuditEventTypes.UserDeleted);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MfaReset_WorksForBothRealmsAndInvalidatesSessions(bool ldap)
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var realm = ldap ? CreateLdapRealm() : new AuthRealm("Local", AuthRealmProviderType.Local);
        target.AddIdentity(ldap
            ? new UserIdentity("target", realm, "CN=Target,DC=corp,DC=test", isLdap: true)
            : new UserIdentity("target", realm, "password-hash"));
        var state = new MfaState(target.Id);
        state.MarkEnrolled("protected-totp");
        db.Users.AddRange(admin, target);
        db.MfaStates.Add(state);
        db.RecoveryCodes.Add(new RecoveryCode(target.Id, "old-code-hash"));
        await db.SaveChangesAsync();
        var stamp = target.SecurityStamp;
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.ResetMfaAsync(target.Id);

        Assert.True(result.Succeeded);
        Assert.NotEqual(stamp, target.SecurityStamp);
        Assert.False(state.Enrolled);
        Assert.True(state.ResetRequired);
        Assert.False(state.RecoveryCodeReenrollRequired);
        Assert.Empty(await db.RecoveryCodes.ToListAsync());
        Assert.Single(audit.Records);
    }

    [Fact]
    public async Task MfaReset_AllowsSelfAndRevokesOwnSessions()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var state = new MfaState(admin.Id);
        state.MarkEnrolled("protected-totp");
        db.Users.Add(admin);
        db.MfaStates.Add(state);
        db.RecoveryCodes.Add(new RecoveryCode(admin.Id, "old-code-hash"));
        await db.SaveChangesAsync();
        var stamp = admin.SecurityStamp;
        var audit = new StubAuditService();
        var sessionStore = new StubSessionActivityStore();
        var service = new AdminUserManagementService(
            db,
            new StubAdminActionAuthorizationService(FreshAdmin(admin.Id)),
            new StubSessionAuthorizationGuard(),
            audit,
            sessionStore,
            new TestDatabaseLockService());

        var result = await service.ResetMfaAsync(admin.Id);

        Assert.True(result.Succeeded);
        Assert.NotEqual(stamp, admin.SecurityStamp);
        Assert.Contains(sessionStore.Revocations, entry => entry.UserId == admin.Id);
        Assert.Single(audit.Records);
        Assert.Equal(admin.Id, audit.Records[0].ActorUserId);
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("mfa")]
    public async Task LifecycleMutations_RejectStaleMfa(string action)
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var state = new MfaState(target.Id);
        state.MarkEnrolled("protected-totp");
        db.Users.AddRange(admin, target);
        db.MfaStates.Add(state);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, StaleAdmin(admin.Id), audit);

        var result = action == "delete"
            ? await service.DeleteAsync(target.Id)
            : await service.ResetMfaAsync(target.Id);

        Assert.False(result.Succeeded);
        Assert.Null(target.DeletedAt);
        Assert.True(state.Enrolled);
        Assert.False(state.RecoveryCodeReenrollRequired);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task ResetMfaAsync_InitializesMissingStateForExplicitReenrollment()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", true);
        var target = new User("Target");
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        Assert.True((await service.ResetMfaAsync(target.Id)).Succeeded);

        var state = await db.MfaStates.SingleAsync();
        Assert.Equal(target.Id, state.UserId);
        Assert.True(state.ResetRequired);
        Assert.False(state.Enrolled);
    }

    [Fact]
    public async Task SetEnabledAsync_DisablesUserAndPersistsSessionInvalidation()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var originalStamp = target.SecurityStamp;
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.SetEnabledAsync(target.Id, enabled: false);

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.False(target.Enabled);
        Assert.NotEqual(originalStamp, target.SecurityStamp);
        Assert.Contains(audit.Records, r =>
            r.EventType == AuditEventTypes.UserDisabled &&
            r.Outcome == AuditOutcomes.Success &&
            r.ActorUserId == admin.Id);
    }

    [Fact]
    public async Task SetAdminRoleAsync_PromotesUserAndPersistsSessionInvalidation()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var originalStamp = target.SecurityStamp;
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.SetAdminRoleAsync(target.Id, isAdmin: true);

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.True(target.IsAdmin);
        Assert.NotEqual(originalStamp, target.SecurityStamp);
        Assert.Contains(audit.Records, r =>
            r.EventType == AuditEventTypes.UserAdminRoleGranted &&
            r.Outcome == AuditOutcomes.Success &&
            r.ActorUserId == admin.Id);
    }

    [Fact]
    public async Task CreateUserAsync_LocalRealmHashesPasswordAndLeavesMfaUnenrolled()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var localRealm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.Users.Add(admin);
        db.AuthRealms.Add(localRealm);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.CreateUserAsync(
            "  New User  ",
            "  newuser  ",
            "Initial-password-123",
            isAdmin: true,
            realmId: localRealm.Id);

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.NotNull(result.User);
        Assert.Equal("New User", result.User!.DisplayName);
        Assert.True(result.User.IsAdmin);
        Assert.False(result.User.MfaEnrolled);
        var mfaState = await db.MfaStates.SingleAsync(state => state.UserId == result.User.Id);
        Assert.False(mfaState.Enrolled);
        Assert.False(mfaState.ResetRequired);

        var identity = await db.UserIdentities.SingleAsync(identity => identity.UserId == result.User.Id);
        Assert.Equal(localRealm.Id, identity.AuthRealmId);
        Assert.Equal("newuser", identity.Username);
        Assert.NotNull(identity.PasswordHash);
        Assert.NotEqual("Initial-password-123", identity.PasswordHash);
        Assert.Equal(
            PasswordVerificationResult.Success,
            new PasswordHasher<User>().VerifyHashedPassword(
                result.User,
                identity.PasswordHash,
                "Initial-password-123"));
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.UserCreated &&
            record.Outcome == AuditOutcomes.Success &&
            record.ActorUserId == admin.Id);
    }

    [Fact]
    public async Task CreateUserAsync_WithoutPasswordReturnsGeneratedPasswordThatVerifies()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var localRealm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.Users.Add(admin);
        db.AuthRealms.Add(localRealm);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var result = await service.CreateUserAsync(
            "Reset User",
            "reset.user",
            initialPassword: null,
            isAdmin: false,
            realmId: localRealm.Id);

        Assert.True(result.Succeeded);
        Assert.NotNull(result.User);
        var generatedPassword = Assert.IsType<string>(result.InitialPassword);
        Assert.Null(PasswordPolicy.ValidateNewPassword(generatedPassword));
        var identity = await db.UserIdentities.SingleAsync(identity => identity.UserId == result.User!.Id);
        Assert.NotNull(identity.PasswordHash);
        Assert.Equal(
            PasswordVerificationResult.Success,
            new PasswordHasher<User>().VerifyHashedPassword(
                result.User,
                identity.PasswordHash,
                generatedPassword));
        var mfaState = await db.MfaStates.SingleAsync(state => state.UserId == result.User.Id);
        Assert.False(mfaState.Enrolled);
    }

    [Fact]
    public async Task CreateUserAsync_UnknownRealmIsRejected()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var localRealm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.Users.Add(admin);
        db.AuthRealms.Add(localRealm);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var result = await service.CreateUserAsync(
            "Directory User",
            "directory.user",
            initialPassword: null,
            isAdmin: false,
            realmId: Guid.NewGuid());

        Assert.False(result.Succeeded);
        Assert.Contains("not available", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, await db.Users.CountAsync());
        Assert.Empty(await db.UserIdentities.ToListAsync());
        Assert.Empty(await db.MfaStates.ToListAsync());
    }

    [Fact]
    public async Task CreateUserAsync_LdapRealmRejectsInitialPassword()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var corpRealm = CreateLdapRealm();
        db.Users.Add(admin);
        db.AuthRealms.Add(corpRealm);
        await db.SaveChangesAsync();
        var resolver = new StubLdapDirectoryService();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService(), resolver);

        var result = await service.CreateUserAsync(
            "Directory User",
            "directory.user",
            initialPassword: "Initial-password-123",
            isAdmin: false,
            realmId: corpRealm.Id);

        Assert.False(result.Succeeded);
        Assert.Contains("do not have a local password", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, resolver.ResolveCalls);
        Assert.Equal(1, await db.Users.CountAsync());
        Assert.Empty(await db.UserIdentities.ToListAsync());
    }

    [Fact]
    public async Task CreateUserAsync_LdapRealmReturnsResolverFailureReason()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var corpRealm = CreateLdapRealm();
        db.Users.Add(admin);
        db.AuthRealms.Add(corpRealm);
        await db.SaveChangesAsync();
        var resolver = new StubLdapDirectoryService
        {
            ResolveResult = new LdapDirectoryResult(false, "No matching directory entry was found.", null)
        };
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService(), resolver);

        var result = await service.CreateUserAsync(
            "Directory User",
            "directory.user",
            initialPassword: null,
            isAdmin: false,
            realmId: corpRealm.Id);

        Assert.False(result.Succeeded);
        Assert.Equal("No matching directory entry was found.", result.Error);
        Assert.Equal(1, resolver.ResolveCalls);
        Assert.Equal(1, await db.Users.CountAsync());
        Assert.Empty(await db.UserIdentities.ToListAsync());
    }

    [Fact]
    public async Task CreateUserAsync_LdapRealmCreatesIdentityWithResolvedDistinguishedName()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var ldapRealm = CreateLdapRealm();
        db.Users.Add(admin);
        db.AuthRealms.Add(ldapRealm);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var resolver = new StubLdapDirectoryService
        {
            ResolveResult = new LdapDirectoryResult(
                true, null, "CN=Directory User,OU=People,DC=corp,DC=test")
        };
        var service = CreateService(db, FreshAdmin(admin.Id), audit, resolver);

        var result = await service.CreateUserAsync(
            "Directory User",
            "directory.user",
            initialPassword: null,
            isAdmin: false,
            realmId: ldapRealm.Id);

        Assert.True(result.Succeeded);
        Assert.NotNull(result.User);
        var identity = await db.UserIdentities.SingleAsync(
            candidate => candidate.UserId == result.User!.Id);
        Assert.Equal(ldapRealm.Id, identity.AuthRealmId);
        Assert.Equal("CN=Directory User,OU=People,DC=corp,DC=test", identity.DistinguishedName);
        Assert.Null(identity.PasswordHash);
        var mfaState = await db.MfaStates.SingleAsync(state => state.UserId == result.User.Id);
        Assert.False(mfaState.Enrolled);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.UserCreated &&
            record.Metadata is not null &&
            Equals(record.Metadata["AuthRealm"], ldapRealm.Name));
    }

    [Fact]
    public async Task CreateUserAsync_LdapRealmRejectsMismatchedSuppliedDistinguishedName()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var ldapRealm = CreateLdapRealm();
        db.Users.Add(admin);
        db.AuthRealms.Add(ldapRealm);
        await db.SaveChangesAsync();
        var resolver = new StubLdapDirectoryService
        {
            ResolveResult = new LdapDirectoryResult(
                true, null, "CN=Directory User,OU=People,DC=corp,DC=test")
        };
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService(), resolver);

        var result = await service.CreateUserAsync(
            "Directory User",
            "directory.user",
            initialPassword: null,
            isAdmin: false,
            realmId: ldapRealm.Id,
            distinguishedName: "CN=Other User,OU=People,DC=corp,DC=test");

        Assert.False(result.Succeeded);
        Assert.Contains("does not match", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, resolver.ResolveCalls);
        Assert.Equal(1, await db.Users.CountAsync());
        Assert.Empty(await db.UserIdentities.ToListAsync());
    }

    [Fact]
    public async Task CreateUserAsync_WithoutUsernameIsRejected()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var localRealm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.Users.Add(admin);
        db.AuthRealms.Add(localRealm);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var result = await service.CreateUserAsync(
            "No Username",
            "   ",
            initialPassword: null,
            isAdmin: false,
            realmId: localRealm.Id);

        Assert.False(result.Succeeded);
        Assert.Contains("Username is required", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, await db.Users.CountAsync());
        Assert.Empty(await db.UserIdentities.ToListAsync());
    }

    [Fact]
    public async Task CreateUserAsync_DuplicateUsernameInLocalRealmIsRejected()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var localRealm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.Users.Add(admin);
        db.AuthRealms.Add(localRealm);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var first = await service.CreateUserAsync(
            "First User", "duplicate.user", initialPassword: null, isAdmin: false, realmId: localRealm.Id);
        var second = await service.CreateUserAsync(
            "Second User", "DUPLICATE.USER", initialPassword: null, isAdmin: false, realmId: localRealm.Id);

        Assert.True(first.Succeeded);
        Assert.False(second.Succeeded);
        Assert.Contains("already exists", second.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, await db.Users.CountAsync());
        Assert.Equal(1, await db.UserIdentities.CountAsync());
    }

    [Fact]
    public async Task CreateUserAsync_CreatedUserCanBeLookedUpByUsername()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var localRealm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.Users.Add(admin);
        db.AuthRealms.Add(localRealm);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var result = await service.CreateUserAsync(
            "Lookup User", "lookup.user", initialPassword: null, isAdmin: false, realmId: localRealm.Id);

        Assert.True(result.Succeeded);
        var found = await db.Users.SingleAsync(user =>
            db.UserIdentities.Any(identity =>
                identity.UserId == user.Id &&
                identity.AuthRealmId == localRealm.Id &&
                identity.Username == "lookup.user"));
        Assert.Equal(result.User!.Id, found.Id);
    }

    [Fact]
    public async Task SetEnabledAsync_StaleMfaIsDeniedWithoutMutation()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var originalStamp = target.SecurityStamp;
        var audit = new StubAuditService();
        var service = CreateService(db, StaleAdmin(admin.Id), audit);

        var result = await service.SetEnabledAsync(target.Id, enabled: false);

        Assert.False(result.Succeeded);
        Assert.False(result.Changed);
        Assert.True(target.Enabled);
        Assert.Equal(originalStamp, target.SecurityStamp);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task SetAdminRoleAsync_SelfDemotionIsRejected()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        db.Users.Add(admin);
        await db.SaveChangesAsync();
        var originalStamp = admin.SecurityStamp;
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.SetAdminRoleAsync(admin.Id, isAdmin: false);

        Assert.False(result.Succeeded);
        Assert.False(result.Changed);
        Assert.True(admin.IsAdmin);
        Assert.Equal(originalStamp, admin.SecurityStamp);
        Assert.Contains("own", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task SetEnabledAsync_ClaimedAdminWhoIsNotCurrentAdminIsDenied()
    {
        await using var db = CreateDbContext();
        var claimedAdmin = new User("Former Admin");
        var target = new User("Target");
        db.Users.AddRange(claimedAdmin, target);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(claimedAdmin.Id), audit);

        var result = await service.SetEnabledAsync(target.Id, enabled: false);

        Assert.False(result.Succeeded);
        Assert.True(target.Enabled);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task UpdateUserAsync_ChangesDisplayNameWithoutInvalidatingSessions()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Old Name");
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var stamp = target.SecurityStamp;
        var audit = new StubAuditService();
        var sessions = new StubSessionActivityStore();
        var service = new AdminUserManagementService(
            db,
            new StubAdminActionAuthorizationService(FreshAdmin(admin.Id)),
            new StubSessionAuthorizationGuard(),
            audit,
            sessions,
            new TestDatabaseLockService());

        var result = await service.UpdateUserAsync(target.Id, "  New Name  ", null);

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.Equal("New Name", target.DisplayName);
        Assert.Equal(stamp, target.SecurityStamp);
        Assert.Empty(sessions.Revocations);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.UserDisplayNameChanged &&
            record.ActorUserId == admin.Id &&
            record.Metadata is not null &&
            Equals(record.Metadata["OldDisplayName"], "Old Name") &&
            Equals(record.Metadata["NewDisplayName"], "New Name"));
    }

    [Fact]
    public async Task UpdateUserAsync_ChangesUsernameAndRevokesSessions()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        target.AddIdentity(new UserIdentity("old.user", realm, "password-hash"));
        db.Users.AddRange(admin, target);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        var stamp = target.SecurityStamp;
        var audit = new StubAuditService();
        var sessions = new StubSessionActivityStore();
        var service = new AdminUserManagementService(
            db,
            new StubAdminActionAuthorizationService(FreshAdmin(admin.Id)),
            new StubSessionAuthorizationGuard(),
            audit,
            sessions,
            new TestDatabaseLockService());

        var result = await service.UpdateUserAsync(target.Id, "Target", "new.user");

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.NotEqual(stamp, target.SecurityStamp);
        var identity = await db.UserIdentities.SingleAsync(candidate => candidate.UserId == target.Id);
        Assert.Equal("new.user", identity.Username);
        Assert.Contains(sessions.Revocations, entry => entry.UserId == target.Id);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.UserUsernameChanged &&
            record.Metadata is not null &&
            Equals(record.Metadata["OldUsername"], "old.user") &&
            Equals(record.Metadata["NewUsername"], "new.user"));
    }

    [Fact]
    public async Task UpdateUserAsync_RejectsDuplicateUsernameIgnoringCase()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var first = new User("First");
        var second = new User("Second");
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        first.AddIdentity(new UserIdentity("taken.user", realm, "password-hash"));
        second.AddIdentity(new UserIdentity("other.user", realm, "password-hash"));
        db.Users.AddRange(admin, first, second);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var result = await service.UpdateUserAsync(second.Id, "Second", "TAKEN.USER");

        Assert.False(result.Succeeded);
        Assert.Contains("already exists", result.Error, StringComparison.OrdinalIgnoreCase);
        var identity = await db.UserIdentities.SingleAsync(candidate => candidate.UserId == second.Id);
        Assert.Equal("other.user", identity.Username);
    }

    [Fact]
    public async Task UpdateUserAsync_RejectsUsernameChangeForLdapOnlyUserButAllowsDisplayName()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Directory User");
        var realm = CreateLdapRealm();
        target.AddIdentity(new UserIdentity("directory.user", realm, "CN=Directory User,DC=corp,DC=test", isLdap: true));
        db.Users.AddRange(admin, target);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var rejected = await service.UpdateUserAsync(target.Id, "Directory User", "renamed.user");
        var displayOnly = await service.UpdateUserAsync(target.Id, "Directory Display", null);

        Assert.False(rejected.Succeeded);
        Assert.Contains("local identity", rejected.Error, StringComparison.OrdinalIgnoreCase);
        Assert.True(displayOnly.Succeeded);
        Assert.Equal("Directory Display", target.DisplayName);
    }

    [Fact]
    public async Task LdapUserSync_BackfillsImmutableIdAndRenamesDirectoryFields()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Old Display");
        var realm = CreateLdapRealm();
        var identity = new UserIdentity(
            "old.user", realm, "CN=Old User,DC=corp,DC=test", isLdap: true);
        target.AddIdentity(identity);
        db.Users.AddRange(admin, target);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        var stamp = target.SecurityStamp;
        var directory = new StubLdapDirectoryService
        {
            ListResult = new LdapDirectoryListResult(true, null,
            [
                // The DN is the stable match key before an immutable ID is
                // known; the directory renames the username and display name.
                new LdapDirectoryAccount(
                    "new.user",
                    "CN=Old User,DC=corp,DC=test",
                    "New Display",
                    "9d8f7c1e-2a3b-4c5d-8e9f-0a1b2c3d4e5f")
            ])
        };
        var audit = new StubAuditService();
        var sessions = new StubSessionActivityStore();
        var service = new LdapUserSyncService(
            db,
            directory,
            new StubAdminActionAuthorizationService(FreshAdmin(admin.Id)),
            audit,
            sessions);

        var result = await service.SyncRealmAsync(realm.Id);

        Assert.True(result.Succeeded);
        Assert.Equal(1, result.Updated);
        Assert.Equal("new.user", identity.Username);
        Assert.Equal("CN=Old User,DC=corp,DC=test", identity.DistinguishedName);
        Assert.Equal("9d8f7c1e-2a3b-4c5d-8e9f-0a1b2c3d4e5f", identity.DirectoryObjectId);
        Assert.Equal("New Display", target.DisplayName);
        Assert.NotEqual(stamp, target.SecurityStamp);
        Assert.Contains(sessions.Revocations, entry => entry.UserId == target.Id);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.LdapRealmUsersSynchronized);
    }

    [Fact]
    public async Task LdapUserSync_DoesNotRelinkANewObjectAtTheOldDn()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Directory User");
        var realm = CreateLdapRealm();
        var identity = new UserIdentity(
            "directory.user", realm, "CN=Directory User,DC=corp,DC=test", isLdap: true);
        identity.SetDirectoryObjectId("11111111-1111-1111-1111-111111111111");
        target.AddIdentity(identity);
        db.Users.AddRange(admin, target);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        var directory = new StubLdapDirectoryService
        {
            ListResult = new LdapDirectoryListResult(true, null,
            [
                new LdapDirectoryAccount(
                    "directory.user",
                    "CN=Directory User,DC=corp,DC=test",
                    "Recreated Object",
                    "22222222-2222-2222-2222-222222222222")
            ])
        };
        var service = new LdapUserSyncService(
            db,
            directory,
            new StubAdminActionAuthorizationService(FreshAdmin(admin.Id)),
            new StubAuditService(),
            new StubSessionActivityStore());

        var result = await service.SyncRealmAsync(realm.Id);

        Assert.True(result.Succeeded);
        Assert.Equal(0, result.Updated);
        Assert.Equal(1, result.Conflicts);
        Assert.Equal("11111111-1111-1111-1111-111111111111", identity.DirectoryObjectId);
        Assert.Equal("Directory User", target.DisplayName);
    }

    [Fact]
    public async Task UpdateUserAsync_RefreshLdapIdentity_UpdatesChangedDistinguishedName()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Directory User");
        var realm = CreateLdapRealm();
        target.AddIdentity(new UserIdentity(
            "directory.user", realm, "CN=Old Place,OU=People,DC=corp,DC=test", isLdap: true));
        db.Users.AddRange(admin, target);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var resolver = new StubLdapDirectoryService
        {
            ResolveResult = new LdapDirectoryResult(
                true, null, "CN=New Place,OU=People,DC=corp,DC=test")
        };
        var service = CreateService(db, FreshAdmin(admin.Id), audit, resolver);

        var result = await service.UpdateUserAsync(
            target.Id, "Directory User", null, refreshLdapIdentity: true);

        Assert.True(result.Succeeded);
        Assert.Equal(1, resolver.ResolveCalls);
        var identity = await db.UserIdentities.SingleAsync(candidate => candidate.UserId == target.Id);
        Assert.Equal("CN=New Place,OU=People,DC=corp,DC=test", identity.DistinguishedName);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.UserDirectoryIdentityRefreshed);
    }

    [Fact]
    public async Task UpdateUserAsync_RefreshLdapIdentity_LookupFailureLeavesStoredDn()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Directory User");
        var realm = CreateLdapRealm();
        target.AddIdentity(new UserIdentity(
            "directory.user", realm, "CN=Old Place,OU=People,DC=corp,DC=test", isLdap: true));
        db.Users.AddRange(admin, target);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        var resolver = new StubLdapDirectoryService
        {
            ResolveResult = new LdapDirectoryResult(
                false, "The LDAP directory account could not be resolved.", null)
        };
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService(), resolver);

        var result = await service.UpdateUserAsync(
            target.Id, "Directory Display", null, refreshLdapIdentity: true);

        Assert.False(result.Succeeded);
        Assert.Contains("could not be resolved", result.Error, StringComparison.OrdinalIgnoreCase);
        var identity = await db.UserIdentities.SingleAsync(candidate => candidate.UserId == target.Id);
        Assert.Equal("CN=Old Place,OU=People,DC=corp,DC=test", identity.DistinguishedName);
    }

    [Fact]
    public async Task UpdateUserAsync_StaleMfaIsDeniedWithoutMutation()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var service = CreateService(db, StaleAdmin(admin.Id), new StubAuditService());

        var result = await service.UpdateUserAsync(target.Id, "Changed", null);

        Assert.False(result.Succeeded);
        Assert.Equal("Target", target.DisplayName);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task UpdateUserAsync_RejectsBlankDisplayName(string displayName)
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var result = await service.UpdateUserAsync(target.Id, displayName, null);

        Assert.False(result.Succeeded);
        Assert.Equal("Target", target.DisplayName);
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"AdminUserManagement-{Guid.NewGuid()}")
            .Options;
        return new SealForgeDbContext(options);
    }

    private static AuthRealm CreateLdapRealm()
    {
        var realm = new AuthRealm("Corporate Directory", AuthRealmProviderType.Ldap);
        realm.ConfigureLdap(
            "ldap.corp.test",
            636,
            "DC=corp,DC=test",
            "CN=svc-sealforge,DC=corp,DC=test",
            "service-secret",
            null);
        return realm;
    }

    private static AdminUserManagementService CreateService(
        SealForgeDbContext db,
        AdminActionAuthorization authorization,
        IAuditService auditService,
        ILdapDirectoryService? ldapDirectoryService = null) =>
        new(db, new StubAdminActionAuthorizationService(authorization),
            new StubSessionAuthorizationGuard(), auditService,
            new StubSessionActivityStore(), new TestDatabaseLockService(), ldapDirectoryService);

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
}

internal sealed class StubAdminActionAuthorizationService(AdminActionAuthorization result)
    : IAdminActionAuthorizationService
{
    public Task<AdminActionAuthorization> GetCurrentAsync() => Task.FromResult(result);
}

internal sealed class StubAuditService : IAuditService
{
    private readonly List<AuditRecord> _records = new();
    public IReadOnlyList<AuditRecord> Records => _records.AsReadOnly();

    public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
    {
        _records.Add(record);
        return Task.CompletedTask;
    }

    public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
}

internal sealed class StubSessionActivityStore : ISessionActivityStore
{
    public List<(Guid UserId, string Reason)> Revocations { get; } = new();
    public void Register(string sid, Guid userId, DateTimeOffset createdAtUtc, DateTimeOffset? lastActivityAtUtc = null) { }
    public SessionValidationOutcome TryValidateAndTouch(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid)
        => SessionValidationOutcome.EntryNotFound;
    public SessionValidationOutcome TryValidate(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid)
        => SessionValidationOutcome.EntryNotFound;
    public bool RecordActivity(string sid, DateTimeOffset now, TimeSpan coalesceWindow) => false;
    public void Revoke(string sid, string reason) { }
    public SessionDeadlines? GetDeadlines(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit) => null;
    public bool TryContinue(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid) => false;
    public DateTimeOffset GetEffectiveDeadline(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit) => now;
    public bool MarkAudited(string sid) => true;
    public SessionActivityEntry? GetEntry(string sid) => null;
    public int RevokeAllForUser(Guid userId, string reason)
    {
        Revocations.Add((userId, reason));
        return 0;
    }
}

internal sealed class StubSessionAuthorizationGuard : ISessionAuthorizationGuard
{
    public Task<SessionGuardResult> AuthorizeAsync(
        string category,
        bool requireAdmin = true,
        bool requireMfaFresh = true,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new SessionGuardResult(true, null));

    public Task<SessionGuardResult> AuthorizeAsync(
        ClaimsPrincipal principal,
        string category,
        bool requireAdmin = true,
        bool requireMfaFresh = true,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new SessionGuardResult(true, null));
}

internal sealed class StubLdapDirectoryService : ILdapDirectoryService
{
    public int ResolveCalls { get; private set; }

    public LdapDirectoryResult ResolveResult { get; set; } =
        new(false, "The LDAP directory account could not be resolved.", null);

    public LdapDirectoryListResult ListResult { get; set; } =
        new(false, "Bulk directory listing is not used by this test.", []);

    public Task<LdapConnectionTestResult> TestConnectionAsync(
        AuthRealm realm,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new LdapConnectionTestResult(false, "Not used by this test."));

    public Task<LdapDirectoryResult> ResolveDistinguishedNameAsync(
        AuthRealm realm,
        string username,
        CancellationToken cancellationToken = default)
    {
        ResolveCalls++;
        return Task.FromResult(ResolveResult);
    }

    public Task<LdapDirectoryListResult> ListAccountsAsync(
        AuthRealm realm,
        CancellationToken cancellationToken = default)
        => Task.FromResult(ListResult);
}
