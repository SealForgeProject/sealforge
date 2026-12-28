using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class AccountServiceTests
{
    [Fact]
    public async Task ChangePasswordAsync_UpdatesHashRotatesSessionsAndAuditsSuccess()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        var user = new User("Alice Example");
        var identity = new UserIdentity(
            "alice",
            realm,
            new PasswordHasher<User>().HashPassword(user, "current-password"));
        user.AddIdentity(identity);
        db.AuthRealms.Add(realm);
        db.Users.Add(user);
        db.UserIdentities.Add(identity);
        await db.SaveChangesAsync();

        var originalStamp = user.SecurityStamp;
        var audit = new StubAuditService();
        var service = new AccountService(db, audit, NullLogger<AccountService>.Instance);

        var result = await service.ChangePasswordAsync(
            CreatePrincipal(user.Id, realm.Id),
            "current-password",
            "new-password-long-enough");

        Assert.True(result.Success);
        Assert.Null(result.FailureReason);
        Assert.NotEqual(originalStamp, user.SecurityStamp);
        Assert.Equal(
            PasswordVerificationResult.Success,
            new PasswordHasher<User>().VerifyHashedPassword(user, identity.PasswordHash!, "new-password-long-enough"));
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.PasswordChanged &&
            record.Outcome == AuditOutcomes.Success &&
            record.ActorUserId == user.Id);
    }

    [Fact]
    public async Task ChangePasswordAsync_WithWrongCurrentPasswordDoesNotMutateIdentity()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        var user = new User("Alice Example");
        var identity = new UserIdentity(
            "alice",
            realm,
            new PasswordHasher<User>().HashPassword(user, "current-password"));
        user.AddIdentity(identity);
        db.AuthRealms.Add(realm);
        db.Users.Add(user);
        db.UserIdentities.Add(identity);
        await db.SaveChangesAsync();

        var originalHash = identity.PasswordHash;
        var originalStamp = user.SecurityStamp;
        var service = new AccountService(db, new StubAuditService(), NullLogger<AccountService>.Instance);

        var result = await service.ChangePasswordAsync(
            CreatePrincipal(user.Id, realm.Id),
            "wrong-password",
            "new-password-long-enough");

        Assert.False(result.Success);
        Assert.Equal("The current password is incorrect.", result.FailureReason);
        Assert.Equal(originalHash, identity.PasswordHash);
        Assert.Equal(originalStamp, user.SecurityStamp);
    }

    [Fact]
    public async Task GetCurrentProfileAsync_ExposesIdentityUsernameWithoutPasswordHash()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        var user = new User("Alice Example", isAdmin: true);
        var identity = new UserIdentity(
            "alice",
            realm,
            new PasswordHasher<User>().HashPassword(user, "current-password"));
        user.AddIdentity(identity);
        db.AuthRealms.Add(realm);
        db.Users.Add(user);
        db.UserIdentities.Add(identity);
        await db.SaveChangesAsync();

        var service = new AccountService(db, new StubAuditService(), NullLogger<AccountService>.Instance);
        var profile = await service.GetCurrentProfileAsync(CreatePrincipal(user.Id, realm.Id));

        Assert.NotNull(profile);
        Assert.Equal("alice", profile.Username);
        Assert.Equal("Local", profile.AuthRealm);
        Assert.True(profile.IsAdmin);
        Assert.True(profile.CanChangePassword);
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"AccountService-{Guid.NewGuid()}")
            .Options;
        return new SealForgeDbContext(options);
    }

    private static ClaimsPrincipal CreatePrincipal(Guid userId, Guid realmId)
    {
        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, userId.ToString()),
            new Claim(AuthConstants.AdminUserIdClaim, userId.ToString()),
            new Claim(AuthConstants.AuthRealmIdClaim, realmId.ToString()),
            new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new Claim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue),
            new Claim(ClaimTypes.Role, "InteractiveUser")
        };
        return new ClaimsPrincipal(new ClaimsIdentity(claims, AuthConstants.InteractiveScheme));
    }
}
