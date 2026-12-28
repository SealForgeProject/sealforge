using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class FirstAdminServiceTests
{
    [Fact]
    public async Task IsSetupRequired_IsTrueOnlyBeforeTheMarkerAndLocalAdmin()
    {
        await using var db = CreateDatabase();

        Assert.True(await FirstAdminService.IsSetupRequiredAsync(db));

        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        Assert.True(await FirstAdminService.IsSetupRequiredAsync(db));

        await FirstAdminService.CreateAsync(db, "First Admin", "first.admin", "SecureP@ssw0rd!");
        Assert.False(await FirstAdminService.IsSetupRequiredAsync(db));
        Assert.True(await FirstAdminService.IsSetupCompletedAsync(db));
    }

    [Fact]
    public async Task Create_LeavesMfaUnenrolledAndDoesNotStoreThePlaintextPassword()
    {
        await using var db = CreateDatabase();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var result = await FirstAdminService.CreateAsync(db, " First Admin ", " first.admin ", "SecureP@ssw0rd!");

        Assert.True(result.Succeeded, result.ErrorMessage);
        var user = await db.Users.SingleAsync();
        Assert.True(user.IsAdmin);
        Assert.True(user.Enabled);
        Assert.Equal("First Admin", user.DisplayName);
        var identity = await db.UserIdentities.SingleAsync();
        Assert.Equal("first.admin", identity.Username);
        Assert.NotEqual("SecureP@ssw0rd!", identity.PasswordHash);
        Assert.True(new Microsoft.AspNetCore.Identity.PasswordHasher<User>()
            .VerifyHashedPassword(user, identity.PasswordHash!, "SecureP@ssw0rd!")
            is Microsoft.AspNetCore.Identity.PasswordVerificationResult.Success
                or Microsoft.AspNetCore.Identity.PasswordVerificationResult.SuccessRehashNeeded);
        Assert.False((await db.MfaStates.SingleAsync()).Enrolled);
        Assert.Empty(await db.RecoveryCodes.ToListAsync());
        Assert.Single(await db.AuditEvents.ToListAsync());
    }

    [Theory]
    [InlineData("", "admin", "SecureP@ssw0rd!")]
    [InlineData("Admin", " ", "SecureP@ssw0rd!")]
    [InlineData("Admin", "admin", "short")]
    public async Task Create_RejectsInvalidInputWithoutWriting(string displayName, string username, string password)
    {
        await using var db = CreateDatabase();
        db.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
        await db.SaveChangesAsync();

        var result = await FirstAdminService.CreateAsync(db, displayName, username, password);

        Assert.False(result.Succeeded);
        Assert.Empty(await db.Users.ToListAsync());
        Assert.False(await FirstAdminService.IsSetupCompletedAsync(db));
    }

    [Fact]
    public async Task Create_RefusesAnInitializedDatabaseEvenWhenTheAdminIsDisabled()
    {
        await using var db = CreateDatabase();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        var user = new User("Existing", isAdmin: true);
        user.AddIdentity(new UserIdentity("existing", realm, "hash"));
        db.Users.Add(user);
        await db.SaveChangesAsync();
        user.Disable();
        await db.SaveChangesAsync();

        var result = await FirstAdminService.CreateAsync(db, "Second", "second", "SecureP@ssw0rd!");

        Assert.False(result.Succeeded);
        Assert.Contains("recovery", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Single(await db.Users.ToListAsync());
    }

    [Fact]
    public async Task Create_RefusesAfterARestoreMarkerExists()
    {
        await using var db = CreateDatabase();
        db.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
        db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "true"));
        await db.SaveChangesAsync();

        var result = await FirstAdminService.CreateAsync(db, "Admin", "admin", "SecureP@ssw0rd!");

        Assert.False(result.Succeeded);
        Assert.Empty(await db.Users.ToListAsync());
    }

    [Fact]
    public async Task Create_RejectsNonDefaultSetupMarkerValueThatIsNotTrue()
    {
        await using var db = CreateDatabase();
        db.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
        db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "false"));
        await db.SaveChangesAsync();

        var result = await FirstAdminService.CreateAsync(db, "Admin", "admin", "SecureP@ssw0rd!");

        Assert.True(result.Succeeded, result.ErrorMessage);
        Assert.Equal("true", (await db.RuntimeConfigurations.SingleAsync()).Value);
    }

    private static SealForgeDbContext CreateDatabase()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"first-admin-{Guid.NewGuid():N}")
            .Options;
        return new SealForgeDbContext(options);
    }
}
