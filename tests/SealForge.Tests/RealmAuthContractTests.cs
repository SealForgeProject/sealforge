using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using OtpNet;
using SealForge.Application.Interfaces;
using SealForge.Application.Policies;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class RealmAuthContractTests
{
    [Fact]
    public void BuiltInLocalRealm_CannotBeDisabled()
    {
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);

        Assert.Throws<InvalidOperationException>(() => realm.SetEnabled(false));

        realm.SetEnabled(true);
        Assert.True(realm.Enabled);
        Assert.True(realm.IsLocal);
        Assert.False(realm.IsLdap);
    }

    [Fact]
    public void UserIdentity_Constructors_EnforceRealmAndCredentialInvariants()
    {
        var local = new AuthRealm("Local", AuthRealmProviderType.Local);
        var ldap = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);

        var localIdentity = new UserIdentity("local", local, "password-hash");
        Assert.False(localIdentity.IsLdap);

        var ldapIdentity = new UserIdentity("jdoe", ldap, "CN=John Doe,DC=corp,DC=com", isLdap: true);
        Assert.True(ldapIdentity.IsLdap);
        Assert.Null(ldapIdentity.PasswordHash);

        Assert.Throws<ArgumentException>(() => new UserIdentity("bad", ldap, "password-hash"));
        Assert.Throws<ArgumentException>(() => new UserIdentity("bad", local, "CN=Bad,DC=local", isLdap: true));
    }

    [Fact]
    public void LdapLoginPolicy_MissingRealmNavigation_FailsClosed()
    {
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        var user = new User("LDAP User");
        var identity = new UserIdentity("jdoe", realm, "CN=John Doe,DC=corp,DC=com", isLdap: true);
        user.AddIdentity(identity);

        // EF queries that omit Include(ui => ui.AuthRealm) leave the navigation
        // null. The policy must not infer LDAP from the identity fields alone.
        typeof(UserIdentity).GetProperty(nameof(UserIdentity.AuthRealm))!
            .SetValue(identity, null);

        var result = new LdapLoginPolicy().CanLogin(user, identity);

        Assert.False(result.Allowed);
        Assert.Contains("LDAP realm", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Bootstrapper_CreatesAndRepairsLocalRealm()
    {
        await using var db = CreateDbContext();

        var created = await AuthRealmBootstrapper.EnsureLocalRealmAsync(db);

        Assert.True(created.IsLocal);
        Assert.True(created.Enabled);
        Assert.False(created.IsLdap);
        Assert.Equal("Local", created.Name);
        Assert.Single(await db.AuthRealms.ToListAsync());

        // Simulate legacy data that was disabled and verify startup repairs it.
        var enabledProperty = typeof(AuthRealm).GetProperty(nameof(AuthRealm.Enabled))!;
        enabledProperty.SetValue(created, false);
        await db.SaveChangesAsync();

        var repaired = await AuthRealmBootstrapper.EnsureLocalRealmAsync(db);
        Assert.True(repaired.Enabled);
        Assert.True(repaired.IsLocal);
        Assert.Single(await db.AuthRealms.ToListAsync());
    }

    [Fact]
    public async Task LoginRealmList_ExcludesDisabledRealms()
    {
        await using var db = CreateDbContext();
        var local = new AuthRealm("Local", AuthRealmProviderType.Local);
        var visibleLdap = new AuthRealm("Visible LDAP", AuthRealmProviderType.Ldap);
        var disabledLdap = new AuthRealm("Disabled LDAP", AuthRealmProviderType.Ldap);
        disabledLdap.SetEnabled(false);
        db.AuthRealms.AddRange(local, visibleLdap, disabledLdap);
        await db.SaveChangesAsync();

        var service = CreateService(db);
        var realms = await service.GetLoginRealmsAsync();

        Assert.Equal(2, realms.Count);
        Assert.Equal("Local", realms[0].Name);
        Assert.Equal("Visible LDAP", realms[1].Name);
    }

    [Fact]
    public async Task LdapLogin_WhenProviderUnavailable_DoesNotFallbackToLocalPassword()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        var user = AddUserWithLdapIdentity(db, realm, "jdoe", "CN=John Doe,DC=corp,DC=com");
        var authenticator = new RecordingLdapAuthenticator(LdapAuthenticationResult.Unavailable());
        var service = CreateService(db, authenticator);

        var result = await service.LoginWithPasswordAsync(
            realm.Id,
            "jdoe",
            "a-password-that-must-not-be-used-as-a-fallback");

        Assert.False(result.Success);
        Assert.Null(result.Principal);
        Assert.Equal(1, authenticator.Calls);
        Assert.Contains("unavailable", result.FailureReason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(user.Id, authenticator.LastUserId);
    }

    [Fact]
    public async Task LdapLogin_ExistingIdentityAndProviderSuccess_StillRequiresMfa()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        AddUserWithLdapIdentity(db, realm, "jdoe", "CN=John Doe,DC=corp,DC=com");
        var authenticator = new RecordingLdapAuthenticator(
            LdapAuthenticationResult.Success("CN=John Doe,DC=corp,DC=com"));
        var service = CreateService(db, authenticator);

        var result = await service.LoginWithPasswordAsync(realm.Id, "jdoe", "directory-password");

        Assert.False(result.Success);
        Assert.Contains("MFA", result.FailureReason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, authenticator.Calls);
    }

    [Fact]
    public async Task LdapLogin_DoesNotAutoProvisionMissingIdentity()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();
        var authenticator = new RecordingLdapAuthenticator(
            LdapAuthenticationResult.Success("CN=Unknown,DC=corp,DC=com"));
        var service = CreateService(db, authenticator);

        var result = await service.LoginWithPasswordAsync(realm.Id, "unknown", "directory-password");

        Assert.False(result.Success);
        Assert.Contains("Invalid username", result.FailureReason, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, authenticator.Calls);
        Assert.Empty(await db.Users.ToListAsync());
        Assert.Empty(await db.UserIdentities.ToListAsync());
    }

    [Fact]
    public async Task SuccessfulLocalLogin_EmitsSelectedRealmClaims()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var user = new User("Local User", isAdmin: true);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var passwordHash = new PasswordHasher<User>().HashPassword(user, "local-password");
        var identity = new UserIdentity("local", realm, passwordHash);
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        var mfaState = new MfaState(user.Id);
        mfaState.SetProtectedTotpData(new TestSecretProtector().Protect(TestTotpSecret));
        mfaState.MarkEnrolled();
        db.MfaStates.Add(mfaState);
        await db.SaveChangesAsync();

        var service = CreateService(db);
        var result = await service.LoginWithPasswordAsync(
            realm.Id,
            "local",
            "local-password",
            ComputeTotpCode());

        Assert.True(result.Success);
        Assert.NotNull(result.Principal);
        Assert.Equal(realm.Id.ToString(), result.Principal!.FindFirst(AuthConstants.AuthRealmIdClaim)?.Value);
        Assert.Equal(realm.Name, result.Principal.FindFirst(AuthConstants.AuthRealmNameClaim)?.Value);
        Assert.True(result.Principal.HasClaim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue));
        Assert.True(result.Principal.HasClaim(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue));
    }

    private const string TestTotpSecret = "JBSWY3DPEHPK3PXP";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LdapLogin_NullUsernameIsRejectedBeforeDirectoryBind(bool recovery)
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        const string dn = "CN=John Doe,DC=corp,DC=com";
        AddUserWithLdapIdentity(db, realm, "jdoe", dn);
        var authenticator = new RecordingLdapAuthenticator(LdapAuthenticationResult.Success(dn));
        var service = CreateService(db, authenticator);

        var result = recovery
            ? await service.LoginWithRecoveryCodeAsync(realm.Id, null!, "directory-password", "recovery-code")
            : await service.LoginWithPasswordAsync(realm.Id, null!, "directory-password", ComputeTotpCode());

        Assert.False(result.Success);
        Assert.Null(result.Principal);
        Assert.Equal(0, authenticator.Calls);
    }

    [Theory]
    [InlineData("success")]
    [InlineData("invalid-password")]
    [InlineData("unavailable")]
    [InlineData("wrong-dn")]
    public async Task LdapRecovery_RequiresDirectoryAuthenticationBeforeConsumingCode(string outcome)
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        const string dn = "CN=John Doe,DC=corp,DC=com";
        var user = AddUserWithLdapIdentity(db, realm, "jdoe", dn);
        var state = new MfaState(user.Id);
        state.MarkEnrolled("protected-totp");
        db.MfaStates.Add(state);
        var code = new RecoveryCode(user.Id, new PasswordHasher<User>().HashPassword(user, "recovery-code"));
        db.RecoveryCodes.Add(code);
        await db.SaveChangesAsync();
        var authenticator = new RecordingLdapAuthenticator(outcome switch
        {
            "success" => LdapAuthenticationResult.Success(dn),
            "wrong-dn" => LdapAuthenticationResult.Success("CN=Other,DC=corp,DC=com"),
            "unavailable" => LdapAuthenticationResult.Unavailable(),
            _ => LdapAuthenticationResult.Failure("Invalid username or password")
        });
        var service = CreateService(db, authenticator);

        var result = await service.LoginWithRecoveryCodeAsync(realm.Id, "jdoe", "directory-password", "recovery-code");

        Assert.Equal(1, authenticator.Calls);
        Assert.Equal(outcome == "success", result.Success);
        Assert.Equal(outcome == "success", (await db.RecoveryCodes.AsNoTracking().SingleAsync()).UsedAt.HasValue);
        if (outcome != "success")
        {
            Assert.Null(result.Principal);
            return;
        }

        Assert.NotNull(result.Principal);
        Assert.Equal(realm.Id.ToString(), result.Principal.FindFirst(AuthConstants.AuthRealmIdClaim)?.Value);
        Assert.False(result.Principal.HasClaim(claim => claim.Type == AuthConstants.MfaAuthenticatedClaim));
        Assert.False(result.Principal.HasClaim(claim => claim.Type == AuthConstants.AdminRoleClaim));
        Assert.True(state.RecoveryCodeReenrollRequired);
        Assert.Null(state.MfaProtectedData);
        Assert.False((await service.LoginWithRecoveryCodeAsync(
            realm.Id, "jdoe", "directory-password", "recovery-code")).Success);
    }

    [Fact]
    public async Task LdapAdminReset_AllowsLimitedReenrollment()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        const string dn = "CN=John Doe,DC=corp,DC=com";
        var user = AddUserWithLdapIdentity(db, realm, "jdoe", dn);
        var state = new MfaState(user.Id);
        state.MarkEnrolled(new TestSecretProtector().Protect(TestTotpSecret));
        state.MarkResetRequired();
        db.MfaStates.Add(state);
        await db.SaveChangesAsync();
        var service = CreateService(db, new RecordingLdapAuthenticator(LdapAuthenticationResult.Success(dn)));

        var validation = await service.ValidateCredentialsAsync(realm.Id, "jdoe", "directory-password");
        Assert.True(validation.RequiresMfaEnrollment);
        var login = await service.LoginWithPasswordAsync(realm.Id, "jdoe", "directory-password");

        Assert.True(login.Success);
        Assert.NotNull(login.Principal);
        Assert.False(login.Principal.HasClaim(claim => claim.Type == AuthConstants.MfaAuthenticatedClaim));
        Assert.False(login.Principal.HasClaim(claim => claim.Type == AuthConstants.AdminRoleClaim));
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new SealForgeDbContext(options);
    }

    private static User AddUserWithLdapIdentity(
        SealForgeDbContext db,
        AuthRealm realm,
        string username,
        string distinguishedName)
    {
        db.AuthRealms.Add(realm);
        db.SaveChanges();
        var user = new User("LDAP User");
        db.Users.Add(user);
        db.SaveChanges();
        var identity = new UserIdentity(username, realm, distinguishedName, isLdap: true);
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();
        return user;
    }

    private static InteractiveLoginService CreateService(
        SealForgeDbContext db,
        ILdapAuthenticator? authenticator = null)
    {
        return new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            new LdapLoginPolicy(),
            authenticator ?? new UnavailableLdapAuthenticator());
    }

    private static string ComputeTotpCode()
    {
        var secretBytes = Base32Encoding.ToBytes(TestTotpSecret);
        var totp = new Totp(secretBytes, step: 30, mode: OtpHashMode.Sha1, totpSize: 6);
        return totp.ComputeTotp();
    }

    private sealed class RecordingLdapAuthenticator : ILdapAuthenticator
    {
        private readonly LdapAuthenticationResult _result;

        public RecordingLdapAuthenticator(LdapAuthenticationResult result)
        {
            _result = result;
        }

        public int Calls { get; private set; }
        public Guid? LastUserId { get; private set; }

        public Task<LdapAuthenticationResult> AuthenticateAsync(
            AuthRealm realm,
            UserIdentity identity,
            string password,
            CancellationToken cancellationToken = default)
        {
            Calls++;
            LastUserId = identity.UserId;
            return Task.FromResult(_result);
        }
    }
}
