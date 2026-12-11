using System.Data.Common;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using OtpNet;
using SealForge.Application.Interfaces;
using SealForge.Application.Policies;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Infrastructure.Services;
using SealForge.Web.Auth;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

public sealed class RecoveryCodeAtomicConsumptionTests : IAsyncLifetime
{
    private const string Username = "recovery-user";
    private const string Password = "recovery-password";
    private const string RecoveryCodeValue = "recovery-code-atomic";
    private const string TotpSecret = "JBSWY3DPEHPK3PXP";

    private readonly PostgreSqlContainer _container = PostgreSqlFixture.CreateContainer();
    private readonly PassthroughSecretProtector _protector = new();
    private string _connectionString = null!;

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        _connectionString = _container.GetConnectionString();

        await using var db = CreateDbContext();
        await db.Database.MigrateAsync();
    }

    public Task DisposeAsync() => _container.DisposeAsync().AsTask();

    [Fact]
    public async Task LoginWithRecoveryCodeAsync_ConcurrentRelationalAttemptsAllowOneWinnerAndAuditOnlyThatTransition()
    {
        var account = await SeedRecoveryAccountAsync();
        var recoveryCodeReadBarrier = new RecoveryCodeReadBarrierInterceptor();

        await using var firstDb = CreateDbContext(recoveryCodeReadBarrier);
        await using var secondDb = CreateDbContext(recoveryCodeReadBarrier);
        var firstService = CreateService(firstDb);
        var secondService = CreateService(secondDb);

        var results = await Task.WhenAll(
            firstService.LoginWithRecoveryCodeAsync(account.RealmId, Username, Password, RecoveryCodeValue),
            secondService.LoginWithRecoveryCodeAsync(account.RealmId, Username, Password, RecoveryCodeValue));

        Assert.Equal(1, results.Count(result => result.Success));
        var failedResult = Assert.Single(results, result => !result.Success);
        Assert.Equal("Invalid recovery code", failedResult.FailureReason);
        Assert.Null(failedResult.Principal);

        await using var verificationDb = CreateDbContext();
        var storedCode = await verificationDb.RecoveryCodes
            .AsNoTracking()
            .SingleAsync(code => code.Id == account.RecoveryCodeId);
        Assert.NotNull(storedCode.UsedAt);

        var recoveryAudits = await verificationDb.AuditEvents
            .AsNoTracking()
            .Where(audit =>
                audit.ActorUserId == account.UserId &&
                (audit.EventType == AuditEventTypes.InteractiveLoginRecoveryCodeSuccess ||
                 audit.EventType == AuditEventTypes.InteractiveLoginRecoveryCodeFailure))
            .ToListAsync();
        Assert.Single(recoveryAudits, audit =>
            audit.EventType == AuditEventTypes.InteractiveLoginRecoveryCodeSuccess &&
            audit.Outcome == AuditOutcomes.Success);
        Assert.Single(recoveryAudits, audit =>
            audit.EventType == AuditEventTypes.InteractiveLoginRecoveryCodeFailure &&
            audit.Outcome == AuditOutcomes.Failure);
    }

    [Fact]
    public async Task LoginWithRecoveryCodeAsync_SequentialReuseIsRejected()
    {
        var account = await SeedRecoveryAccountAsync();

        await using (var firstDb = CreateDbContext())
        {
            var firstResult = await CreateService(firstDb).LoginWithRecoveryCodeAsync(
                account.RealmId,
                Username,
                Password,
                RecoveryCodeValue);
            Assert.True(firstResult.Success);
        }

        await using var secondDb = CreateDbContext();
        var secondResult = await CreateService(secondDb).LoginWithRecoveryCodeAsync(
            account.RealmId,
            Username,
            Password,
            RecoveryCodeValue);

        Assert.False(secondResult.Success);
        Assert.NotNull(secondResult.FailureReason);
        Assert.Null(secondResult.Principal);
    }

    [Fact]
    public async Task LoginWithRecoveryCodeAsync_RotatesExistingSessionsAndKeepsOnlyRestrictedRecoveryPrincipalValid()
    {
        var account = await SeedRecoveryAccountAsync();
        var preRecoveryPrincipal = CreateInteractivePrincipal(account.UserId, account.OriginalSecurityStamp);

        await using (var beforeRecoveryDb = CreateDbContext())
        {
            var preRecoveryValidation = await new SealForge.Web.Auth.SecurityStampValidator(beforeRecoveryDb)
                .ValidateAsync(preRecoveryPrincipal);
            Assert.True(preRecoveryValidation.IsValid);
        }

        InteractiveLoginResult recoveryResult;
        await using (var recoveryDb = CreateDbContext())
        {
            recoveryResult = await CreateService(recoveryDb).LoginWithRecoveryCodeAsync(
                account.RealmId,
                Username,
                Password,
                RecoveryCodeValue);
        }

        Assert.True(recoveryResult.Success);
        var recoveryPrincipal = Assert.IsType<ClaimsPrincipal>(recoveryResult.Principal);
        var recoveryStamp = recoveryPrincipal.FindFirst(AuthConstants.SecurityStampClaim)?.Value;
        Assert.NotNull(recoveryStamp);
        Assert.NotEqual(account.OriginalSecurityStamp, recoveryStamp);
        Assert.False(recoveryPrincipal.HasClaim(
            AuthConstants.MfaAuthenticatedClaim,
            AuthConstants.MfaAuthenticatedValue));
        Assert.False(recoveryPrincipal.HasClaim(
            AuthConstants.AdminRoleClaim,
            AuthConstants.AdminRoleValue));

        await using (var validationDb = CreateDbContext())
        {
            var validator = new SealForge.Web.Auth.SecurityStampValidator(validationDb);
            var oldSession = await validator.ValidateAsync(preRecoveryPrincipal);
            var restrictedRecoverySession = await validator.ValidateAsync(recoveryPrincipal);

            Assert.False(oldSession.IsValid);
            Assert.True(restrictedRecoverySession.IsValid);
        }

        await using (var policyDb = CreateDbContext())
        {
            var mfaState = await policyDb.MfaStates
                .AsNoTracking()
                .SingleAsync(state => state.UserId == account.UserId);
            Assert.True(mfaState.RecoveryCodeReenrollRequired);
            Assert.Null(mfaState.MfaProtectedData);

            var enrollmentLogin = await CreateService(policyDb).LoginWithPasswordAsync(
                account.RealmId,
                Username,
                Password,
                ComputeTotpCode(TotpSecret));
            Assert.True(enrollmentLogin.Success);
            var enrollmentPrincipal = Assert.IsType<ClaimsPrincipal>(enrollmentLogin.Principal);
            Assert.Contains("MFA enrollment is required", enrollmentLogin.FailureReason, StringComparison.Ordinal);
            Assert.False(enrollmentPrincipal.HasClaim(
                AuthConstants.MfaAuthenticatedClaim,
                AuthConstants.MfaAuthenticatedValue));
            Assert.False(enrollmentPrincipal.HasClaim(
                AuthConstants.AdminRoleClaim,
                AuthConstants.AdminRoleValue));
        }
    }

    private SealForgeDbContext CreateDbContext(DbCommandInterceptor? interceptor = null)
    {
        var optionsBuilder = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseNpgsql(_connectionString);
        if (interceptor != null)
        {
            optionsBuilder.AddInterceptors(interceptor);
        }

        return new SealForgeDbContext(optionsBuilder.Options);
    }

    private InteractiveLoginService CreateService(SealForgeDbContext db)
        => new(
            db,
            new InteractiveMfaPolicy(),
            _protector,
            NullLogger<InteractiveLoginService>.Instance,
            new DefaultAuditService(db));

    private async Task<SeededRecoveryAccount> SeedRecoveryAccountAsync()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        var user = new User("Recovery User", isAdmin: true);
        var hasher = new PasswordHasher<User>();
        var identity = new UserIdentity(
            Username,
            realm,
            passwordHash: hasher.HashPassword(user, Password));
        user.AddIdentity(identity);

        var mfaState = new MfaState(user.Id);
        mfaState.MarkEnrolled(_protector.Protect(TotpSecret));

        var recoveryCode = new RecoveryCode(
            user.Id,
            hasher.HashPassword(user, RecoveryCodeValue));

        db.AuthRealms.Add(realm);
        db.Users.Add(user);
        db.UserIdentities.Add(identity);
        db.MfaStates.Add(mfaState);
        db.RecoveryCodes.Add(recoveryCode);
        await db.SaveChangesAsync();

        return new SeededRecoveryAccount(user.Id, realm.Id, recoveryCode.Id, user.SecurityStamp);
    }

    private static ClaimsPrincipal CreateInteractivePrincipal(Guid userId, string securityStamp)
    {
        var identity = new ClaimsIdentity(
            new[]
            {
                new Claim(AuthConstants.AdminUserIdClaim, userId.ToString()),
                new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
                new Claim(AuthConstants.SecurityStampClaim, securityStamp)
            },
            CookieAuthenticationDefaults.AuthenticationScheme);
        return new ClaimsPrincipal(identity);
    }

    private static string ComputeTotpCode(string secret)
    {
        var totp = new Totp(Base32Encoding.ToBytes(secret), step: 30, mode: OtpHashMode.Sha1, totpSize: 6);
        return totp.ComputeTotp();
    }

    private sealed record SeededRecoveryAccount(
        Guid UserId,
        Guid RealmId,
        Guid RecoveryCodeId,
        string OriginalSecurityStamp);

    private sealed class PassthroughSecretProtector : ISecretProtector
    {
        public string Protect(string plaintext) => plaintext;

        public string Unprotect(string protectedValue) => protectedValue;
    }

    private sealed class RecoveryCodeReadBarrierInterceptor : DbCommandInterceptor
    {
        private readonly TaskCompletionSource<bool> _bothRecoveryCodeReads = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        private int _recoveryCodeReads;

        public override async ValueTask<DbDataReader> ReaderExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            DbDataReader result,
            CancellationToken cancellationToken = default)
        {
            if (!command.CommandText.Contains("recovery_codes", StringComparison.OrdinalIgnoreCase))
            {
                return result;
            }

            if (Interlocked.Increment(ref _recoveryCodeReads) == 2)
            {
                _bothRecoveryCodeReads.TrySetResult(true);
            }

            await _bothRecoveryCodeReads.Task.WaitAsync(cancellationToken);
            return result;
        }
    }
}
