using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Auth;

namespace SealForge.Tests;

public sealed class InteractiveLoginRecoveryCodeRateLimitTests
{
    [Fact]
    public async Task RecoveryLogin_WhenThresholdAndBlockAreReached_PublishesAnEventForEachBlockedRequest()
    {
        await using var db = CreateSeededDbContext(out var realm, out _);
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, publisher, maxFailures: 2);
        var startedAt = DateTimeOffset.UtcNow;

        var firstFailure = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.70");
        var thresholdFailure = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.70");
        var blockedFailure = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.70");

        Assert.False(firstFailure.Success);
        Assert.NotEqual("Too many attempts. Try again in 5 minutes.", firstFailure.FailureReason);
        Assert.False(thresholdFailure.Success);
        Assert.Equal("Too many attempts. Try again in 5 minutes.", thresholdFailure.FailureReason);
        Assert.False(blockedFailure.Success);
        Assert.Equal("Too many attempts. Try again in 5 minutes.", blockedFailure.FailureReason);

        Assert.Equal(2, publisher.Events.Count);
        Assert.All(publisher.Events, auditEvent =>
        {
            Assert.Equal("203.0.113.70", auditEvent.IP);
            Assert.Equal("alice", auditEvent.Username);
            Assert.True(auditEvent.BlockDuration > TimeSpan.Zero);
            Assert.InRange(auditEvent.Timestamp, startedAt, DateTimeOffset.UtcNow);
            Assert.Equal("IpAndUsername", auditEvent.BlockType);
        });
    }

    [Fact]
    public async Task RecoveryLogin_SuccessfulRecoveryResetsIpAndUsernameCounters()
    {
        await using var db = CreateSeededDbContext(out var realm, out var recoveryCode);
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, publisher, maxFailures: 2);

        var firstFailure = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.70");
        var success = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            recoveryCode,
            CancellationToken.None,
            clientIp: "203.0.113.70");
        var firstFailureAfterReset = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.70");
        var thresholdAfterReset = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.70");

        Assert.False(firstFailure.Success);
        Assert.True(success.Success);
        Assert.False(firstFailureAfterReset.Success);
        Assert.NotEqual("Too many attempts. Try again in 5 minutes.", firstFailureAfterReset.FailureReason);
        Assert.False(thresholdAfterReset.Success);
        Assert.Equal("Too many attempts. Try again in 5 minutes.", thresholdAfterReset.FailureReason);
        Assert.Single(publisher.Events);
    }

    [Fact]
    public async Task RecoveryLogin_LocalRealmOverload_UsesTheSameRateLimitFlow()
    {
        await using var db = CreateSeededDbContext(out _, out _);
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, publisher, maxFailures: 1);

        var result = await service.LoginWithRecoveryCodeAsync(
            "alice",
            "unused-password",
            "wrong-recovery-code",
            clientIp: "198.51.100.44");

        Assert.False(result.Success);
        Assert.Equal("Too many attempts. Try again in 5 minutes.", result.FailureReason);
        var auditEvent = Assert.Single(publisher.Events);
        Assert.Equal("198.51.100.44", auditEvent.IP);
        Assert.Equal("alice", auditEvent.Username);
    }

    private static InteractiveLoginService CreateService(
        SealForgeDbContext db,
        RecordingRateLimitAuditPublisher publisher,
        int maxFailures)
        => new(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            rateLimiter: new InMemoryInteractiveLoginRateLimiter(
                maxFailures: maxFailures,
                blockDurationSeconds: 300),
            rateLimitAuditPublisher: publisher);

    private static SealForgeDbContext CreateSeededDbContext(
        out AuthRealm realm,
        out string recoveryCodeValue)
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        var db = new SealForgeDbContext(options);

        realm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        db.SaveChanges();

        var user = new User("Alice");
        db.Users.Add(user);
        db.SaveChanges();

        var hasher = new PasswordHasher<User>();
        var identity = new UserIdentity(
            "alice",
            realm,
            hasher.HashPassword(user, "unused-password"));
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();

        recoveryCodeValue = "recovery-code-abc";
        db.RecoveryCodes.Add(new RecoveryCode(
            user.Id,
            hasher.HashPassword(user, recoveryCodeValue)));
        db.SaveChanges();

        return db;
    }

    private sealed class RecordingAuditService : IAuditService
    {
        public Task RecordAuditAsync(
            AuditRecord record,
            CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task RecordAccessAsync(
            AccessRecord record,
            CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }

    private sealed class RecordingRateLimitAuditPublisher : ILoginRateLimitAuditPublisher
    {
        public List<LoginRateLimitTriggered> Events { get; } = new();

        public Task PublishAsync(
            LoginRateLimitTriggered auditEvent,
            CancellationToken cancellationToken = default)
        {
            Events.Add(auditEvent);
            return Task.CompletedTask;
        }

        public Task PublishAsync(
            LoginRateLimitUnlocked auditEvent,
            CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }
}
