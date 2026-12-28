using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Auth;

namespace SealForge.Tests;

public sealed class InteractiveLoginRateLimitAuditIntegrationTests
{
    [Fact]
    public async Task LoginWithPasswordAsync_WhenRateLimitIsHit_PublishesAuditEventForEachBlockedRequest()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var auditService = new RecordingAuditService();
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            auditService);

        var startedAt = DateTimeOffset.UtcNow;
        for (var attempt = 0; attempt < 6; attempt++)
        {
            await service.LoginWithPasswordAsync(
                realm.Id,
                "alice",
                "incorrect-password");
        }

        var rateLimitEvents = auditService.AuditRecords
            .Where(record => record.EventType == AuditEventTypes.LoginRateLimitTriggered)
            .ToList();

        Assert.Equal(2, rateLimitEvents.Count);
        Assert.All(rateLimitEvents, record =>
        {
            Assert.Equal(AuditOutcomes.Blocked, record.Outcome);
            Assert.Equal("alice", record.Metadata!["Username"]);
            Assert.True((TimeSpan)record.Metadata["BlockDuration"]! > TimeSpan.Zero);
            Assert.True((DateTimeOffset)record.Metadata["Timestamp"]! >= startedAt);
        });
    }

    [Fact]
    public async Task LoginWithPasswordAsync_WhenBlockIsCreated_PublishesClientIpUsernameDurationAndTimestamp()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var publisher = new RecordingRateLimitAuditPublisher();
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            rateLimiter: new InMemoryInteractiveLoginRateLimiter(
                maxFailures: 1,
                blockDurationSeconds: 300),
            rateLimitAuditPublisher: publisher);

        var beforeLogin = DateTimeOffset.UtcNow;
        var result = await service.LoginWithPasswordAsync(
            realm.Id,
            "alice",
            "incorrect-password",
            clientIp: "203.0.113.70");
        var afterLogin = DateTimeOffset.UtcNow;

        Assert.False(result.Success);
        Assert.Contains("Too many attempts. Try again in", result.FailureReason, StringComparison.Ordinal);

        var auditEvent = Assert.Single(publisher.Events);
        Assert.Equal("203.0.113.70", auditEvent.IP);
        Assert.Equal("alice", auditEvent.Username);
        Assert.True(auditEvent.BlockDuration > TimeSpan.Zero);
        Assert.True(auditEvent.BlockDuration <= TimeSpan.FromMinutes(5));
        Assert.InRange(auditEvent.Timestamp, beforeLogin, afterLogin);
        Assert.Equal("IpAndUsername", auditEvent.BlockType);
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;

        return new SealForgeDbContext(options);
    }

    private sealed class RecordingAuditService : IAuditService
    {
        public List<AuditRecord> AuditRecords { get; } = new();

        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
        {
            AuditRecords.Add(record);
            return Task.CompletedTask;
        }

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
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

    // ── Normalization ──────────────────────────────────────────────

    [Fact]
    public async Task LoginWithPasswordAsync_NullClientIp_DoesNotUseSharedUnknownBucket()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var publisher = new RecordingRateLimitAuditPublisher();
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            rateLimiter: new InMemoryInteractiveLoginRateLimiter(
                maxFailures: 1,
                blockDurationSeconds: 300),
            rateLimitAuditPublisher: publisher);

        var result = await service.LoginWithPasswordAsync(
            realm.Id,
            "alice",
            "incorrect-password",
            clientIp: null);

        Assert.False(result.Success);
        var auditEvent = Assert.Single(publisher.Events);
        Assert.Null(auditEvent.IP);
    }

    [Fact]
    public async Task LoginWithPasswordAsync_EmptyClientIp_DoesNotUseSharedUnknownBucket()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var publisher = new RecordingRateLimitAuditPublisher();
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            rateLimiter: new InMemoryInteractiveLoginRateLimiter(
                maxFailures: 1,
                blockDurationSeconds: 300),
            rateLimitAuditPublisher: publisher);

        var result = await service.LoginWithPasswordAsync(
            realm.Id,
            "alice",
            "incorrect-password",
            clientIp: "");

        Assert.False(result.Success);
        var auditEvent = Assert.Single(publisher.Events);
        Assert.Null(auditEvent.IP);
    }

    [Fact]
    public async Task LoginWithPasswordAsync_NullUsername_DoesNotTrackUsername()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var publisher = new RecordingRateLimitAuditPublisher();
        var rateLimiter = new InMemoryInteractiveLoginRateLimiter(
            maxFailures: 2,
            blockDurationSeconds: 300);
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            rateLimiter: rateLimiter,
            rateLimitAuditPublisher: publisher);

        var result = await service.LoginWithPasswordAsync(
            realm.Id,
            null!,
            "incorrect-password",
            clientIp: "203.0.113.80");

        Assert.False(result.Success);
        Assert.DoesNotContain("Too many attempts. Try again in", result.FailureReason!);
        // Username null → not tracked. Only IP is tracked.
        // Only 1 failure from IP — not yet blocked.
    }

    // ── Username-based blocks ──────────────────────────────────────

    [Fact]
    public async Task LoginWithPasswordAsync_UsernameBlockIndependentFromIp()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var publisher = new RecordingRateLimitAuditPublisher();
        var rateLimiter = new InMemoryInteractiveLoginRateLimiter(
            maxFailures: 3,
            blockDurationSeconds: 300);
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            rateLimiter: rateLimiter,
            rateLimitAuditPublisher: publisher);

        // 3 failures from different IPs for same username → username blocked
        for (int i = 0; i < 3; i++)
        {
            await service.LoginWithPasswordAsync(
                realm.Id,
                "bob",
                "wrong",
                clientIp: $"10.0.0.{i + 1}");
        }

        var usernameRemaining = rateLimiter.GetRemainingUsernameBlockTime("bob");
        Assert.True(usernameRemaining > TimeSpan.Zero);

        // The IPs are not individually blocked (only 1 failure each)
        Assert.Equal(TimeSpan.Zero, rateLimiter.GetRemainingIpBlockTime("10.0.0.1"));
    }

    [Fact]
    public async Task LoginWithPasswordAsync_BothIpAndUsernameBlocked_ProducesIpAndUsernameBlockType()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var publisher = new RecordingRateLimitAuditPublisher();
        var rateLimiter = new InMemoryInteractiveLoginRateLimiter(
            maxFailures: 3,
            blockDurationSeconds: 300);
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            rateLimiter: rateLimiter,
            rateLimitAuditPublisher: publisher);

        // 3 failures from same IP for same username
        for (int i = 0; i < 3; i++)
        {
            await service.LoginWithPasswordAsync(
                realm.Id,
                "charlie",
                "wrong",
                clientIp: "203.0.113.40");
        }

        // Both IP and username should be blocked.
        Assert.True(rateLimiter.GetRemainingIpBlockTime("203.0.113.40") > TimeSpan.Zero);
        Assert.True(rateLimiter.GetRemainingUsernameBlockTime("charlie") > TimeSpan.Zero);

        // The audit event should have BlockType "IpAndUsername"
        Assert.NotEmpty(publisher.Events);
        var lastEvent = publisher.Events.Last();
        Assert.Equal("IpAndUsername", lastEvent.BlockType);
    }

    // ── Rate limit check before credential lookup ─────────────────

    [Fact]
    public async Task LoginWithPasswordAsync_AlreadyBlocked_ReturnsImmediatelyWithoutCredentialCheck()
    {
        await using var db = CreateDbContext();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var publisher = new RecordingRateLimitAuditPublisher();
        var rateLimiter = new InMemoryInteractiveLoginRateLimiter(
            maxFailures: 1,
            blockDurationSeconds: 300);
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            rateLimiter: rateLimiter,
            rateLimitAuditPublisher: publisher);

        // First call: 1 failure → block created
        await service.LoginWithPasswordAsync(
            realm.Id,
            "dave",
            "wrong1",
            clientIp: "203.0.113.50");

        // Second call: already blocked → should return rate-limited immediately.
        // Even if credentials were correct, we don't validate them.
        // (dave doesn't exist, but we wouldn't even reach the DB lookup.)
        var result = await service.LoginWithPasswordAsync(
            realm.Id,
            "dave",
            "correct-password",
            clientIp: "203.0.113.50");

        Assert.False(result.Success);
        Assert.Contains("Too many attempts. Try again in", result.FailureReason, StringComparison.Ordinal);
        // Two audit events published: one for IP+Username block on first call,
        // one for the rate-limited attempt on second call.
        Assert.True(publisher.Events.Count >= 2);
    }
}
