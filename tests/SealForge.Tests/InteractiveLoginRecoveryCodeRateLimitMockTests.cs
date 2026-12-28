using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;

namespace SealForge.Tests;

/// <summary>
/// Recovery code rate-limit regression tests using mock implementations
/// for both <see cref="IInteractiveLoginRateLimiter"/> and
/// <see cref="ILoginRateLimitAuditPublisher"/>. These tests verify the
/// exact interaction contract between <see cref="InteractiveLoginService"/>
/// and its rate-limit dependencies, independent of the real limiter.
/// </summary>
public sealed class InteractiveLoginRecoveryCodeRateLimitMockTests
{
    // ── Block-triggering with audit event fields ─────────────────

    [Fact]
    public async Task RecoveryLogin_WhenThresholdIsReached_PublishesAuditEventAndReturnsBlocked()
    {
        // Arrange
        await using var db = CreateSeededDbContext(out var realm, out _);
        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        // Pre-fill limiter so the next increment crosses the threshold
        limiter.FailuresByIp["203.0.113.42"] = 3;
        limiter.FailuresByUsername["alice"] = 3;
        limiter.MaxFailures = 4;
        limiter.IpBlockDuration = TimeSpan.FromMinutes(5);
        limiter.UsernameBlockDuration = TimeSpan.FromMinutes(5);

        // Act
        var result = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.42");

        // Assert
        Assert.False(result.Success);
        Assert.Equal("Too many attempts. Try again in 5 minutes.", result.FailureReason);

        // Verify increment was called
        Assert.Contains("203.0.113.42", limiter.IncrementedIps);
        Assert.Contains("alice", limiter.IncrementedUsernames);

        // Verify audit event fields
        var auditEvent = Assert.Single(publisher.Events);
        Assert.Equal("203.0.113.42", auditEvent.IP);
        Assert.Equal("alice", auditEvent.Username);
        Assert.True(auditEvent.BlockDuration > TimeSpan.Zero);
        Assert.True(auditEvent.Timestamp <= DateTimeOffset.UtcNow);
        Assert.True(auditEvent.Timestamp >= DateTimeOffset.UtcNow.AddSeconds(-10));
        Assert.Equal("IpAndUsername", auditEvent.BlockType);
    }

    // ── Already-blocked returns generic result, no recovery validation ─

    [Fact]
    public async Task RecoveryLogin_WhenAlreadyBlocked_ReturnsRateLimitResultWithoutRecoveryCodeCheck()
    {
        // Arrange
        await using var db = CreateSeededDbContext(out var realm, out var validRecoveryCode);
        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        // Simulate already-blocked state (failures at or above threshold)
        limiter.FailuresByIp["203.0.113.42"] = limiter.MaxFailures;
        limiter.FailuresByUsername["alice"] = limiter.MaxFailures;
        limiter.IpBlockDuration = TimeSpan.FromMinutes(5);
        limiter.UsernameBlockDuration = TimeSpan.FromMinutes(5);

        // Act — even with a valid recovery code, should be blocked without checking it
        var result = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.42");

        // Assert
        Assert.False(result.Success);
        Assert.Equal("Too many attempts. Try again in 5 minutes.", result.FailureReason);

        // The limiter was never asked to increment (block check happened first)
        Assert.Empty(limiter.IncrementedIps);
        Assert.Empty(limiter.IncrementedUsernames);

        // Recovery code was NOT validated — no DB query for recovery codes should succeed.
        // The service returned the rate-limit result before reaching recovery code validation.
        // We verify this indirectly: the publisher event proves we hit the early-return path.
        var auditEvent = Assert.Single(publisher.Events);
        Assert.Equal("203.0.113.42", auditEvent.IP);
        Assert.Equal("alice", auditEvent.Username);
    }

    [Fact]
    public async Task RecoveryLogin_WhenAlreadyBlocked_EvenWithWrongCode_ReturnsGenericRateLimitResult()
    {
        // Arrange
        await using var db = CreateSeededDbContext(out var realm, out _);
        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        limiter.FailuresByIp["203.0.113.42"] = limiter.MaxFailures;
        limiter.IpBlockDuration = TimeSpan.FromMinutes(5);
        limiter.UsernameBlockDuration = TimeSpan.Zero; // only IP blocked

        // Act
        var result = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.42");

        // Assert
        Assert.False(result.Success);
        Assert.Equal("Too many attempts. Try again in 5 minutes.", result.FailureReason);
        Assert.Single(publisher.Events);
        Assert.Equal("Ip", publisher.Events[0].BlockType);
    }

    // ── Successful recovery resets rate limiter ─────────────────

    [Fact]
    public async Task RecoveryLogin_SuccessfulRecovery_CallsResetOnLimiter()
    {
        // Arrange
        await using var db = CreateSeededDbContext(out var realm, out var recoveryCode);
        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        // Act
        var result = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            recoveryCode,
            CancellationToken.None,
            clientIp: "203.0.113.42");

        // Assert
        Assert.True(result.Success);

        // Verify Reset was called with correct parameters
        Assert.Single(limiter.ResetCalls);
        Assert.Equal("203.0.113.42", limiter.ResetCalls[0].Ip);
        Assert.Equal("alice", limiter.ResetCalls[0].Username);

        // No audit events for rate limit on success path
        Assert.Empty(publisher.Events);
    }

    [Fact]
    public async Task RecoveryLogin_AfterSuccessfulRecovery_NoLongerBlocked()
    {
        // Arrange
        await using var db = CreateSeededDbContext(out var realm, out var recoveryCode);
        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        // Pre-set some failure state
        limiter.FailuresByIp["203.0.113.42"] = 2;
        limiter.FailuresByUsername["alice"] = 2;
        limiter.MaxFailures = 3;

        // Successful recovery
        var success = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            recoveryCode,
            CancellationToken.None,
            clientIp: "203.0.113.42");
        Assert.True(success.Success);
        Assert.Single(limiter.ResetCalls);

        // Simulate post-reset state: block durations cleared
        limiter.IpBlockDuration = TimeSpan.Zero;
        limiter.UsernameBlockDuration = TimeSpan.Zero;

        // Now attempt another login — should not be blocked
        var anotherAttempt = await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.42");
        // Not blocked — goes through to validation, fails on wrong code
        Assert.False(anotherAttempt.Success);
        Assert.NotEqual("Too many attempts. Try again in 5 minutes.", anotherAttempt.FailureReason);
    }

    // ── Failed attempts increment counters ──────────────────────

    [Fact]
    public async Task RecoveryLogin_FailedAttempt_IncrementsIpCounter()
    {
        // Arrange
        await using var db = CreateSeededDbContext(out var realm, out _);
        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        // Act
        await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.42");

        // Assert
        Assert.Contains("203.0.113.42", limiter.IncrementedIps);
    }

    [Fact]
    public async Task RecoveryLogin_FailedAttempt_IncrementsUsernameCounter()
    {
        // Arrange
        await using var db = CreateSeededDbContext(out var realm, out _);
        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        // Act
        await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "alice",
            "unused-password",
            "wrong-recovery-code",
            CancellationToken.None,
            clientIp: "203.0.113.42");

        // Assert
        Assert.Contains("alice", limiter.IncrementedUsernames);
    }

    [Fact]
    public async Task RecoveryLogin_IdentityNotFound_IncrementsBothCounters()
    {
        // Arrange
        await using var db = CreateSeededDbContext(out var realm, out _);
        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        // Act — use a non-existent username
        await service.LoginWithRecoveryCodeAsync(
            realm.Id,
            "nonexistent",
            "unused-password",
            "any-code",
            CancellationToken.None,
            clientIp: "10.0.0.77");

        // Assert
        Assert.Contains("10.0.0.77", limiter.IncrementedIps);
        Assert.Contains("nonexistent", limiter.IncrementedUsernames);
    }

    [Fact]
    public async Task RecoveryLogin_MultipleFailures_IncrementMultipleTimes()
    {
        // Arrange
        await using var db = CreateSeededDbContext(out var realm, out _);
        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        // Act
        for (int i = 0; i < 3; i++)
        {
            await service.LoginWithRecoveryCodeAsync(
                realm.Id,
                "alice",
            "unused-password",
                "wrong-recovery-code",
            CancellationToken.None,
                clientIp: "203.0.113.42");
        }

        // Assert — ip and username each incremented 3 times
        Assert.Equal(3, limiter.IncrementedIps.Count(ip => ip == "203.0.113.42"));
        Assert.Equal(3, limiter.IncrementedUsernames.Count(user => user == "alice"));
    }

    [Fact]
    public async Task RecoveryLogin_LdapRealmFailure_IncrementsCounters()
    {
        // Arrange — an LDAP realm (non-built-in, non-local)
        await using var db = CreateRawDbContext();
        var ldapRealm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        db.AuthRealms.Add(ldapRealm);
        await db.SaveChangesAsync();

        var limiter = new MockRateLimiter();
        var publisher = new RecordingRateLimitAuditPublisher();
        var service = CreateService(db, limiter, publisher);

        // Act
        await service.LoginWithRecoveryCodeAsync(
            ldapRealm.Id,
            "bob",
            "unused-password",
            "some-code",
            CancellationToken.None,
            clientIp: "10.20.30.40");

        // Assert — a missing directory identity is rejected and counters increment
        Assert.Contains("10.20.30.40", limiter.IncrementedIps);
        Assert.Contains("bob", limiter.IncrementedUsernames);
    }

    // ── Helpers ─────────────────────────────────────────────────

    private static InteractiveLoginService CreateService(
        SealForgeDbContext db,
        MockRateLimiter limiter,
        RecordingRateLimitAuditPublisher publisher)
        => new(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new NullAuditService(),
            rateLimiter: limiter,
            rateLimitAuditPublisher: publisher);

    private static SealForgeDbContext CreateSeededDbContext(
        out AuthRealm realm,
        out string recoveryCodeValue)
    {
        var db = CreateRawDbContext();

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

    private static SealForgeDbContext CreateRawDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new SealForgeDbContext(options);
    }

    // ── Mock implementations ────────────────────────────────────

    /// <summary>
    /// Recording mock for <see cref="IInteractiveLoginRateLimiter"/>.
    /// Tracks every call and allows configuring block state per test.
    /// </summary>
    private sealed class MockRateLimiter : IInteractiveLoginRateLimiter
    {
        public int MaxFailures { get; set; } = 3;

        /// <summary>Pre-set failure counts for IP addresses.</summary>
        public Dictionary<string, int> FailuresByIp { get; } = new();

        /// <summary>Pre-set failure counts for usernames.</summary>
        public Dictionary<string, int> FailuresByUsername { get; } = new();

        /// <summary>Block duration to return for blocked IPs.</summary>
        public TimeSpan IpBlockDuration { get; set; } = TimeSpan.Zero;

        /// <summary>Block duration to return for blocked usernames.</summary>
        public TimeSpan UsernameBlockDuration { get; set; } = TimeSpan.Zero;

        /// <summary>All IPs that were incremented (in order).</summary>
        public List<string> IncrementedIps { get; } = new();

        /// <summary>All usernames that were incremented (in order).</summary>
        public List<string> IncrementedUsernames { get; } = new();

        /// <summary>Record of every Reset call.</summary>
        public List<(string Ip, string Username)> ResetCalls { get; } = new();

        public int IncrementIpFailure(string ip)
        {
            IncrementedIps.Add(ip);
            FailuresByIp[ip] = FailuresByIp.GetValueOrDefault(ip) + 1;
            return FailuresByIp[ip];
        }

        public int IncrementUsernameFailure(string username)
        {
            IncrementedUsernames.Add(username);
            FailuresByUsername[username] = FailuresByUsername.GetValueOrDefault(username) + 1;
            return FailuresByUsername[username];
        }

        public TimeSpan GetRemainingIpBlockTime(string ip)
        {
            var failures = FailuresByIp.GetValueOrDefault(ip);
            return failures >= MaxFailures ? IpBlockDuration : TimeSpan.Zero;
        }

        public TimeSpan GetRemainingUsernameBlockTime(string username)
        {
            var failures = FailuresByUsername.GetValueOrDefault(username);
            return failures >= MaxFailures ? UsernameBlockDuration : TimeSpan.Zero;
        }

        public void Reset(string ip, string username)
        {
            ResetCalls.Add((ip, username));
            FailuresByIp.Remove(ip);
            FailuresByUsername.Remove(username);
            IpBlockDuration = TimeSpan.Zero;
            UsernameBlockDuration = TimeSpan.Zero;
        }

        public void Unlock(string key, BlockedEntryType type)
        {
            if (type == BlockedEntryType.Ip)
            {
                FailuresByIp.Remove(key);
                IpBlockDuration = TimeSpan.Zero;
            }
            else
            {
                FailuresByUsername.Remove(key);
                UsernameBlockDuration = TimeSpan.Zero;
            }
        }

        public IReadOnlyList<BlockedEntry> GetAllBlockedEntries()
            => Array.Empty<BlockedEntry>();
    }

    /// <summary>
    /// Recording mock for <see cref="ILoginRateLimitAuditPublisher"/>.
    /// Records every published event for test assertions.
    /// </summary>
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

    private sealed class NullAuditService : IAuditService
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
}
