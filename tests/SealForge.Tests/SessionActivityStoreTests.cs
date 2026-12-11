using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Interfaces;
using SealForge.Web.Auth;
using SealForge.Web.Infrastructure;
using System.Security.Claims;

namespace SealForge.Tests;

public sealed class SessionActivityStoreTests
{
    private static SessionActivityStore CreateStore()
    {
        var cache = new MemoryCache(new MemoryCacheOptions());
        var timeProvider = TimeProvider.System;
        var logger = NullLogger<SessionActivityStore>.Instance;
        return new SessionActivityStore(cache, timeProvider, logger);
    }

    // ── Atomicity: TryValidateAndTouch never revives expired ──

    [Fact]
    public void TryValidateAndTouch_AbsoluteExpired_ReturnsAbsoluteExpired()
    {
        var store = CreateStore();
        var sid = "sid-1";
        var userId = Guid.NewGuid();
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        store.Register(sid, userId, createdAt);

        // Simulate checking at a time past absolute deadline
        var now = createdAt.AddMinutes(61); // 1 min past 60-min absolute limit
        var outcome = store.TryValidateAndTouch(
            sid, now,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);

        Assert.Equal(SessionValidationOutcome.AbsoluteExpired, outcome);
    }

    [Fact]
    public void TryValidateAndTouch_IdleExpired_ReturnsIdleExpired()
    {
        var store = CreateStore();
        var sid = "sid-2";
        var userId = Guid.NewGuid();
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-10);
        store.Register(sid, userId, createdAt);

        // Simulate last activity at createdAt, and now it's past idle deadline
        var now = createdAt.AddMinutes(16); // 16 min after creation = 1 min past idle
        var outcome = store.TryValidateAndTouch(
            sid, now,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);

        Assert.Equal(SessionValidationOutcome.IdleExpired, outcome);
    }

    [Fact]
    public void TryValidateAndTouch_ExpiredSession_CannotBeRevived()
    {
        var store = CreateStore();
        var sid = "sid-3";
        var userId = Guid.NewGuid();
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        store.Register(sid, userId, createdAt);

        // First call: expired by absolute
        var now = createdAt.AddMinutes(61);
        var outcome1 = store.TryValidateAndTouch(
            sid, now,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);
        Assert.Equal(SessionValidationOutcome.AbsoluteExpired, outcome1);

        // Second call must still be expired (no revival), even at a slightly later time
        var outcome2 = store.TryValidateAndTouch(
            sid, now.AddSeconds(10),
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);
        Assert.Equal(SessionValidationOutcome.AbsoluteExpired, outcome2);
    }

    [Fact]
    public void TryValidate_DoesNotTouchActivityTimestamp()
    {
        // Regression: the 30s revalidating auth-state provider must NOT extend
        // the idle deadline (it uses TryValidate, not TryValidateAndTouch).
        // Otherwise idle timeout never fires and the idle warning dialog never opens.
        var store = CreateStore();
        var sid = "sid-validate-no-touch";
        var userId = Guid.NewGuid();
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        store.Register(sid, userId, createdAt);

        // Just before idle deadline: valid
        var outcome1 = store.TryValidate(
            sid, createdAt.AddMinutes(14.9),
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);
        Assert.Equal(SessionValidationOutcome.Valid, outcome1);

        // 30s later the idle deadline has passed — a touch would have kept it valid.
        var outcome2 = store.TryValidate(
            sid, createdAt.AddMinutes(15.4),
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);
        Assert.Equal(SessionValidationOutcome.IdleExpired, outcome2);
    }

    // ── Coalescing ──

    [Fact]
    public void RecordActivity_WithinCoalesceWindow_SkipsUpdate()
    {
        var store = CreateStore();
        var sid = "sid-4";
        var userId = Guid.NewGuid();
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        store.Register(sid, userId, createdAt);

        var now = DateTimeOffset.UtcNow;
        var first = store.RecordActivity(sid, now, TimeSpan.FromSeconds(20));
        Assert.True(first);

        // Second call within 20s should be coalesced
        var second = store.RecordActivity(sid, now.AddSeconds(10), TimeSpan.FromSeconds(20));
        Assert.False(second);
    }

    [Fact]
    public void RecordActivity_AfterCoalesceWindow_Updates()
    {
        var store = CreateStore();
        var sid = "sid-5";
        var userId = Guid.NewGuid();
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        store.Register(sid, userId, createdAt);

        var now = DateTimeOffset.UtcNow;
        store.RecordActivity(sid, now, TimeSpan.FromSeconds(20));

        // After 25s, another touch should succeed
        var later = now.AddSeconds(25);
        var result = store.RecordActivity(sid, later, TimeSpan.FromSeconds(20));
        Assert.True(result);

        var entry = store.GetEntry(sid);
        Assert.NotNull(entry);
        Assert.Equal(later, entry!.LastActivityAtUtc);
    }

    // ── Fail-closed on missing entry ──

    [Fact]
    public void TryValidateAndTouch_MissingEntry_ReturnsEntryNotFound()
    {
        var store = CreateStore();
        var outcome = store.TryValidateAndTouch(
            "nonexistent", DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);

        Assert.Equal(SessionValidationOutcome.EntryNotFound, outcome);
    }

    [Fact]
    public void RecordActivity_MissingEntry_ReturnsFalse()
    {
        var store = CreateStore();
        var result = store.RecordActivity("nonexistent", DateTimeOffset.UtcNow, TimeSpan.FromSeconds(20));
        Assert.False(result);
    }

    [Fact]
    public void GetDeadlines_MissingEntry_ReturnsNull()
    {
        var store = CreateStore();
        var result = store.GetDeadlines(
            "nonexistent", DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout);

        Assert.Null(result);
    }

    // ── Audit deduplication ──

    [Fact]
    public void MarkAudited_FirstCall_ReturnsTrue()
    {
        var store = CreateStore();
        var sid = "sid-6";
        store.Register(sid, Guid.NewGuid(), DateTimeOffset.UtcNow);

        var result = store.MarkAudited(sid);
        Assert.True(result);

        var entry = store.GetEntry(sid);
        Assert.NotNull(entry);
        Assert.True(entry!.Audited);
    }

    [Fact]
    public void MarkAudited_SecondCall_StillReturnsTrue_NotError()
    {
        var store = CreateStore();
        var sid = "sid-7";
        store.Register(sid, Guid.NewGuid(), DateTimeOffset.UtcNow);

        store.MarkAudited(sid);
        var result = store.MarkAudited(sid);
        Assert.True(result); // Already marked — not an error
    }

    [Fact]
    public void MarkAudited_MissingEntry_ReturnsFalse()
    {
        var store = CreateStore();
        var result = store.MarkAudited("nonexistent");
        Assert.False(result);
    }

    // ── Revocation ──

    [Fact]
    public void Revoke_SetsRevokedAtUtc()
    {
        var store = CreateStore();
        var sid = "sid-8";
        store.Register(sid, Guid.NewGuid(), DateTimeOffset.UtcNow);
        store.Revoke(sid, "test-revoke");

        var outcome = store.TryValidateAndTouch(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);

        Assert.Equal(SessionValidationOutcome.Revoked, outcome);
    }

    [Fact]
    public void Revoke_DoesNotThrowOnMissingEntry()
    {
        var store = CreateStore();
        store.Revoke("nonexistent", "test"); // Should not throw
    }

    [Fact]
    public void RevokeAllForUser_RevokesAllSessions()
    {
        var store = CreateStore();
        var userId = Guid.NewGuid();

        store.Register("sid-a", userId, DateTimeOffset.UtcNow);
        store.Register("sid-b", userId, DateTimeOffset.UtcNow);
        store.Register("sid-other", Guid.NewGuid(), DateTimeOffset.UtcNow);

        var count = store.RevokeAllForUser(userId, "user-disabled");
        Assert.Equal(2, count);

        // Both sids should be revoked
        Assert.Equal(SessionValidationOutcome.Revoked, store.TryValidateAndTouch(
            "sid-a", DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime, AuthConstants.SessionIdleTimeout, true));
        Assert.Equal(SessionValidationOutcome.Revoked, store.TryValidateAndTouch(
            "sid-b", DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime, AuthConstants.SessionIdleTimeout, true));

        // Unaffected sid should still be valid
        Assert.Equal(SessionValidationOutcome.Valid, store.TryValidateAndTouch(
            "sid-other", DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime, AuthConstants.SessionIdleTimeout, true));
    }

    [Fact]
    public void RevokeAllForUser_UnknownUser_ReturnsZero()
    {
        var store = CreateStore();
        var count = store.RevokeAllForUser(Guid.NewGuid(), "user-disabled");
        Assert.Equal(0, count);
    }

    // ── Security stamp invalid ──

    [Fact]
    public void TryValidateAndTouch_InvalidStamp_ReturnsSecurityStampInvalid()
    {
        var store = CreateStore();
        var sid = "sid-9";
        store.Register(sid, Guid.NewGuid(), DateTimeOffset.UtcNow);

        var outcome = store.TryValidateAndTouch(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: false);

        Assert.Equal(SessionValidationOutcome.SecurityStampInvalid, outcome);
    }

    // ── TryContinue ──

    [Fact]
    public void TryContinue_ValidSession_UpdatesLastActivityOnly()
    {
        var store = CreateStore();
        var sid = "sid-10";
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        store.Register(sid, Guid.NewGuid(), createdAt);

        // Capture values, not references (GetEntry returns the live cache object)
        var originalLastActivity = store.GetEntry(sid)!.LastActivityAtUtc;
        var originalCreatedAt = store.GetEntry(sid)!.CreatedAtUtc;
        var result = store.TryContinue(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);

        Assert.True(result);
        var updatedEntry = store.GetEntry(sid);
        Assert.NotNull(updatedEntry);
        // Absolute creation must NOT change
        Assert.Equal(originalCreatedAt, updatedEntry!.CreatedAtUtc);
        // Last activity must be updated
        Assert.True(updatedEntry.LastActivityAtUtc > originalLastActivity);
    }

    [Fact]
    public void TryContinue_ExpiredSession_ReturnsFalse()
    {
        var store = CreateStore();
        var sid = "sid-11";
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        store.Register(sid, Guid.NewGuid(), createdAt);

        var result = store.TryContinue(
            sid, createdAt.AddMinutes(61),
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);

        Assert.False(result);
    }

    [Fact]
    public void TryContinue_Revoked_ReturnsFalse()
    {
        var store = CreateStore();
        var sid = "sid-12";
        store.Register(sid, Guid.NewGuid(), DateTimeOffset.UtcNow);
        store.Revoke(sid, "test");

        var result = store.TryContinue(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);

        Assert.False(result);
    }

    [Fact]
    public void TryContinue_InvalidStamp_ReturnsFalse()
    {
        var store = CreateStore();
        var sid = "sid-13";
        store.Register(sid, Guid.NewGuid(), DateTimeOffset.UtcNow);

        var result = store.TryContinue(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: false);

        Assert.False(result);
    }

    /// <summary>
    /// Continue extends the idle window only. Near the absolute deadline the
    /// effective deadline must stay at the absolute deadline, otherwise the UI
    /// would promise a session the absolute limit kills seconds later.
    /// </summary>
    [Fact]
    public void TryContinue_NearAbsoluteDeadline_EffectiveDeadlineStaysAbsolute()
    {
        var store = CreateStore();
        var sid = "sid-15";
        var createdAt = DateTimeOffset.UtcNow.Subtract(AuthConstants.SessionAbsoluteLifetime).AddSeconds(45);
        store.Register(sid, Guid.NewGuid(), createdAt);

        // 45 s before the absolute deadline; the idle window was refreshed by
        // recent activity, so Continue is accepted and the idle countdown would
        // claim a full idle window past the absolute deadline.
        var now = createdAt.Add(AuthConstants.SessionAbsoluteLifetime).AddSeconds(-45);
        Assert.True(store.RecordActivity(sid, now.AddSeconds(-30), TimeSpan.FromSeconds(20)));
        Assert.True(store.TryContinue(
            sid, now,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true));

        var deadlines = store.GetDeadlines(
            sid, now,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout);

        Assert.NotNull(deadlines);
        Assert.Equal(createdAt.Add(AuthConstants.SessionAbsoluteLifetime), deadlines!.AbsoluteDeadline);
        Assert.Equal(now, deadlines.IdleDeadline - AuthConstants.SessionIdleTimeout);
        Assert.Equal(
            deadlines.AbsoluteDeadline,
            store.GetEffectiveDeadline(
                sid, now,
                AuthConstants.SessionAbsoluteLifetime,
                AuthConstants.SessionIdleTimeout));
    }

    // ── Restart recovery (persisted data-protection keys, empty in-memory store) ──

    [Fact]
    public void Register_WithLastActivity_PreservesIdleDeadline()
    {
        var store = CreateStore();
        var sid = "sid-rehydrate-1";
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-10);
        var lastActivity = DateTimeOffset.UtcNow.AddMinutes(-1);

        store.Register(sid, Guid.NewGuid(), createdAt, lastActivity);

        var deadlines = store.GetDeadlines(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout);

        Assert.NotNull(deadlines);
        Assert.Equal(createdAt, deadlines!.AbsoluteDeadline - AuthConstants.SessionAbsoluteLifetime);
        // Restarting the idle clock would hand the user a free full window.
        Assert.Equal(lastActivity, deadlines.IdleDeadline - AuthConstants.SessionIdleTimeout);
    }

    /// <summary>
    /// A restart keeps the cookie (data-protection keys are persisted) but
    /// empties the in-memory store. The session must be rebuilt from the signed
    /// claims: the header widget must show, and the session must not be
    /// reported as expired.
    /// </summary>
    [Fact]
    public async Task EnsureStoreEntry_AfterRestart_RestoresDeadlinesAndValidation()
    {
        var now = DateTimeOffset.UtcNow;
        var userId = Guid.NewGuid();
        var createdAt = now.AddMinutes(-10);
        var lastActivity = now.AddMinutes(-1);
        var principal = CreatePrincipal(userId, "sid-rehydrate-2", createdAt, lastActivity);

        // Fresh store == process restart: cookie survives, cache does not.
        var store = CreateStore();
        var service = new SessionManagementService(
            new NoOpAuditService(),
            store,
            NullLogger<SessionManagementService>.Instance);

        Assert.Null(store.GetEntry("sid-rehydrate-2"));

        var deadlines = service.GetDeadlines(principal, now);

        Assert.NotNull(deadlines);
        Assert.False(deadlines!.IsRevoked);
        // The store miss keeps the signed last-activity deadline. It must not
        // hand the cookie a fresh idle window after a restart.
        Assert.Equal(lastActivity, deadlines.IdleDeadline - AuthConstants.SessionIdleTimeout);

        Assert.True((await service.ValidateAsync(principal, now)).IsValid);

        // A store miss with an already-expired signed idle claim stays expired;
        // this is what prevents a signed-out/idle-expired cookie from being
        // resurrected after the Web process restarts.
        var staleActivity = CreatePrincipal(
            userId, "sid-rehydrate-3", now.AddMinutes(-30), now.AddMinutes(-16));
        Assert.Equal(
            SessionExpiryReason.IdleExpiry,
            (await service.ValidateAsync(staleActivity, now)).ExpiryReason);

        // Absolute lifetime still fails closed on the signed created-at claim.
        var absoluteExpired = CreatePrincipal(
            userId, "sid-rehydrate-4", now.AddMinutes(-61), now.AddMinutes(-1));
        Assert.Equal(
            SessionExpiryReason.SessionTimeout,
            (await service.ValidateAsync(absoluteExpired, now)).ExpiryReason);
    }

    [Fact]
    public void RegisterSession_AfterMfaReverification_DoesNotRewindIdleClock()
    {
        var now = DateTimeOffset.UtcNow;
        var userId = Guid.NewGuid();
        var createdAt = now.AddMinutes(-40);
        var principal = CreatePrincipal(userId, "sid-mfa-register", createdAt, createdAt);
        var store = CreateStore();
        var service = new SessionManagementService(
            new NoOpAuditService(),
            store,
            NullLogger<SessionManagementService>.Instance);

        service.RegisterSession(principal, now);

        var deadlines = store.GetDeadlines(
            "sid-mfa-register", now,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout);

        Assert.NotNull(deadlines);
        Assert.Equal(now, deadlines!.IdleDeadline - AuthConstants.SessionIdleTimeout);
        Assert.Equal(createdAt, deadlines.AbsoluteDeadline - AuthConstants.SessionAbsoluteLifetime);
    }

    private static ClaimsPrincipal CreatePrincipal(
        Guid userId,
        string sid,
        DateTimeOffset sessionCreatedAt,
        DateTimeOffset lastActivityAt)
    {
        var identity = new ClaimsIdentity(
            new List<Claim>
            {
                new(AuthConstants.AdminUserIdClaim, userId.ToString()),
                new(AuthConstants.SessionIdClaim, sid),
                new(AuthConstants.SessionCreatedAtClaim, sessionCreatedAt.ToString("O")),
                new(AuthConstants.LastActivityAtClaim, lastActivityAt.ToString("O")),
            },
            "Cookies");
        return new ClaimsPrincipal(identity);
    }

    private sealed class NoOpAuditService : IAuditService
    {
        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }

    // ── GetEffectiveDeadline ──

    [Fact]
    public void GetEffectiveDeadline_NormalSession_ReturnsMinOfIdleAndAbsolute()
    {
        var store = CreateStore();
        var sid = "sid-14";
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-10);
        store.Register(sid, Guid.NewGuid(), createdAt);

        var deadline = store.GetEffectiveDeadline(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout);

        // Idle = createdAt + 15 = now + 5, Absolute = createdAt + 60 = now + 50
        // Min should be idle (now + 5)
        Assert.True(deadline <= createdAt.Add(AuthConstants.SessionIdleTimeout));
    }

    [Fact]
    public void GetEffectiveDeadline_AbsoluteWithin60s_ReturnsAbsolute()
    {
        var store = CreateStore();
        var sid = "sid-15";
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-59).AddSeconds(-30);
        store.Register(sid, Guid.NewGuid(), createdAt);

        var deadline = store.GetEffectiveDeadline(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout);

        // Absolute expires within 60s, so idle window must not open
        Assert.Equal(createdAt.Add(AuthConstants.SessionAbsoluteLifetime), deadline);
    }

    // ── GetDeadlines ──

    [Fact]
    public void GetDeadlines_ValidSession_ReturnsCorrectDeadlines()
    {
        var store = CreateStore();
        var sid = "sid-16";
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-10);
        store.Register(sid, Guid.NewGuid(), createdAt);

        var deadlines = store.GetDeadlines(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout);

        Assert.NotNull(deadlines);
        Assert.Equal(createdAt.Add(AuthConstants.SessionAbsoluteLifetime), deadlines!.AbsoluteDeadline);
        Assert.Equal(createdAt.Add(AuthConstants.SessionIdleTimeout), deadlines.IdleDeadline);
        Assert.False(deadlines.IsRevoked);
    }

    [Fact]
    public void GetDeadlines_RevokedSession_ShowsRevoked()
    {
        var store = CreateStore();
        var sid = "sid-17";
        store.Register(sid, Guid.NewGuid(), DateTimeOffset.UtcNow);
        store.Revoke(sid, "test");

        var deadlines = store.GetDeadlines(
            sid, DateTimeOffset.UtcNow,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout);

        Assert.NotNull(deadlines);
        Assert.True(deadlines!.IsRevoked);
    }

    // ── Valid session ──

    [Fact]
    public void TryValidateAndTouch_ValidSession_UpdatesLastActivity()
    {
        var store = CreateStore();
        var sid = "sid-18";
        var createdAt = DateTimeOffset.UtcNow.AddMinutes(-5);
        store.Register(sid, Guid.NewGuid(), createdAt);

        var now = DateTimeOffset.UtcNow;
        var outcome = store.TryValidateAndTouch(
            sid, now,
            AuthConstants.SessionAbsoluteLifetime,
            AuthConstants.SessionIdleTimeout,
            securityStampValid: true);

        Assert.Equal(SessionValidationOutcome.Valid, outcome);

        var entry = store.GetEntry(sid);
        Assert.NotNull(entry);
        Assert.Equal(now, entry!.LastActivityAtUtc);
    }
}
