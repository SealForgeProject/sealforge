using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Auth;
using SealForge.Web.Services;
using SealForge.Tests;

public sealed class MfaReVerificationServiceTests
{
    [Fact]
    public async Task VerifyAsync_Accepted_UsesClaimedMfaStateAndRefreshesTimestamp()
    {
        await using var db = CreateDbContext();
        var userId = Guid.NewGuid();
        var mfaState = new MfaState(userId);
        mfaState.MarkEnrolled("protected-secret");
        db.MfaStates.Add(mfaState);
        await db.SaveChangesAsync();

        var verifier = new StubTotpVerificationService(
            new TotpVerificationResult(TotpVerificationOutcome.Accepted, 123));
        var limiter = new RecordingRateLimiter();
        var audit = new RecordingAuditService();
        var service = new MfaReVerificationService(db, verifier, limiter, audit);
        var principal = CreatePrincipal(userId, mfaState.Id);

        var result = await service.VerifyAsync(principal, "123456");

        Assert.Equal(MfaReVerificationOutcome.Accepted, result.Outcome);
        Assert.NotNull(result.VerifiedAt);
        Assert.Equal(mfaState.Id, verifier.LastStateId);
        Assert.Equal(1, limiter.ResetCalls);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.MfaReVerificationSucceeded &&
            record.Outcome == AuditOutcomes.Success);
    }

    [Fact]
    public async Task VerifyAsync_InvalidCode_StopsAfterThreeAttempts()
    {
        await using var db = CreateDbContext();
        var userId = Guid.NewGuid();
        var mfaState = new MfaState(userId);
        mfaState.MarkEnrolled("protected-secret");
        db.MfaStates.Add(mfaState);
        await db.SaveChangesAsync();

        var verifier = new StubTotpVerificationService(
            new TotpVerificationResult(TotpVerificationOutcome.InvalidCode, null));
        var limiter = new InMemoryAdminMfaStepUpRateLimiter(
            maxFailures: MfaReVerificationService.MaxAttempts,
            failureWindowSeconds: 300,
            blockDurationSeconds: 900);
        var service = new MfaReVerificationService(
            db,
            verifier,
            limiter,
            new RecordingAuditService());
        var principal = CreatePrincipal(userId, mfaState.Id);

        var first = await service.VerifyAsync(principal, "000000");
        var second = await service.VerifyAsync(principal, "000000");
        var third = await service.VerifyAsync(principal, "000000");

        Assert.Equal(MfaReVerificationOutcome.InvalidCode, first.Outcome);
        Assert.Equal(1, first.AttemptCount);
        Assert.Equal(2, first.AttemptsRemaining);
        Assert.Equal(MfaReVerificationOutcome.InvalidCode, second.Outcome);
        Assert.Equal(2, second.AttemptCount);
        Assert.Equal(1, second.AttemptsRemaining);
        Assert.Equal(MfaReVerificationOutcome.RateLimited, third.Outcome);
        Assert.True(third.ShouldTerminateSession);
        Assert.Equal(0, third.AttemptsRemaining);
    }

    [Fact]
    public void RefreshMfaFreshnessClaim_ReplacesOnlyTheOldTimestamp()
    {
        var userId = Guid.NewGuid();
        var principal = CreatePrincipal(userId, Guid.NewGuid(), DateTimeOffset.UtcNow.AddMinutes(-10));
        var verifiedAt = DateTimeOffset.UtcNow;

        var refreshed = MfaReVerificationService.RefreshMfaFreshnessClaim(principal, verifiedAt);

        Assert.Equal(userId.ToString(), refreshed.FindFirst(AuthConstants.AdminUserIdClaim)?.Value);
        Assert.Equal(
            verifiedAt.ToString("O"),
            refreshed.FindFirst(AuthConstants.MfaVerifiedAtClaim)?.Value);
        Assert.Single(refreshed.FindAll(AuthConstants.MfaVerifiedAtClaim));
    }

    [Fact]
    public async Task VerifyAsync_MissingSessionClaim_ReturnsSessionUnavailable()
    {
        await using var db = CreateDbContext();
        var verifier = new StubTotpVerificationService(
            new TotpVerificationResult(TotpVerificationOutcome.Accepted, 1));
        var service = new MfaReVerificationService(
            db,
            verifier,
            new RecordingRateLimiter(),
            new RecordingAuditService());
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            new[]
            {
                new Claim(AuthConstants.AdminUserIdClaim, Guid.NewGuid().ToString())
            },
            AuthConstants.InteractiveScheme));

        var result = await service.VerifyAsync(principal, "123456");

        Assert.Equal(MfaReVerificationOutcome.SessionUnavailable, result.Outcome);
        Assert.Equal(0, verifier.Calls);
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"mfa-reverify-{Guid.NewGuid():N}")
            .Options;
        return new SealForgeDbContext(options);
    }

    private static ClaimsPrincipal CreatePrincipal(
        Guid userId,
        Guid mfaStateId,
        DateTimeOffset? mfaVerifiedAt = null)
    {
        var claims = new List<Claim>
        {
            new(AuthConstants.AdminUserIdClaim, userId.ToString()),
            new(AuthConstants.MfaStateIdClaim, mfaStateId.ToString()),
            new(AuthConstants.SessionIdClaim, "test-mfa-sid-" + Guid.NewGuid().ToString("N")[..8]),
            new(AuthConstants.SessionCreatedAtClaim, DateTimeOffset.UtcNow.ToString("O")),
            new(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue)
        };
        if (mfaVerifiedAt.HasValue)
        {
            claims.Add(new Claim(
                AuthConstants.MfaVerifiedAtClaim,
                mfaVerifiedAt.Value.ToString("O")));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, AuthConstants.InteractiveScheme));
    }

    private sealed class StubTotpVerificationService(TotpVerificationResult result)
        : ITotpVerificationService
    {
        public int Calls { get; private set; }
        public Guid LastStateId { get; private set; }

        public TotpVerificationResult VerifyEnrollmentCode(string base32Secret, string totpCode)
            => result;

        public Task<TotpVerificationResult> VerifyAndConsumeAsync(
            Guid mfaStateId,
            string totpCode,
            CancellationToken cancellationToken = default)
        {
            Calls++;
            LastStateId = mfaStateId;
            return Task.FromResult(result);
        }
    }

    private sealed class RecordingRateLimiter : IAdminMfaStepUpRateLimiter
    {
        private int _failureCount;
        public int ResetCalls { get; private set; }

        public AdminMfaStepUpRateLimitStatus GetStatus(Guid adminUserId, string sessionId)
            => new(false, TimeSpan.Zero, _failureCount, false);

        public AdminMfaStepUpRateLimitStatus RegisterFailure(Guid adminUserId, string sessionId)
            => new(false, TimeSpan.Zero, ++_failureCount, false);

        public void Reset(Guid adminUserId, string sessionId)
        {
            ResetCalls++;
            _failureCount = 0;
        }
    }

    private sealed class RecordingAuditService : IAuditService
    {
        public List<AuditRecord> Records { get; } = new();

        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
        {
            Records.Add(record);
            return Task.CompletedTask;
        }

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }
}
