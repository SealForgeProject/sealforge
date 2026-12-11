namespace SealForge.Application.Interfaces;

/// <summary>
/// Account- and session-aware rate limiter for MFA re-verification before an
/// administrative MFA reset. This is separate from interactive-login throttling
/// so high-risk step-up attempts can use a stricter threshold.
/// </summary>
public interface IAdminMfaStepUpRateLimiter
{
    AdminMfaStepUpRateLimitStatus GetStatus(Guid adminUserId, string sessionId);

    AdminMfaStepUpRateLimitStatus RegisterFailure(Guid adminUserId, string sessionId);

    void Reset(Guid adminUserId, string sessionId);
}

public sealed record AdminMfaStepUpRateLimitStatus(
    bool IsBlocked,
    TimeSpan RemainingBlockTime,
    int FailureCount,
    bool NewlyBlocked);
