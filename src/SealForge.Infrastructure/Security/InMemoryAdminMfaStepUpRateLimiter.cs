using SealForge.Application.Interfaces;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// Process-local, thread-safe MFA step-up limiter. It limits by both the
/// authenticated admin account and its signed interactive-session identifier.
/// Deployments that scale this application horizontally must replace this
/// implementation with a shared <see cref="IAdminMfaStepUpRateLimiter"/>.
/// </summary>
public sealed class InMemoryAdminMfaStepUpRateLimiter : IAdminMfaStepUpRateLimiter
{
    private readonly InMemoryInteractiveLoginRateLimiter _inner;

    public InMemoryAdminMfaStepUpRateLimiter(
        int maxFailures = 3,
        int failureWindowSeconds = 300,
        int blockDurationSeconds = 900)
    {
        _inner = new InMemoryInteractiveLoginRateLimiter(
            maxFailures,
            failureWindowSeconds,
            blockDurationSeconds);
    }

    public AdminMfaStepUpRateLimitStatus GetStatus(Guid adminUserId, string sessionId)
    {
        var accountKey = AccountKey(adminUserId);
        var sessionKey = SessionKey(sessionId);
        var accountBlock = _inner.GetRemainingUsernameBlockTime(accountKey);
        var sessionBlock = _inner.GetRemainingIpBlockTime(sessionKey);
        var remaining = accountBlock >= sessionBlock ? accountBlock : sessionBlock;

        return new AdminMfaStepUpRateLimitStatus(
            remaining > TimeSpan.Zero,
            remaining,
            FailureCount: 0,
            NewlyBlocked: false);
    }

    public AdminMfaStepUpRateLimitStatus RegisterFailure(Guid adminUserId, string sessionId)
    {
        var before = GetStatus(adminUserId, sessionId);
        var accountKey = AccountKey(adminUserId);
        var sessionKey = SessionKey(sessionId);
        var accountFailures = _inner.IncrementUsernameFailure(accountKey);
        var sessionFailures = _inner.IncrementIpFailure(sessionKey);
        var after = GetStatus(adminUserId, sessionId);

        return after with
        {
            FailureCount = Math.Max(accountFailures, sessionFailures),
            NewlyBlocked = !before.IsBlocked && after.IsBlocked
        };
    }

    public void Reset(Guid adminUserId, string sessionId)
        => _inner.Reset(SessionKey(sessionId), AccountKey(adminUserId));

    private static string AccountKey(Guid adminUserId)
    {
        ArgumentOutOfRangeException.ThrowIfEqual(adminUserId, Guid.Empty);
        return $"mfa-reset-account:{adminUserId:N}";
    }

    private static string SessionKey(string sessionId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        return $"mfa-reset-session:{sessionId}";
    }
}
