using SealForge.Application.Interfaces;

namespace SealForge.Web.Services;

/// <summary>Outcome of an administrative rate-limit unlock.</summary>
public sealed record RateLimitUnlockResult(bool Succeeded, bool RequiresFreshMfa, string? Error)
{
    public static RateLimitUnlockResult Success() => new(true, false, null);

    public static RateLimitUnlockResult NeedsFreshMfa() =>
        new(false, true, "Fresh MFA verification is required to unlock a rate limit.");

    public static RateLimitUnlockResult Failure(string error) => new(false, false, error);
}

/// <summary>
/// Administrative unlock of one rate-limit block. The durable delete, its audit
/// event, and the matching in-memory limiter clear happen through
/// <see cref="IRateLimitBlockPersistence"/> so the block cannot come back.
/// </summary>
public sealed class RateLimitAdminService
{
    private readonly IAdminActionAuthorizationService _authorization;
    private readonly ISessionAuthorizationGuard _sessionGuard;
    private readonly IRateLimitBlockPersistence _persistence;
    private readonly IClientIpAccessor _clientIpAccessor;

    public RateLimitAdminService(
        IAdminActionAuthorizationService authorization,
        ISessionAuthorizationGuard sessionGuard,
        IRateLimitBlockPersistence persistence,
        IClientIpAccessor clientIpAccessor)
    {
        _authorization = authorization;
        _sessionGuard = sessionGuard;
        _persistence = persistence;
        _clientIpAccessor = clientIpAccessor;
    }

    public async Task<RateLimitUnlockResult> UnlockAsync(
        RateLimitKind kind,
        string key,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(key))
            return RateLimitUnlockResult.Failure("A blocked key is required.");

        var guard = await _sessionGuard.AuthorizeAsync(
            "RateLimitUnlock",
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        if (!guard.IsAuthorized)
        {
            return guard.FailureReason?.Contains("MFA", StringComparison.OrdinalIgnoreCase) == true
                ? RateLimitUnlockResult.NeedsFreshMfa()
                : RateLimitUnlockResult.Failure(
                    guard.FailureReason ?? "An administrator session is required.");
        }

        var authorization = await _authorization.GetCurrentAsync();
        if (!authorization.IsAdmin || !authorization.IsMfaAuthenticated)
            return RateLimitUnlockResult.Failure("An MFA-authenticated administrator session is required.");

        if (!authorization.IsMfaFresh)
            return RateLimitUnlockResult.NeedsFreshMfa();

        if (!Guid.TryParse(authorization.AdminUserId, out var actorUserId))
            return RateLimitUnlockResult.Failure("The administrator identity could not be resolved.");

        try
        {
            await _persistence.UnlockAsync(
                kind,
                key,
                new AuditRecord(
                    "InteractiveLogin",
                    AuditEventTypes.LoginRateLimitUnlocked,
                    AuditOutcomes.Success,
                    AuditActorTypes.AdminUser,
                    ActorUserId: actorUserId,
                    SourceIp: _clientIpAccessor.ClientIp,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["UnlockedKey"] = key,
                        ["EntryType"] = kind.ToString(),
                        ["AdminUserId"] = actorUserId.ToString(),
                        ["Timestamp"] = DateTimeOffset.UtcNow
                    }),
                cancellationToken);

            return RateLimitUnlockResult.Success();
        }
        catch (Exception exception)
        {
            return RateLimitUnlockResult.Failure($"The block could not be removed: {exception.Message}");
        }
    }
}
