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
    private readonly IApiClientRateLimitAdministration? _apiClientRateLimits;

    public RateLimitAdminService(
        IAdminActionAuthorizationService authorization,
        ISessionAuthorizationGuard sessionGuard,
        IRateLimitBlockPersistence persistence,
        IClientIpAccessor clientIpAccessor,
        IApiClientRateLimitAdministration? apiClientRateLimits = null)
    {
        _authorization = authorization;
        _sessionGuard = sessionGuard;
        _persistence = persistence;
        _clientIpAccessor = clientIpAccessor;
        _apiClientRateLimits = apiClientRateLimits;
    }

    public async Task<RateLimitUnlockResult> UnlockAsync(
        RateLimitKind kind,
        string key,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(key))
            return RateLimitUnlockResult.Failure("A blocked key is required.");

        var (failure, actorUserId) = await AuthorizeUnlockAsync(cancellationToken);
        if (failure is not null)
            return failure;

        if (kind == RateLimitKind.ApiClientTraffic)
        {
            if (!Guid.TryParse(key, out var apiClientId) || apiClientId == Guid.Empty)
                return RateLimitUnlockResult.Failure("A valid API client id is required.");
            return await UnlockApiClientCoreAsync(apiClientId, key, actorUserId, cancellationToken);
        }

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

    public async Task<RateLimitUnlockResult> UnlockApiClientAsync(
        Guid apiClientId,
        string displayKey,
        CancellationToken cancellationToken = default)
    {
        if (apiClientId == Guid.Empty)
            return RateLimitUnlockResult.Failure("A valid API client id is required.");

        var (failure, actorUserId) = await AuthorizeUnlockAsync(cancellationToken);
        if (failure is not null)
            return failure;

        return await UnlockApiClientCoreAsync(
            apiClientId,
            string.IsNullOrWhiteSpace(displayKey) ? apiClientId.ToString() : displayKey,
            actorUserId,
            cancellationToken);
    }

    private async Task<RateLimitUnlockResult> UnlockApiClientCoreAsync(
        Guid apiClientId,
        string displayKey,
        Guid actorUserId,
        CancellationToken cancellationToken)
    {
        if (_apiClientRateLimits is null)
            return RateLimitUnlockResult.Failure("API client rate limits cannot be unlocked in this host.");

        try
        {
            await _apiClientRateLimits.UnlockAsync(
                apiClientId,
                new AuditRecord(
                    "ApiClientManagement",
                    AuditEventTypes.ApiClientRateLimitUnlocked,
                    AuditOutcomes.Success,
                    AuditActorTypes.AdminUser,
                    ActorUserId: actorUserId,
                    SourceIp: _clientIpAccessor.ClientIp,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["UnlockedKey"] = displayKey,
                        ["EntryType"] = RateLimitKind.ApiClientTraffic.ToString(),
                        ["ApiClientId"] = apiClientId.ToString(),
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

    private async Task<(RateLimitUnlockResult? Failure, Guid ActorUserId)> AuthorizeUnlockAsync(
        CancellationToken cancellationToken)
    {
        var guard = await _sessionGuard.AuthorizeAsync(
            "RateLimitUnlock",
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        if (!guard.IsAuthorized)
        {
            return (guard.FailureReason?.Contains("MFA", StringComparison.OrdinalIgnoreCase) == true
                ? RateLimitUnlockResult.NeedsFreshMfa()
                : RateLimitUnlockResult.Failure(
                    guard.FailureReason ?? "An administrator session is required."),
                Guid.Empty);
        }

        var authorization = await _authorization.GetCurrentAsync();
        if (!authorization.IsAdmin || !authorization.IsMfaAuthenticated)
            return (RateLimitUnlockResult.Failure("An MFA-authenticated administrator session is required."),
                Guid.Empty);

        if (!authorization.IsMfaFresh)
            return (RateLimitUnlockResult.NeedsFreshMfa(), Guid.Empty);

        if (!Guid.TryParse(authorization.AdminUserId, out var actorUserId))
            return (RateLimitUnlockResult.Failure("The administrator identity could not be resolved."),
                Guid.Empty);

        return (null, actorUserId);
    }
}
