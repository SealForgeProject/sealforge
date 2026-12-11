using SealForge.Domain.Entities;

namespace SealForge.Application.Interfaces;

/// <summary>Result of access policy validation.</summary>
public record AccessValidationResult(bool IsAllowed, string Reason, bool IsScopeDenied = false)
{
    public static AccessValidationResult Allowed() => new(true, string.Empty);
    public static AccessValidationResult Denied(string reason) => new(false, reason);
    public static AccessValidationResult ScopeDenied(string requiredScope) =>
        new(false, "Client does not have required scope: " + requiredScope, IsScopeDenied: true);
}

/// <summary>
/// Policy for validating API client access — checks enabled, expiry, IP allowlist,
/// required scope, and admin endpoint restriction.
/// API clients can never access admin endpoints regardless of their scopes.
/// </summary>
public interface IApiClientAccessPolicy
{
    /// <summary>
    /// Validates that the client can access the resource with the given scope from the given IP.
    /// When <paramref name="isAdminEndpoint"/> is true, access is always denied — API clients
    /// cannot access admin endpoints.
    /// </summary>
    AccessValidationResult ValidateAccess(ApiClient client, string requiredScope, string remoteIp, bool isAdminEndpoint = false);
}
