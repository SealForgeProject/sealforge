using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;

namespace SealForge.Application.Policies;

/// <summary>
/// Validates API client access against enabled/expired/IP/scope/admin-endpoint checks.
/// API clients can never access admin endpoints — even if their scopes contain "admin".
/// </summary>
public class ApiClientAccessPolicy : IApiClientAccessPolicy
{
    public AccessValidationResult ValidateAccess(ApiClient client, string requiredScope, string remoteIp, bool isAdminEndpoint = false)
    {
        // API clients can NEVER access admin endpoints — this is a hard rule regardless of scopes.
        if (isAdminEndpoint)
            return AccessValidationResult.Denied("Clients cannot access admin endpoints");

        if (client.IsDeleted)
            return AccessValidationResult.Denied("Client has been deleted");

        if (!client.Enabled)
            return AccessValidationResult.Denied("Client is disabled");

        if (client.IsExpired())
            return AccessValidationResult.Denied("Client has expired");

        if (!client.IsIpAllowed(remoteIp))
            return AccessValidationResult.Denied("IP address not in allowlist");

        if (!string.IsNullOrEmpty(requiredScope) && !client.HasScope(requiredScope))
            return AccessValidationResult.ScopeDenied(requiredScope);

        return AccessValidationResult.Allowed();
    }
}
