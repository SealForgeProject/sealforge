using System.Net;
using System.Security.Cryptography;

namespace SealForge.Domain.Entities;

/// <summary>
/// An API client for CI/non-interactive access.
/// API keys are hashed; only prefix and metadata are stored.
/// API clients cannot access admin endpoints — this is enforced at the policy layer.
/// </summary>
public class ApiClient
{
    public const int RequestsPerMinuteOverrideMinimum = 1;
    public const int RequestsPerMinuteOverrideMaximum = 10_000;

    public Guid Id { get; private set; }
    public string Name { get; private set; } = null!;
    public string KeyPrefix { get; private set; } = null!;
    public string KeyHash { get; private set; } = null!;
    public bool Enabled { get; private set; } = true;
    public DateTimeOffset? ExpiresAt { get; private set; }
    public string? IpAllowlist { get; private set; }
    public string? Scopes { get; private set; }
    public int? RequestsPerMinuteOverride { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    /// <summary>
    /// The human accountable for this machine credential. Ownership is
    /// accountability metadata only: it grants no access and disabling the
    /// owner must never disable or revoke the API client. Signing authority is
    /// granted separately through an explicit signing permission.
    /// </summary>
    public Guid? OwnerUserId { get; private set; }

    public User? OwnerUser { get; private set; }

    /// <summary>
    /// Set when the client is deleted. Deletion is soft: the key material is
    /// revoked, access stops immediately, and audit/permission history remains
    /// resolvable.
    /// </summary>
    public DateTimeOffset? DeletedAt { get; private set; }

    public bool IsDeleted => DeletedAt.HasValue;

    private ApiClient() { } // EF Core

    public ApiClient(string name, string keyPrefix, string keyHash, string? scopes = null)
    {
        Id = Guid.NewGuid();
        Name = name;
        KeyPrefix = keyPrefix;
        KeyHash = keyHash;
        Scopes = scopes;
        CreatedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Assigns the accountable owner. This changes metadata only; it does not
    /// affect the enabled state, scopes or signing permissions of the client.
    /// </summary>
    public void AssignOwner(Guid? ownerUserId)
    {
        EnsureNotDeleted();
        OwnerUserId = ownerUserId == Guid.Empty ? null : ownerUserId;
    }

    /// <summary>Changes the human-readable client name.</summary>
    public void Rename(string name)
    {
        EnsureNotDeleted();
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        Name = name;
    }

    /// <summary>Replaces the client's scope set. Pass null or blank to grant no scopes.</summary>
    public void SetScopes(string? scopes)
    {
        EnsureNotDeleted();
        Scopes = string.IsNullOrWhiteSpace(scopes) ? null : scopes.Trim();
    }

    /// <summary>Disables this API client.</summary>
    public void Disable()
    {
        Enabled = false;
    }

    /// <summary>Enables this API client. Deleted clients stay deleted.</summary>
    public void Enable()
    {
        if (DeletedAt.HasValue)
            return;

        Enabled = true;
    }

    /// <summary>
    /// Revokes the key, disables the client and archives it. The row is kept so
    /// audit events, signing permissions and historical jobs remain resolvable.
    /// </summary>
    public void Delete()
    {
        if (DeletedAt.HasValue)
            return;

        DeletedAt = DateTimeOffset.UtcNow;
        Enabled = false;
        ExpiresAt = DateTimeOffset.UtcNow;
        Scopes = null;
        IpAllowlist = null;
        KeyPrefix = "revoked";
        KeyHash = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    }

    private void EnsureNotDeleted()
    {
        if (DeletedAt.HasValue)
            throw new InvalidOperationException("Deleted API clients cannot be modified.");
    }

    /// <summary>Sets the expiry date for this API client. Pass null to remove expiry.</summary>
    public void SetExpiry(DateTimeOffset? expiresAt)
    {
        EnsureNotDeleted();
        ExpiresAt = expiresAt;
    }

    /// <summary>Sets the IP allowlist for this API client. Pass null to clear.</summary>
    public void SetIpAllowlist(string? ipAllowlist)
    {
        EnsureNotDeleted();
        IpAllowlist = string.IsNullOrWhiteSpace(ipAllowlist) ? null : ipAllowlist.Trim();
    }

    /// <summary>
    /// Sets an explicit per-minute request limit. Null follows the runtime
    /// setting; an explicit value stays authoritative even when equal to it.
    /// </summary>
    public void SetRequestsPerMinuteOverride(int? requestsPerMinuteOverride)
    {
        EnsureNotDeleted();
        if (requestsPerMinuteOverride is < RequestsPerMinuteOverrideMinimum
            or > RequestsPerMinuteOverrideMaximum)
        {
            throw new ArgumentOutOfRangeException(
                nameof(requestsPerMinuteOverride),
                requestsPerMinuteOverride,
                $"The API rate limit override must be between {RequestsPerMinuteOverrideMinimum} and {RequestsPerMinuteOverrideMaximum} requests per minute.");
        }

        RequestsPerMinuteOverride = requestsPerMinuteOverride;
    }

    public int ResolveRequestsPerMinute(int systemDefault, out bool usesOverride)
    {
        if (RequestsPerMinuteOverride is int value)
        {
            usesOverride = true;
            return value;
        }

        usesOverride = false;
        return systemDefault;
    }

    /// <summary>Returns true if the client has not expired, or has no expiry set.</summary>
    public bool IsExpired()
    {
        return ExpiresAt.HasValue && ExpiresAt.Value <= DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Returns true if the given remote IP is allowed by the allowlist.
    /// If no allowlist is configured, all IPs are allowed.
    /// </summary>
    public bool IsIpAllowed(string remoteIp)
    {
        if (string.IsNullOrWhiteSpace(IpAllowlist))
            return true;

        if (!IPAddress.TryParse(remoteIp, out var addr))
            return false;

        var entries = IpAllowlist.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var entry in entries)
        {
            if (IPAddress.TryParse(entry, out var allowed))
            {
                if (addr.Equals(allowed))
                    return true;
            }
            // CIDR notation simplified: match exact for V1
        }

        return false;
    }

    /// <summary>Returns true if the client has the specified scope.</summary>
    public bool HasScope(string scope)
    {
        if (string.IsNullOrWhiteSpace(Scopes))
            return false;

        var clientScopes = Scopes.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return clientScopes.Contains(scope, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Rotates the key hash and prefix.</summary>
    public void RotateKey(string newKeyPrefix, string newKeyHash)
    {
        EnsureNotDeleted();
        KeyPrefix = newKeyPrefix;
        KeyHash = newKeyHash;
    }
}
