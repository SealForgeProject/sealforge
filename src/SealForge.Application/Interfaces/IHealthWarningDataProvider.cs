namespace SealForge.Application.Interfaces;

/// <summary>
/// Provides database-backed facts for health-warning evaluation
/// (runtime configuration flags, API client state). Kept behind an
/// interface so the Application layer never depends on EF Core.
/// </summary>
public interface IHealthWarningDataProvider
{
    /// <summary>True when the "artifacts.debug_retention" runtime configuration is enabled.</summary>
    Task<bool> IsDebugRetentionEnabledAsync(CancellationToken cancellationToken = default);

    /// <summary>True when at least one API client has no IP allowlist configured.</summary>
    Task<bool> HasApiClientWithoutIpAllowlistAsync(CancellationToken cancellationToken = default);

    /// <summary>True when an enabled LDAP realm uses unencrypted transport.</summary>
    Task<bool> HasInsecureLdapRealmAsync(CancellationToken cancellationToken = default);
}
