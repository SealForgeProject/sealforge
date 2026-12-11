using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Services;

/// <summary>
/// EF Core-backed <see cref="IHealthWarningDataProvider"/>.
/// Failures return false — the DB itself is reported by other health checks.
/// </summary>
public sealed class HealthWarningDataProvider : IHealthWarningDataProvider
{
    private readonly SealForgeDbContext _db;

    public HealthWarningDataProvider(SealForgeDbContext db)
    {
        _db = db ?? throw new ArgumentNullException(nameof(db));
    }

    public async Task<bool> IsDebugRetentionEnabledAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            var config = await _db.RuntimeConfigurations
                .FirstOrDefaultAsync(
                    c => c.Key == "artifacts.debug_retention",
                    cancellationToken);
            return config is { Value: "true" };
        }
        catch
        {
            return false;
        }
    }

    public async Task<bool> HasApiClientWithoutIpAllowlistAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            return await _db.ApiClients
                .AnyAsync(c => c.DeletedAt == null && string.IsNullOrWhiteSpace(c.IpAllowlist), cancellationToken);
        }
        catch
        {
            return false;
        }
    }

    public async Task<bool> HasInsecureLdapRealmAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            return await _db.AuthRealms.AnyAsync(
                realm => realm.DeletedAt == null &&
                    realm.Enabled &&
                    realm.ProviderType == AuthRealmProviderType.Ldap &&
                    realm.LdapTransportMode == LdapTransportMode.Insecure,
                cancellationToken);
        }
        catch
        {
            return false;
        }
    }
}
