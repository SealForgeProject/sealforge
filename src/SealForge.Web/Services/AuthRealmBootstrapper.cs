using Microsoft.EntityFrameworkCore;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

/// <summary>
/// Ensures the built-in local realm exists and remains available.
/// </summary>
public static class AuthRealmBootstrapper
{
    public static async Task<AuthRealm> EnsureLocalRealmAsync(
        SealForgeDbContext db,
        CancellationToken cancellationToken = default)
    {
        var localRealm = await db.AuthRealms
            .FirstOrDefaultAsync(
                r => r.ProviderType == AuthRealmProviderType.Local,
                cancellationToken);

        if (localRealm == null)
        {
            localRealm = new AuthRealm("Local", AuthRealmProviderType.Local);
            db.AuthRealms.Add(localRealm);
            await db.SaveChangesAsync(cancellationToken);
            return localRealm;
        }

        localRealm.EnsureBuiltInAvailable();
        await db.SaveChangesAsync(cancellationToken);
        return localRealm;
    }
}
