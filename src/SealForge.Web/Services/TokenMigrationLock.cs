using Microsoft.EntityFrameworkCore;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

internal static class TokenMigrationLock
{
    /// <summary>
    /// Serializes every writer that can change a token's permissions or
    /// certificate state. Transaction-scoped, so a failed commit cannot leak it.
    /// </summary>
    public static Task AcquireAsync(
        SealForgeDbContext db,
        Guid sourceRegistrationId,
        CancellationToken cancellationToken)
    {
        if (!db.Database.IsRelational())
            return Task.CompletedTask;
        return db.Database.ExecuteSqlInterpolatedAsync(
            $@"SELECT pg_catalog.pg_advisory_xact_lock(
                pg_catalog.hashtext('sealforge-token-migration'),
                pg_catalog.hashtext(CAST({sourceRegistrationId} AS text)))",
            cancellationToken);
    }
}
