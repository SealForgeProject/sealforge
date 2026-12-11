using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;
using Microsoft.EntityFrameworkCore;

namespace SealForge.Web.Infrastructure;

/// <summary>
/// Applies the schema and required bootstrap rows. Failures are deliberately
/// not caught: a partial schema must not serve requests.
/// </summary>
public static class DatabaseStartupInitializer
{
    public static async Task InitializeAsync(
        SealForgeDbContext db,
        string workerDbPassword,
        CancellationToken cancellationToken = default,
        Func<CancellationToken, Task>? migrate = null,
        Func<CancellationToken, Task>? ensureRealm = null,
        Func<CancellationToken, Task>? ensureWorkerRole = null)
    {
        await (migrate ?? (token => db.Database.MigrateAsync(token)))(cancellationToken);
        await (ensureRealm ?? (token => AuthRealmBootstrapper.EnsureLocalRealmAsync(db, token)))(cancellationToken);
        await (ensureWorkerRole ?? (token => DbRoleBootstrapper.EnsureWorkerRoleAsync(db, workerDbPassword, token)))(cancellationToken);
    }
}
