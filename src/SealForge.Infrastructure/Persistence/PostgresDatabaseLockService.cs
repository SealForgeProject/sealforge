using Microsoft.EntityFrameworkCore;

namespace SealForge.Infrastructure.Persistence;

/// <summary>
/// PostgreSQL implementation of the transaction-scoped advisory and row locks
/// used by SealForge's admin and worker write paths.
/// </summary>
public sealed class PostgresDatabaseLockService : IDatabaseLockService
{
    public Task AcquireTokenMigrationAsync(
        SealForgeDbContext db,
        Guid sourceRegistrationId,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlInterpolatedAsync(
            $@"SELECT pg_catalog.pg_advisory_xact_lock(
                pg_catalog.hashtext('sealforge-token-migration'),
                pg_catalog.hashtext(CAST({sourceRegistrationId} AS text)))",
            cancellationToken);

    public Task AcquireSigningAuthorizationAsync(
        SealForgeDbContext db,
        Guid? assignmentId,
        Guid? certificateId,
        Guid? tokenId,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlInterpolatedAsync(
            $@"SELECT public.sealforge_lock_signing_authorization(
                {assignmentId}, {certificateId}, {tokenId})",
            cancellationToken);

    public Task AcquireSigningAuthorizationForUpdateAsync(
        SealForgeDbContext db,
        Guid? assignmentId,
        Guid? certificateId,
        Guid? tokenId,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlInterpolatedAsync(
            $@"SELECT public.sealforge_lock_signing_authorization_for_update(
                {assignmentId}, {certificateId}, {tokenId})",
            cancellationToken);

    public Task AcquireAdminUserManagementAsync(
        SealForgeDbContext db,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlRawAsync(
            "SELECT pg_advisory_xact_lock(hashtext('sealforge:admin-user-management'))",
            cancellationToken);

    public Task AcquireRuntimeConfigurationAsync(
        SealForgeDbContext db,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlRawAsync(
            "SELECT pg_advisory_xact_lock(1836412520)",
            cancellationToken);

    public Task LockApiClientForUpdateAsync(
        SealForgeDbContext db,
        Guid clientId,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT 1 FROM api_clients WHERE \"Id\" = {clientId} AND \"DeletedAt\" IS NULL FOR UPDATE",
            cancellationToken);

    public Task LockUserForShareAsync(
        SealForgeDbContext db,
        Guid userId,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT 1 FROM users WHERE \"Id\" = {userId} AND \"Enabled\" = TRUE FOR SHARE",
            cancellationToken);

    public Task LockAdministratorForShareAsync(
        SealForgeDbContext db,
        Guid adminId,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlInterpolatedAsync(
            $@"SELECT 1 FROM public.users WHERE ""Id"" = {adminId} FOR SHARE",
            cancellationToken);

    public Task LockSigningJobForUpdateAsync(
        SealForgeDbContext db,
        Guid jobId,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlInterpolatedAsync(
            $@"SELECT 1 FROM signing_jobs WHERE ""Id"" = {jobId} FOR UPDATE",
            cancellationToken);
}
