namespace SealForge.Infrastructure.Persistence;

/// <summary>
/// PostgreSQL-specific transaction-scoped locks used by the production paths.
/// The service is injected so unit tests can replace it without the production
/// code branching on an EF provider.
/// </summary>
public interface IDatabaseLockService
{
    Task AcquireTokenMigrationAsync(
        SealForgeDbContext db,
        Guid sourceRegistrationId,
        CancellationToken cancellationToken = default);

    Task AcquireSigningAuthorizationAsync(
        SealForgeDbContext db,
        Guid? assignmentId,
        Guid? certificateId,
        Guid? tokenId,
        CancellationToken cancellationToken = default);

    Task AcquireSigningAuthorizationForUpdateAsync(
        SealForgeDbContext db,
        Guid? assignmentId,
        Guid? certificateId,
        Guid? tokenId,
        CancellationToken cancellationToken = default);

    Task AcquireAdminUserManagementAsync(
        SealForgeDbContext db,
        CancellationToken cancellationToken = default);

    Task AcquireRuntimeConfigurationAsync(
        SealForgeDbContext db,
        CancellationToken cancellationToken = default);

    Task LockApiClientForUpdateAsync(
        SealForgeDbContext db,
        Guid clientId,
        CancellationToken cancellationToken = default);

    Task LockUserForShareAsync(
        SealForgeDbContext db,
        Guid userId,
        CancellationToken cancellationToken = default);

    Task LockAdministratorForShareAsync(
        SealForgeDbContext db,
        Guid adminId,
        CancellationToken cancellationToken = default);

    Task LockSigningJobForUpdateAsync(
        SealForgeDbContext db,
        Guid jobId,
        CancellationToken cancellationToken = default);
}
