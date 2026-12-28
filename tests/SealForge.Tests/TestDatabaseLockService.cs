using SealForge.Infrastructure.Persistence;

namespace SealForge.Tests;

/// <summary>
/// No-op lock service for EF InMemory unit tests. Concurrency guarantees are
/// covered by PostgreSQL-backed integration tests.
/// </summary>
internal sealed class TestDatabaseLockService : IDatabaseLockService
{
    public Task AcquireTokenMigrationAsync(
        SealForgeDbContext db,
        Guid sourceRegistrationId,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task AcquireSigningAuthorizationAsync(
        SealForgeDbContext db,
        Guid? assignmentId,
        Guid? certificateId,
        Guid? tokenId,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task AcquireSigningAuthorizationForUpdateAsync(
        SealForgeDbContext db,
        Guid? assignmentId,
        Guid? certificateId,
        Guid? tokenId,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task AcquireAdminUserManagementAsync(
        SealForgeDbContext db,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task AcquireRuntimeConfigurationAsync(
        SealForgeDbContext db,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task LockApiClientForUpdateAsync(
        SealForgeDbContext db,
        Guid clientId,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task LockUserForShareAsync(
        SealForgeDbContext db,
        Guid userId,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task LockAdministratorForShareAsync(
        SealForgeDbContext db,
        Guid adminId,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task LockSigningJobForUpdateAsync(
        SealForgeDbContext db,
        Guid jobId,
        CancellationToken cancellationToken = default) => Task.CompletedTask;
}
