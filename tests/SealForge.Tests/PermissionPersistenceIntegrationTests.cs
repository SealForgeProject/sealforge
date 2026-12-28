using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;
using SealForge.Web.Infrastructure;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

/// <summary>Real PostgreSQL constraints, least-privilege execution and atomic upgrade refusal.</summary>
public sealed class PermissionPersistenceIntegrationTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container = new PostgreSqlBuilder("postgres:18-alpine")
        .WithDatabase("sealforge").WithUsername("sealforge").WithPassword("test_password")
        .WithCleanUp(true).WithAutoRemove(true).Build();

    public Task InitializeAsync() => _container.StartAsync();
    public Task DisposeAsync() => _container.DisposeAsync().AsTask();
    private SealForgeDbContext Context(string? connection = null) => new(new DbContextOptionsBuilder<SealForgeDbContext>()
        .UseNpgsql(connection ?? _container.GetConnectionString()).Options);

    private static SealForgeDbContext ContextOn(NpgsqlConnection connection) =>
        new(new DbContextOptionsBuilder<SealForgeDbContext>().UseNpgsql(connection).Options);

    [Fact]
    public async Task SameCertificate_AllowsDifferentUserAndApiClientPermissions()
    {
        await using var db = Context();
        await db.Database.MigrateAsync();
        var (token, certificate, user, client, permission, _) = await SeedAsync(db);
        var clientPermission = SigningTestInventory.Permission(certificate, apiClientId: client.Id);
        db.SigningAssignments.Add(clientPermission);
        await db.SaveChangesAsync();
        Assert.Equal(2, await db.SigningAssignments.CountAsync(p => p.TokenCertificateId == certificate.Id));
        Assert.True((await new SigningPermissionAuthorizationService(db).AuthorizeAsync(permission.Id, user.Id, null)).IsAuthorized);
        Assert.True((await new SigningPermissionAuthorizationService(db).AuthorizeAsync(clientPermission.Id, null, client.Id)).IsAuthorized);
        Assert.Equal(token.Id, certificate.RegisteredTokenId);
    }

    [Fact]
    public async Task V1_DatabaseRejectsSecondEnabledTokenWithoutLosingFirstInventory()
    {
        await using var db = Context();
        await db.Database.MigrateAsync();
        var (_, certificate, _, _, _, _) = await SeedAsync(db);
        db.RegisteredTokens.Add(new RegisteredToken(9, "/vendor/second.so", "Other", "different-serial", "Vendor"));
        var error = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
        Assert.Equal(PostgresErrorCodes.UniqueViolation, Assert.IsType<PostgresException>(error.InnerException).SqlState);
        db.ChangeTracker.Clear();
        Assert.Equal(1, await db.RegisteredTokens.CountAsync(t => t.Enabled));
        Assert.True(await db.TokenCertificates.AnyAsync(c => c.Id == certificate.Id));
    }

    [Fact]
    public async Task WorkerRole_ReauthorizesJobsButCannotModifyOwnershipTargetOrReadApiKeyHash()
    {
        await using var admin = Context();
        await admin.Database.MigrateAsync();
        var (_, certificate, user, client, permission, job) = await SeedAsync(admin);
        var apiPermission = SigningTestInventory.Permission(certificate, apiClientId: client.Id);
        admin.SigningAssignments.Add(apiPermission);
        await admin.SaveChangesAsync();
        const string password = "only-a-test-worker-role";
        await DbRoleBootstrapper.EnsureWorkerRoleAsync(admin, password);
        var connection = new NpgsqlConnectionStringBuilder(_container.GetConnectionString())
        {
            Username = DbRoleBootstrapper.WorkerRoleName, Password = password
        }.ConnectionString;
        await using var worker = Context(connection);
        var loaded = await worker.SigningJobs.SingleAsync(j => j.Id == job.Id);
        var service = new SigningPermissionAuthorizationService(worker);
        Assert.True((await service.AuthorizeJobAsync(loaded)).IsAuthorized);
        Assert.True((await service.AuthorizeAsync(apiPermission.Id, null, client.Id)).IsAuthorized);
        var ownerError = await Assert.ThrowsAsync<PostgresException>(() => worker.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE signing_jobs SET \"UserId\" = {Guid.NewGuid()} WHERE \"Id\" = {job.Id}"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, ownerError.SqlState);
        var targetError = await Assert.ThrowsAsync<PostgresException>(() => worker.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE signing_jobs SET \"TokenCertificateId\" = {Guid.NewGuid()} WHERE \"Id\" = {job.Id}"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, targetError.SqlState);
        var hashError = await Assert.ThrowsAsync<PostgresException>(() => worker.Database.SqlQueryRaw<string>(
            "SELECT \"KeyHash\" AS \"Value\" FROM api_clients").ToListAsync());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, hashError.SqlState);
        loaded.StartProcessing();
        await worker.SaveChangesAsync();
        admin.ChangeTracker.Clear();
        var saved = await admin.SigningJobs.SingleAsync(j => j.Id == job.Id);
        Assert.Equal(SigningJobStatus.Processing, saved.Status);
        Assert.Equal(user.Id, saved.UserId);
        Assert.Equal(certificate.Id, saved.TokenCertificateId);
        permission = await admin.SigningAssignments.SingleAsync(p => p.Id == permission.Id);
        permission.Configure(permission.Name, user.Id, null, certificate.Id, false);
        await admin.SaveChangesAsync();
        Assert.False((await service.AuthorizeJobAsync(loaded)).IsAuthorized);
    }

    [Fact]
    public async Task WorkerRole_ReadsButCannotChangeNupkgInnerSelection()
    {
        await using var admin = Context();
        await admin.Database.MigrateAsync();
        var (token, certificate, _, _, permission, _) = await SeedAsync(admin);
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerArtifacts(ArtifactType.Exe);
        job.BindPermission(permission, certificate, token);
        job.SetInputArtifactReference("input/package.nupkg");
        job.Enqueue();
        admin.SigningJobs.Add(job);
        await admin.SaveChangesAsync();

        const string password = "only-a-test-worker-role-inner";
        await DbRoleBootstrapper.EnsureWorkerRoleAsync(admin, password);
        var connection = new NpgsqlConnectionStringBuilder(_container.GetConnectionString())
        {
            Username = DbRoleBootstrapper.WorkerRoleName, Password = password
        }.ConnectionString;
        await using var worker = Context(connection);

        var loaded = await worker.SigningJobs.SingleAsync(j => j.Id == job.Id);
        Assert.Equal(ArtifactType.Exe, loaded.NupkgInnerArtifactTypes);

        var updateError = await Assert.ThrowsAsync<PostgresException>(() => worker.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE signing_jobs SET \"NupkgInnerArtifactTypes\" = {(int)ArtifactType.Dll} WHERE \"Id\" = {job.Id}"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, updateError.SqlState);
    }

    [Fact]
    public async Task WorkerRole_CanPersistOutputSha256ButCannotWriteOtherNewColumns()
    {
        await using var admin = Context();
        await admin.Database.MigrateAsync();
        var (_, _, _, _, _, job) = await SeedAsync(admin);
        const string password = "only-a-test-worker-role-digest";
        await DbRoleBootstrapper.EnsureWorkerRoleAsync(admin, password);
        var connection = new NpgsqlConnectionStringBuilder(_container.GetConnectionString())
        {
            Username = DbRoleBootstrapper.WorkerRoleName, Password = password
        }.ConnectionString;
        await using var worker = Context(connection);
        var digest = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData("output-bytes"u8.ToArray()));

        var updated = await worker.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE signing_jobs SET \"OutputSha256\" = {digest} WHERE \"Id\" = {job.Id}");
        Assert.Equal(1, updated);
        Assert.Equal(digest, (await admin.SigningJobs.AsNoTracking().SingleAsync(j => j.Id == job.Id)).OutputSha256);

        var idempotencyError = await Assert.ThrowsAsync<PostgresException>(() =>
            worker.Database.ExecuteSqlInterpolatedAsync(
                $"UPDATE signing_jobs SET \"IdempotencyKey\" = {Guid.NewGuid()} WHERE \"Id\" = {job.Id}"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, idempotencyError.SqlState);
        var limitsError = await Assert.ThrowsAsync<PostgresException>(() =>
            worker.Database.ExecuteSqlInterpolatedAsync(
                $"UPDATE signing_jobs SET \"NupkgInnerMaxTargets\" = 2 WHERE \"Id\" = {job.Id}"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, limitsError.SqlState);
    }

    [Fact]
    public async Task AuthorizationLock_BlocksUserAndApiClientDisableUntilCommit()
    {
        await using var db = Context();
        await db.Database.MigrateAsync();
        var (_, certificate, user, client, userPermission, _) = await SeedAsync(db);
        var clientPermission = SigningTestInventory.Permission(certificate, apiClientId: client.Id);
        db.SigningAssignments.Add(clientPermission);
        await db.SaveChangesAsync();

        await AssertPrincipalBlockedAsync(
            userPermission.Id, certificate.Id, user.Id, "users");
        await AssertPrincipalBlockedAsync(
            clientPermission.Id, certificate.Id, client.Id, "api_clients");
    }

    private async Task AssertPrincipalBlockedAsync(
        Guid assignmentId,
        Guid certificateId,
        Guid principalId,
        string table)
    {
        await using var locker = new NpgsqlConnection(_container.GetConnectionString());
        await locker.OpenAsync();
        await using var lockerDb = ContextOn(locker);
        await using var transaction = await lockerDb.Database.BeginTransactionAsync();
        await new PostgresDatabaseLockService().AcquireSigningAuthorizationAsync(
            lockerDb, assignmentId, certificateId, null);

        await using var disabler = new NpgsqlConnection(_container.GetConnectionString());
        await disabler.OpenAsync();
        await using (var timeoutCommand = new NpgsqlCommand("SET lock_timeout = '500ms'", disabler))
            await timeoutCommand.ExecuteNonQueryAsync();
        await using var disableCommand = new NpgsqlCommand(
            $"UPDATE {table} SET \"Enabled\" = false WHERE \"Id\" = @id",
            disabler);
        disableCommand.Parameters.AddWithValue("id", principalId);
        var blocked = await Assert.ThrowsAsync<PostgresException>(
            () => disableCommand.ExecuteNonQueryAsync());
        Assert.Equal(PostgresErrorCodes.LockNotAvailable, blocked.SqlState);

        await transaction.CommitAsync();
        await using var retry = new NpgsqlCommand(
            $"UPDATE {table} SET \"Enabled\" = false WHERE \"Id\" = @id",
            disabler);
        retry.Parameters.AddWithValue("id", principalId);
        Assert.Equal(1, await retry.ExecuteNonQueryAsync());
    }

    [Fact]
    public async Task AuthorizationLockForUpdate_BlocksWorkerShareUntilCommit()
    {
        await using var db = Context();
        await db.Database.MigrateAsync();
        var (_, certificate, _, _, permission, _) = await SeedAsync(db);

        await using var locker = new NpgsqlConnection(_container.GetConnectionString());
        await locker.OpenAsync();
        await using var lockerDb = ContextOn(locker);
        await using var transaction = await lockerDb.Database.BeginTransactionAsync();
        var locks = new PostgresDatabaseLockService();
        await locks.AcquireSigningAuthorizationForUpdateAsync(
            lockerDb, permission.Id, certificate.Id, null);

        await using var worker = new NpgsqlConnection(_container.GetConnectionString());
        await worker.OpenAsync();
        await using var workerDb = ContextOn(worker);
        await workerDb.Database.ExecuteSqlRawAsync("SET lock_timeout = '500ms'");
        var blocked = await Assert.ThrowsAsync<PostgresException>(
            () => locks.AcquireSigningAuthorizationAsync(
                workerDb, permission.Id, certificate.Id, null));
        Assert.Equal(PostgresErrorCodes.LockNotAvailable, blocked.SqlState);

        await transaction.CommitAsync();
        await locks.AcquireSigningAuthorizationAsync(
            workerDb, permission.Id, certificate.Id, null);
    }

    [Fact]
    public async Task DatabaseRejectsPermissionWithZeroPrincipals()
    {
        await using var db = Context();
        await db.Database.MigrateAsync();
        var (_, _, _, _, permission, _) = await SeedAsync(db);
        var error = await Assert.ThrowsAsync<PostgresException>(() => db.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE signing_permissions SET \"UserId\" = NULL, \"ApiClientId\" = NULL WHERE \"Id\" = {permission.Id}"));
        Assert.Equal(PostgresErrorCodes.CheckViolation, error.SqlState);
    }

    [Fact]
    public async Task TerminalLegacyJob_IsPreservedWithoutInventingCertificateAuthority()
    {
        await using var db = Context();
        await db.Database.MigrateAsync();
        var id = Guid.NewGuid();
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO signing_jobs ("Id", "FileName", "ArtifactType", "Status", "CreatedAt", "AttemptCount")
            VALUES ({id}, 'historical-terminal-job', 'Exe', 'Failed', now(), 0);
            """);
        var preserved = await db.SigningJobs.SingleAsync(j => j.Id == id);
        Assert.Equal(id, preserved.Id);
        Assert.Equal(SigningJobStatus.Failed, preserved.Status);
        Assert.Null(preserved.SigningAssignmentId);
        Assert.Null(preserved.TokenCertificateId);
        Assert.False((await new SigningPermissionAuthorizationService(db).AuthorizeJobAsync(preserved)).IsAuthorized);
    }

    [Fact]
    public async Task PermissionIdentityColumns_HaveNoImplicitEmptyGuidDefaults()
    {
        await using var db = Context();
        await db.Database.MigrateAsync();
        var defaults = await db.Database.SqlQueryRaw<string>("""
            SELECT column_default AS "Value" FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'signing_permissions'
              AND column_name IN ('Revision', 'TokenCertificateId') AND column_default IS NOT NULL
            """).ToListAsync();
        Assert.Empty(defaults);
    }

    private static async Task<(RegisteredToken Token, TokenCertificate Certificate, User User, ApiClient Client,
        SigningAssignment Permission, SigningJob Job)> SeedAsync(SealForgeDbContext db)
    {
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var user = new User("Owner");
        var client = new ApiClient("Pipeline", "test-prefix", "fixture-hash", "submit;status;download");
        var permission = SigningTestInventory.Permission(certificate, userId: user.Id);
        var job = new SigningJob("artifact.exe", ArtifactType.Exe);
        job.BindPermission(permission, certificate, token);
        job.Enqueue();
        db.AddRange(token, certificate, user, client, permission, job);
        await db.SaveChangesAsync();
        return (token, certificate, user, client, permission, job);
    }
}
