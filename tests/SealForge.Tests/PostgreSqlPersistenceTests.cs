using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Auth;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

/// <summary>
/// Integration tests that validate SealForge entity persistence, audit/access
/// event storage, and EF Core migration compatibility against a real PostgreSQL
/// container. These tests replace the previous SQLite-in-memory tests for
/// database-behavior verification.
///
/// Requires Docker (Testcontainers).
/// </summary>
public class PostgreSqlPersistenceTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container;
    private SealForgeDbContext _db = null!;
    private string _connectionString = null!;

    public PostgreSqlPersistenceTests()
    {
        _container = PostgreSqlFixture.CreateContainer();
    }

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        _connectionString = _container.GetConnectionString();
        var options = PostgreSqlFixture.CreateOptions(_connectionString);
        _db = new SealForgeDbContext(options);
        await _db.Database.EnsureCreatedAsync();
    }

    public async Task DisposeAsync()
    {
        await _db.DisposeAsync();
        await _container.DisposeAsync();
    }

    [Fact]
    public async Task KeyAccessState_KeyInstanceId_IsUnique()
    {
        var first = new KeyAccessState("token:shared", "Token");
        _db.KeyAccessStates.Add(first);
        await _db.SaveChangesAsync();

        _db.KeyAccessStates.Add(new KeyAccessState("token:shared", "Duplicate"));

        await Assert.ThrowsAsync<DbUpdateException>(() => _db.SaveChangesAsync());
        Assert.Single(await _db.KeyAccessStates.Where(state => state.KeyInstanceId == "token:shared").ToListAsync());
    }

    [Fact]
    public async Task KeyAccessStateUpsert_ConcurrentCreatesDoNotDuplicate()
    {
        await using var firstDb = new SealForgeDbContext(
            PostgreSqlFixture.CreateOptions(_connectionString));
        await using var secondDb = new SealForgeDbContext(
            PostgreSqlFixture.CreateOptions(_connectionString));
        var barrier = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        async Task<KeyAccessState> CreateAsync(SealForgeDbContext db)
        {
            await barrier.Task;
            return await KeyAccessStateUpsert.GetOrCreateAsync(
                db, "token:concurrent-upsert", "Concurrent Token");
        }

        var firstTask = CreateAsync(firstDb);
        var secondTask = CreateAsync(secondDb);
        barrier.SetResult();
        var results = await Task.WhenAll(firstTask, secondTask);

        Assert.Equal(results[0].Id, results[1].Id);
        await using var verify = new SealForgeDbContext(
            PostgreSqlFixture.CreateOptions(_connectionString));
        Assert.Single(await verify.KeyAccessStates
            .Where(state => state.KeyInstanceId == "token:concurrent-upsert")
            .ToListAsync());
    }

    [Fact]
    public async Task AuditEvent_PersistsAndRetrievesCorrectly()
    {
        // Arrange
        var auditEvent = new AuditEvent("TestCategory", "Initial data with apiKey=test123 password=secret");
        _db.AuditEvents.Add(auditEvent);
        await _db.SaveChangesAsync();

        // Act
        var retrieved = await _db.AuditEvents.FirstOrDefaultAsync(a => a.Id == auditEvent.Id);

        // Assert
        Assert.NotNull(retrieved);
        Assert.Equal("TestCategory", retrieved.Category);
        Assert.Contains("[REDACTED]", retrieved.SanitizedData, StringComparison.OrdinalIgnoreCase); // Sensitive pattern redacted
    }

    [Fact]
    public async Task AccessEvent_PersistsWithStructuredFields()
    {
        // Arrange
        var accessEvent = new AccessEvent(
            AuditEventTypes.ApiAuthentication,
            AuditOutcomes.Success,
            "ApiClient",
            actorApiClientId: Guid.NewGuid(),
            sourceIp: "127.0.0.1",
            endpoint: "/api/v1/submit",
            httpMethod: "POST",
            httpStatus: 200,
            jobId: Guid.NewGuid(),
            clientCorrelationId: "corr-001",
            requestId: "req-001");
        _db.AccessEvents.Add(accessEvent);
        await _db.SaveChangesAsync();

        // Act
        var retrieved = await _db.AccessEvents.FirstOrDefaultAsync(a => a.Id == accessEvent.Id);

        // Assert
        Assert.NotNull(retrieved);
        Assert.Equal(AuditEventTypes.ApiAuthentication, retrieved.EventType);
        Assert.Equal(AuditOutcomes.Success, retrieved.Outcome);
        Assert.Equal("127.0.0.1", retrieved.SourceIp);
        Assert.Equal("/api/v1/submit", retrieved.Endpoint);
    }

    [Fact]
    public async Task SigningJob_PersistsStateTransitionsWithJobEvents()
    {
        // Arrange
        var job = new SigningJob("test.exe", ArtifactType.Exe, "corr-pg-001");
        job.SetInputArtifactReference("input/test.exe");
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("output/test-signed.exe");
        _db.SigningJobs.Add(job);
        await _db.SaveChangesAsync();

        // Act
        var retrieved = await _db.SigningJobs
            .Include("Events")
            .FirstOrDefaultAsync(j => j.Id == job.Id);

        // Assert
        Assert.NotNull(retrieved);
        Assert.Equal(SigningJobStatus.ReadyForDownload, retrieved.Status);
        Assert.NotNull(retrieved.OutputArtifactReference);
        Assert.NotEmpty(retrieved.Events);
        Assert.Contains(retrieved.Events, e => e.EventType == "Signed");
        Assert.Contains(retrieved.Events, e => e.EventType == "Timestamped");
        Assert.Contains(retrieved.Events, e => e.EventType == "Verified");
        Assert.Contains(retrieved.Events, e => e.EventType == "ReadyForDownload");
    }

    [Fact]
    public async Task SigningJob_PersistsFailureDetailAndDetailedFailureEvents()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/failure-detail.exe");
        job.Enqueue();
        job.StartProcessing();
        job.RecordVerifyFailure(
            "Authenticode signer certificate-chain verification failed.",
            "Signer certificate has no trusted anchor in bundle (12 CAs).");
        _db.SigningJobs.Add(job);
        await _db.SaveChangesAsync();

        var retrieved = await _db.SigningJobs
            .Include("Events")
            .SingleAsync(j => j.Id == job.Id);

        Assert.Equal(SigningJobStatus.Failed, retrieved.Status);
        Assert.Equal(
            "Authenticode signer certificate-chain verification failed.",
            retrieved.FailureReason);
        Assert.Equal(
            "Signer certificate has no trusted anchor in bundle (12 CAs).",
            retrieved.FailureDetail);
        var failedEvent = Assert.Single(retrieved.Events, e => e.EventType == "VerifyFailed");
        Assert.Equal(retrieved.FailureDetail, failedEvent.Details);
    }

    [Fact]
    public async Task SigningJob_PersistsNupkgInnerSelection()
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerArtifacts(ArtifactType.Exe | ArtifactType.Dll);
        job.SetInputArtifactReference("input/package.nupkg");
        job.Enqueue();
        _db.SigningJobs.Add(job);
        await _db.SaveChangesAsync();

        _db.ChangeTracker.Clear();
        var retrieved = await _db.SigningJobs.SingleAsync(j => j.Id == job.Id);

        Assert.Equal(ArtifactType.Exe | ArtifactType.Dll, retrieved.NupkgInnerArtifactTypes);
    }

    [Fact]
    public async Task SigningJob_PersistsExactNupkgInnerEntries()
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerEntries([
            "lib/net8.0/MyCompany.Tool.dll",
            "tools/net8.0/any/MyTool.exe"
        ]);
        job.SetInputArtifactReference("input/package-exact.nupkg");
        job.Enqueue();
        _db.SigningJobs.Add(job);
        await _db.SaveChangesAsync();

        _db.ChangeTracker.Clear();
        var retrieved = await _db.SigningJobs.SingleAsync(j => j.Id == job.Id);

        Assert.Equal(
            ["lib/net8.0/MyCompany.Tool.dll", "tools/net8.0/any/MyTool.exe"],
            retrieved.NupkgInnerEntries);
        Assert.Equal(0, (int)retrieved.NupkgInnerArtifactTypes);
        Assert.True(retrieved.HasNupkgInnerSelection);
    }

    [Fact]
    public async Task SigningJob_PackageOnlyJobPersistsZeroInnerSelection()
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SetInputArtifactReference("input/package-only.nupkg");
        job.Enqueue();
        _db.SigningJobs.Add(job);
        await _db.SaveChangesAsync();

        _db.ChangeTracker.Clear();
        var retrieved = await _db.SigningJobs.SingleAsync(j => j.Id == job.Id);

        Assert.Equal(0, (int)retrieved.NupkgInnerArtifactTypes);
        Assert.Empty(retrieved.NupkgInnerEntries);
    }

    [Fact]
    public async Task ApiClient_PersistsWithHashedKey()
    {
        // Arrange
        var plaintextKey = "sf_testkey" + Guid.NewGuid().ToString("N")[..24];
        var hasher = new ApiKeyHasher();
        var hash = hasher.Hash(plaintextKey);

        var apiClient = new ApiClient(
            "TestApiClient",
            plaintextKey[..10],
            hash,
            "submit,status");

        _db.ApiClients.Add(apiClient);
        await _db.SaveChangesAsync();

        // Act
        var retrieved = await _db.ApiClients.FirstOrDefaultAsync(c => c.Id == apiClient.Id);

        // Assert
        Assert.NotNull(retrieved);
        Assert.Equal("TestApiClient", retrieved.Name);
        Assert.Equal(plaintextKey[..10], retrieved.KeyPrefix);
        Assert.Equal("submit,status", retrieved.Scopes);
        Assert.True(hasher.Validate(plaintextKey, retrieved.KeyHash));
    }

    [Fact]
    public async Task PasswordResetCode_PersistsWithOneTimeUse()
    {
        // Arrange
        var user = new User("Test User");
        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        var resetCode = new PasswordResetCode(
            user.Id,
            "hashed-code-value",
            createdByAdminUserId: user.Id,
            TimeSpan.FromMinutes(30),
            purpose: "password_reset");

        _db.PasswordResetCodes.Add(resetCode);
        await _db.SaveChangesAsync();

        // Act
        var retrieved = await _db.PasswordResetCodes.FirstOrDefaultAsync(c => c.Id == resetCode.Id);

        // Assert
        Assert.NotNull(retrieved);
        Assert.Equal(user.Id, retrieved.UserId);
        Assert.False(retrieved.IsExpired);
        Assert.False(retrieved.IsUsed);

        // Mark used and verify
        retrieved.MarkUsed();
        Assert.True(retrieved.IsUsed);
    }

    [Fact]
    public async Task DbContext_AuditSanitization_RedactsSensitivePatterns()
    {
        // Arrange
        var auditEvent = new AuditEvent("Security",
            "apiKey=sk-12345678, password=supersecret, tokenPin=9999, --storepass mypass");

        _db.AuditEvents.Add(auditEvent);
        await _db.SaveChangesAsync();

        // Act
        var retrieved = await _db.AuditEvents.FindAsync(auditEvent.Id);

        // Assert
        Assert.NotNull(retrieved);
        Assert.DoesNotContain("sk-12345678", retrieved.SanitizedData);
        Assert.DoesNotContain("supersecret", retrieved.SanitizedData);
        Assert.DoesNotContain("9999", retrieved.SanitizedData);
        Assert.DoesNotContain("mypass", retrieved.SanitizedData);
        Assert.Contains("[REDACTED]", retrieved.SanitizedData, StringComparison.OrdinalIgnoreCase);
    }
}
