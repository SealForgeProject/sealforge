using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Infrastructure.Services;
using SealForge.Web.Auth;
using SealForge.Web.Services;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

/// <summary>
/// Active blocked entries are the only rate-limit state that survives a Web
/// restart. Below-threshold counters stay process-local.
/// </summary>
public sealed class RateLimitBlockPersistenceTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container = PostgreSqlFixture.CreateContainer();
    private string _connectionString = null!;
    private ServiceProvider _provider = null!;

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        _connectionString = _container.GetConnectionString();

        var options = PostgreSqlFixture.CreateOptions(_connectionString);
        await using (var db = new SealForgeDbContext(options))
        {
            await db.Database.MigrateAsync();
        }

        var services = new ServiceCollection();
        services.AddDbContext<SealForgeDbContext>(builder => builder.UseNpgsql(_connectionString));
        services.AddSingleton<TimeProvider>(TimeProvider.System);
        _provider = services.BuildServiceProvider();
    }

    public async Task DisposeAsync()
    {
        await _provider.DisposeAsync();
        await _container.DisposeAsync();
    }

    // ── Finding 1: durable at the threshold transition ────────────

    [Fact]
    public async Task LoginFailures_AreDurableAtTheTransition_AndSurviveAFreshLimiter()
    {
        await using var db = CreateInMemoryDb();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        await db.SaveChangesAsync();

        var harness = CreateHarness();
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            NullLogger<InteractiveLoginService>.Instance,
            new NoopAuditService(),
            rateLimiter: harness.Login,
            blockPersistence: harness.Service);

        for (var attempt = 0; attempt < 5; attempt++)
        {
            await service.LoginWithPasswordAsync(realm.Id, "alice", "wrong-password", clientIp: "198.51.100.20");
        }

        // No maintenance cycle has run: the rows are already durable.
        var persisted = await CreateStore().GetActiveAsync();
        Assert.Contains(persisted, row => row.Kind == RateLimitKind.LoginIp);
        Assert.Contains(persisted, row => row.Kind == RateLimitKind.LoginUsername && row.Key == "alice");

        // Fresh process: a brand-new limiter hydrated from the store blocks the principal.
        var fresh = CreateHarness();
        await fresh.Service.HydrateAsync();

        Assert.True(fresh.Login.GetRemainingIpBlockTime("198.51.100.20") > TimeSpan.Zero);
        Assert.True(fresh.Login.GetRemainingUsernameBlockTime("alice") > TimeSpan.Zero);
    }

    [Fact]
    public async Task PasswordResetBlocks_AreDurableAtTheTransition_AndSurviveAFreshLimiter()
    {
        var harness = CreateHarness();
        for (var attempt = 0; attempt < 10; attempt++)
            harness.PasswordReset.RecordFailedConsume("198.51.100.9");
        for (var attempt = 0; attempt < 20; attempt++)
            harness.PasswordReset.RecordCodeGeneration("198.51.100.10");

        await harness.Service.PersistNewBlocksAsync();

        var fresh = CreateHarness();
        await fresh.Service.HydrateAsync();

        Assert.False(fresh.PasswordReset.IsConsumeAllowed("198.51.100.9"));
        Assert.False(fresh.PasswordReset.IsGenerateAllowed("198.51.100.10"));
    }

    [Fact]
    public async Task BelowThresholdFailures_AreNotPersisted()
    {
        var harness = CreateHarness();
        for (var attempt = 0; attempt < 4; attempt++)
            harness.Login.IncrementIpFailure("192.0.2.44");

        await harness.Service.PersistNewBlocksAsync();

        Assert.Empty(await CreateStore().GetActiveAsync());
    }

    [Fact]
    public async Task FourKinds_AreStoredSeparatelyAndIsolateTheSameKey()
    {
        var store = CreateStore();
        var until = DateTimeOffset.UtcNow.AddMinutes(10);

        await store.SaveActiveAsync(RateLimitKind.LoginIp, "203.0.113.7", until, 5);
        await store.SaveActiveAsync(RateLimitKind.LoginUsername, "alice", until, 5);
        await store.SaveActiveAsync(RateLimitKind.PasswordResetConsume, "203.0.113.7", until, 10);
        await store.SaveActiveAsync(RateLimitKind.PasswordResetGenerate, "203.0.113.7", until, 20);

        var active = await store.GetActiveAsync();

        Assert.Equal(4, active.Count);
        Assert.Equal(5, active.Single(row => row.Kind == RateLimitKind.LoginIp).FailureCount);
        Assert.Equal(10, active.Single(row => row.Kind == RateLimitKind.PasswordResetConsume).FailureCount);
        Assert.Equal(20, active.Single(row => row.Kind == RateLimitKind.PasswordResetGenerate).FailureCount);

        await store.UnlockAtomicAsync(
            RateLimitKind.LoginUsername, "ALICE", UnlockRecord(RateLimitKind.LoginUsername, "alice"));

        active = await CreateStore().GetActiveAsync();
        Assert.Equal(3, active.Count);
        Assert.DoesNotContain(active, row => row.Kind == RateLimitKind.LoginUsername);
    }

    // ── Finding 2: startup hydration is required and fail-closed ──

    [Fact]
    public async Task StartupHydration_FailurePropagatesInsteadOfStartingWithEmptyLimiters()
    {
        var persistence = new ThrowingPersistence();

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => RateLimitStartupHydration.RunAsync(
                persistence, NullLogger.Instance, CancellationToken.None));

        Assert.Equal("read unavailable", exception.Message);
    }

    [Fact]
    public async Task InitialHydration_ReadFailure_PropagatesAndMarksHealthUnhealthy()
    {
        var harness = CreateHarness(store: new ThrowingReadStore());
        harness.Login.IncrementIpFailure("203.0.113.7");

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => harness.Service.HydrateAsync());

        Assert.Equal("read unavailable", exception.Message);

        // The periodic path keeps the same failure visible instead of hiding it.
        await harness.Service.RunMaintenanceAsync(CancellationToken.None);

        Assert.False(harness.Health.IsHealthy);
        Assert.Contains("read unavailable", harness.Health.LastFailure);
        Assert.True(harness.Login.GetRemainingIpBlockTime("203.0.113.7") >= TimeSpan.Zero);
    }

    // ── Finding 3: failed write rejects and keeps the block enforced ─

    [Fact]
    public async Task NewBlockWriteFailure_PropagatesKeepsTheBlockAndRetries()
    {
        var store = new FlakyWriteStore(CreateStore());
        var harness = CreateHarness(store: store);

        for (var attempt = 0; attempt < 5; attempt++)
            harness.Login.IncrementIpFailure("203.0.113.7");

        store.FailWrites = true;
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => harness.Service.PersistNewBlocksAsync());

        // The request is rejected, the block still applies, and nothing was stored.
        Assert.True(harness.Login.GetRemainingIpBlockTime("203.0.113.7") > TimeSpan.Zero);
        Assert.False(harness.Health.IsHealthy);
        Assert.Empty(await CreateStore().GetActiveAsync());

        // The transition was requeued, so a later attempt persists it.
        store.FailWrites = false;
        await harness.Service.PersistNewBlocksAsync();

        var active = await CreateStore().GetActiveAsync();
        Assert.Contains(active, row => row.Kind == RateLimitKind.LoginIp && row.Key == "203.0.113.7");
    }

    [Fact]
    public async Task Maintenance_RetriesPendingBlock_AndOnlyThenReportsHealthy()
    {
        var store = new FlakyWriteStore(CreateStore());
        var harness = CreateHarness(store: store);

        for (var attempt = 0; attempt < 5; attempt++)
            harness.Login.IncrementIpFailure("203.0.113.7");

        store.FailWrites = true;
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => harness.Service.PersistNewBlocksAsync());
        Assert.False(harness.Health.IsHealthy);
        Assert.Empty(await CreateStore().GetActiveAsync());

        // The normal maintenance cycle, not a manual persist call, retries.
        store.FailWrites = false;
        await harness.Service.RunMaintenanceAsync(CancellationToken.None);

        var active = await CreateStore().GetActiveAsync();
        Assert.Contains(active, row => row.Kind == RateLimitKind.LoginIp && row.Key == "203.0.113.7");
        Assert.True(harness.Health.IsHealthy);
    }

    [Fact]
    public async Task DirectWriteRetry_PersistsTheRow_ButKeepsHealthUnhealthyUntilFullMaintenance()
    {
        var store = new FlakyWriteStore(CreateStore());
        var harness = CreateHarness(store: store);

        for (var attempt = 0; attempt < 5; attempt++)
            harness.Login.IncrementIpFailure("203.0.113.11");

        store.FailWrites = true;
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => harness.Service.PersistNewBlocksAsync());
        Assert.False(harness.Health.IsHealthy);

        // A direct request-path retry now succeeds and stores the block, but
        // it cannot prove hydrate/expiry are healthy again.
        store.FailWrites = false;
        await harness.Service.PersistNewBlocksAsync();

        Assert.Contains(
            await CreateStore().GetActiveAsync(),
            row => row.Kind == RateLimitKind.LoginIp && row.Key == "203.0.113.11");
        Assert.False(harness.Health.IsHealthy);

        // Only a complete maintenance cycle recovers health.
        await harness.Service.RunMaintenanceAsync(CancellationToken.None);

        Assert.True(harness.Health.IsHealthy);
    }

    [Fact]
    public void MaintenanceRecovery_DoesNotClearAConcurrentWriteFailure()
    {
        var health = new RateLimitPersistenceHealthState();
        var maintenanceVersion = health.FailureVersion;

        health.MarkFailed(new InvalidOperationException("write unavailable"));
        health.MarkHealthyIfUnchanged(maintenanceVersion);

        Assert.False(health.IsHealthy);
        Assert.Contains("write unavailable", health.LastFailure);
    }

    [Fact]
    public async Task Maintenance_FailedRetryLeavesTheBlockUnsavedAndHealthUnhealthy()
    {
        var store = new FlakyWriteStore(CreateStore());
        var harness = CreateHarness(store: store);

        for (var attempt = 0; attempt < 5; attempt++)
            harness.Login.IncrementIpFailure("203.0.113.9");

        store.FailWrites = true;
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => harness.Service.PersistNewBlocksAsync());

        // Maintenance retries while writes still fail: still nothing durable
        // and health must not go healthy.
        await harness.Service.RunMaintenanceAsync(CancellationToken.None);

        Assert.Empty(await CreateStore().GetActiveAsync());
        Assert.False(harness.Health.IsHealthy);
        Assert.True(harness.Login.GetRemainingIpBlockTime("203.0.113.9") > TimeSpan.Zero);
    }

    // ── P2: unlock vs in-flight/queued write ────────────────────

    [Fact]
    public async Task Hydration_InFlightDuringUnlock_DoesNotRestoreTheUnlockedBlock()
    {
        const string ip = "203.0.113.30";
        await CreateStore().SaveActiveAsync(
            RateLimitKind.LoginIp, ip, DateTimeOffset.UtcNow.AddMinutes(10), 5);

        var store = new GatedReadStore(CreateStore());
        var harness = CreateHarness(store: store);

        // Hydration reads the row, then waits. Give the unlock a chance to
        // finish while the read gate still holds: with no shared lock it
        // deletes the row and clears local state, then hydration restores it.
        var hydrate = harness.Service.HydrateAsync();
        await store.ReadCompleted;
        var unlock = harness.Service.UnlockAsync(
            RateLimitKind.LoginIp, ip, UnlockRecord(RateLimitKind.LoginIp, ip));
        await Task.WhenAny(unlock, Task.Delay(TimeSpan.FromSeconds(2)));

        store.ReleaseRead();
        await Task.WhenAll(hydrate, unlock);

        Assert.Empty(await CreateStore().GetActiveAsync());
        Assert.Equal(TimeSpan.Zero, harness.Login.GetRemainingIpBlockTime(ip));
    }

    [Fact]
    public async Task Unlock_DuringInFlightWrite_LeavesNoRowAndClearsLocalBlock()
    {
        var store = new GatedWriteStore(CreateStore());
        var harness = CreateHarness(store: store);

        for (var attempt = 0; attempt < 5; attempt++)
            harness.Login.IncrementIpFailure("203.0.113.20");

        var persist = harness.Service.PersistNewBlocksAsync();
        await store.WriteStarted;

        var unlock = harness.Service.UnlockAsync(
            RateLimitKind.LoginIp,
            "203.0.113.20",
            UnlockRecord(RateLimitKind.LoginIp, "203.0.113.20"));

        store.ReleaseWrite();
        await Task.WhenAll(persist, unlock);

        Assert.Empty(await CreateStore().GetActiveAsync());
        Assert.Equal(TimeSpan.Zero, harness.Login.GetRemainingIpBlockTime("203.0.113.20"));
    }

    [Fact]
    public async Task Unlock_RemovesRequeuedPendingBlock_DespiteDifferentKeyCasing()
    {
        var store = new FlakyWriteStore(CreateStore());
        var harness = CreateHarness(store: store);

        for (var attempt = 0; attempt < 5; attempt++)
            harness.Login.IncrementUsernameFailure("Alice");

        store.FailWrites = true;
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => harness.Service.PersistNewBlocksAsync());

        store.FailWrites = false;
        await harness.Service.UnlockAsync(
            RateLimitKind.LoginUsername,
            "alice",
            UnlockRecord(RateLimitKind.LoginUsername, "alice"));

        // The requeued transition was removed case-insensitively, so the
        // maintenance retry cannot recreate the row.
        await harness.Service.RunMaintenanceAsync(CancellationToken.None);

        Assert.Empty(await CreateStore().GetActiveAsync());
        Assert.Equal(TimeSpan.Zero, harness.Login.GetRemainingUsernameBlockTime("alice"));
    }

    [Fact]
    public async Task SuccessfulLoginClear_DuringInFlightWrites_RemovesDurableAndLocalBlocks()
    {
        var store = new GatedWriteStore(CreateStore());
        var harness = CreateHarness(store: store);
        const string ip = "203.0.113.21";
        const string username = "alice";

        for (var attempt = 0; attempt < 5; attempt++)
        {
            harness.Login.IncrementIpFailure(ip);
            harness.Login.IncrementUsernameFailure(username);
        }

        var persist = harness.Service.PersistNewBlocksAsync();
        await store.WriteStarted;
        var clear = harness.Service.ClearAfterSuccessAsync(
        [
            new RateLimitBlockKey(RateLimitKind.LoginIp, ip),
            new RateLimitBlockKey(RateLimitKind.LoginUsername, username)
        ]);

        store.ReleaseWrite();
        await Task.WhenAll(persist, clear);

        Assert.DoesNotContain(
            await CreateStore().GetActiveAsync(),
            row => row.Key == ip || row.Key == username);
        Assert.Equal(TimeSpan.Zero, harness.Login.GetRemainingIpBlockTime(ip));
        Assert.Equal(TimeSpan.Zero, harness.Login.GetRemainingUsernameBlockTime(username));
    }

    [Fact]
    public async Task SuccessfulPasswordResetClear_DuringInFlightWrite_RemovesDurableAndLocalBlock()
    {
        var store = new GatedWriteStore(CreateStore());
        var harness = CreateHarness(store: store);
        const string ip = "198.51.100.21";

        for (var attempt = 0; attempt < 10; attempt++)
            harness.PasswordReset.RecordFailedConsume(ip);

        var persist = harness.Service.PersistNewBlocksAsync();
        await store.WriteStarted;
        var clear = harness.Service.ClearAfterSuccessAsync(
            [new RateLimitBlockKey(RateLimitKind.PasswordResetConsume, ip)]);

        store.ReleaseWrite();
        await Task.WhenAll(persist, clear);

        Assert.DoesNotContain(
            await CreateStore().GetActiveAsync(),
            row => row.Kind == RateLimitKind.PasswordResetConsume && row.Key == ip);
        Assert.True(harness.PasswordReset.IsConsumeAllowed(ip));
    }

    // ── Finding 4: stale local snapshot cannot recreate an unlocked row ─

    [Fact]
    public async Task ExternalUnlock_ThenStaleMaintenanceCycle_DoesNotRecreateTheRow()
    {
        var harness = CreateHarness();
        for (var attempt = 0; attempt < 5; attempt++)
            harness.Login.IncrementIpFailure("203.0.113.7");
        await harness.Service.PersistNewBlocksAsync();

        // Another instance (or the admin endpoint) unlocks and deletes the row.
        await CreateStore().UnlockAtomicAsync(
            RateLimitKind.LoginIp, "203.0.113.7", UnlockRecord(RateLimitKind.LoginIp, "203.0.113.7"));
        Assert.Empty(await CreateStore().GetActiveAsync());

        // This instance still has the block in memory and syncs. It must not
        // re-upsert it: only transitions are written.
        await harness.Service.RunMaintenanceAsync(CancellationToken.None);

        Assert.Empty(await CreateStore().GetActiveAsync());

        // Documented bounded stale-deny: the local copy remains until its expiry.
        Assert.True(harness.Login.GetRemainingIpBlockTime("203.0.113.7") > TimeSpan.Zero);
    }

    // ── Finding 5: timeout deletion and audit are atomic ─────────

    [Fact]
    public async Task ExpiredBlock_RemovesTheRowAndWritesOneAuditEvent()
    {
        var store = CreateStore();
        await store.SaveActiveAsync(
            RateLimitKind.PasswordResetConsume, "198.51.100.9", DateTimeOffset.UtcNow.AddSeconds(-1), 10);

        var harness = CreateHarness(store: store);
        await harness.Service.RunMaintenanceAsync(CancellationToken.None);

        Assert.Equal(0, await CountRowsAsync("198.51.100.9"));
        Assert.Equal(1, await CountAuditAsync(AuditEventTypes.RateLimitBlockExpired));
        Assert.True(harness.Health.IsHealthy);
    }

    [Fact]
    public async Task ExpiredBlock_AuditFailure_RollsBackTheDeletion()
    {
        var store = CreateThrowingAuditStore();
        await store.SaveActiveAsync(
            RateLimitKind.PasswordResetGenerate, "198.51.100.10", DateTimeOffset.UtcNow.AddSeconds(-1), 20);

        var harness = CreateHarness(store: store);
        await harness.Service.RunMaintenanceAsync(CancellationToken.None);

        // No audit row means no deletion: the row survives the failed cycle.
        Assert.Equal(1, await CountRowsAsync("198.51.100.10"));
        Assert.Equal(0, await CountAuditAsync(AuditEventTypes.RateLimitBlockExpired));
        Assert.False(harness.Health.IsHealthy);
    }

    // ── Finding 6: unlock deletion and audit are atomic ──────────

    [Fact]
    public async Task Unlock_AuditFailure_RollsBackTheDeletion()
    {
        var store = CreateThrowingAuditStore();
        await store.SaveActiveAsync(
            RateLimitKind.LoginIp, "203.0.113.7", DateTimeOffset.UtcNow.AddMinutes(10), 5);

        await Assert.ThrowsAsync<InvalidOperationException>(() => store.UnlockAtomicAsync(
            RateLimitKind.LoginIp, "203.0.113.7", UnlockRecord(RateLimitKind.LoginIp, "203.0.113.7")));

        Assert.Equal(1, await CountRowsAsync("203.0.113.7"));
        Assert.Equal(0, await CountAuditAsync(AuditEventTypes.LoginRateLimitUnlocked));
    }

    [Fact]
    public async Task Unlock_Success_DeletesTheRowAndWritesOneAuditEvent()
    {
        var store = CreateStore();
        await store.SaveActiveAsync(
            RateLimitKind.LoginIp, "203.0.113.8", DateTimeOffset.UtcNow.AddMinutes(10), 5);

        await store.UnlockAtomicAsync(
            RateLimitKind.LoginIp, "203.0.113.8", UnlockRecord(RateLimitKind.LoginIp, "203.0.113.8"));

        Assert.Equal(0, await CountRowsAsync("203.0.113.8"));
        Assert.Equal(1, await CountAuditAsync(AuditEventTypes.LoginRateLimitUnlocked));
    }

    // ── Helpers ──────────────────────────────────────────────────

    private Harness CreateHarness(IActiveRateLimitBlockStore? store = null)
    {
        var login = new InMemoryInteractiveLoginRateLimiter(
            maxFailures: 5, failureWindowSeconds: 300, blockDurationSeconds: 900);
        var passwordReset = new InMemoryPasswordResetRateLimiter(
            consumeMaxFailures: 10, generateMaxRequests: 20, windowSeconds: 900, blockDurationSeconds: 900);
        var health = new RateLimitPersistenceHealthState();

        var service = new RateLimitBlockPersistenceService(
            login,
            passwordReset,
            store ?? CreateStore(),
            health,
            NullLogger<RateLimitBlockPersistenceService>.Instance);

        return new Harness(service, login, passwordReset, health);
    }

    private EfActiveRateLimitBlockStore CreateStore() =>
        new(_provider.GetRequiredService<IServiceScopeFactory>(), TimeProvider.System);

    private ThrowingAuditStore CreateThrowingAuditStore() =>
        new(_provider.GetRequiredService<IServiceScopeFactory>(), TimeProvider.System);

    private SealForgeDbContext CreateInMemoryDb() =>
        new(new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"rate-limit-persistence-{Guid.NewGuid():N}")
            .Options);

    private async Task<int> CountRowsAsync(string key)
    {
        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var normalized = RateLimitKeys.Normalize(key);
        return await db.RateLimitEntries.CountAsync(row =>
            row.ApiClientId == null && row.KeyNormalized == normalized);
    }

    private async Task<int> CountAuditAsync(string eventType)
    {
        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        return await db.AuditEvents.CountAsync(row => row.EventType == eventType);
    }

    private static AuditRecord UnlockRecord(RateLimitKind kind, string key) => new(
        "InteractiveLogin",
        AuditEventTypes.LoginRateLimitUnlocked,
        AuditOutcomes.Success,
        AuditActorTypes.AdminUser,
        Metadata: new Dictionary<string, object?>
        {
            ["UnlockedKey"] = key,
            ["EntryType"] = kind.ToString()
        });

    private sealed record Harness(
        RateLimitBlockPersistenceService Service,
        InMemoryInteractiveLoginRateLimiter Login,
        InMemoryPasswordResetRateLimiter PasswordReset,
        RateLimitPersistenceHealthState Health);

    private sealed class ThrowingAuditStore(
        IServiceScopeFactory scopeFactory,
        TimeProvider timeProvider)
        : EfActiveRateLimitBlockStore(scopeFactory, timeProvider)
    {
        protected override void AddAuditEvent(SealForgeDbContext db, AuditRecord record)
            => throw new InvalidOperationException("audit unavailable");
    }

    private sealed class ThrowingPersistence : IRateLimitBlockPersistence
    {
        public Task HydrateAsync(CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("read unavailable");

        public Task PersistNewBlocksAsync(CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task UnlockAsync(
            RateLimitKind kind,
            string key,
            AuditRecord auditRecord,
            CancellationToken cancellationToken = default) =>
            Task.CompletedTask;
    }

    private sealed class ThrowingReadStore : IActiveRateLimitBlockStore
    {
        public Task SaveActiveAsync(
            RateLimitKind kind, string key, DateTimeOffset blockedUntil, int failureCount,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> GetActiveAsync(
            CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("read unavailable");

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task UnlockAtomicAsync(
            RateLimitKind kind, string key, AuditRecord auditRecord,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> RemoveExpiredAtomicAsync(
            Func<ActiveRateLimitBlockInfo, AuditRecord> auditRecordFactory,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ActiveRateLimitBlockInfo>>(
                Array.Empty<ActiveRateLimitBlockInfo>());
    }

    private sealed class GatedReadStore(IActiveRateLimitBlockStore inner) : IActiveRateLimitBlockStore
    {
        private readonly TaskCompletionSource _readCompleted =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _releaseRead =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task ReadCompleted => _readCompleted.Task;

        public void ReleaseRead() => _releaseRead.TrySetResult();

        public async Task<IReadOnlyList<ActiveRateLimitBlockInfo>> GetActiveAsync(
            CancellationToken cancellationToken = default)
        {
            var active = await inner.GetActiveAsync(cancellationToken);
            _readCompleted.TrySetResult();
            await _releaseRead.Task.WaitAsync(cancellationToken);
            return active;
        }

        public Task SaveActiveAsync(
            RateLimitKind kind, string key, DateTimeOffset blockedUntil, int failureCount,
            CancellationToken cancellationToken = default) =>
            inner.SaveActiveAsync(kind, key, blockedUntil, failureCount, cancellationToken);

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default) =>
            inner.ClearAfterSuccessAsync(blocks, cancellationToken);

        public Task UnlockAtomicAsync(
            RateLimitKind kind, string key, AuditRecord auditRecord,
            CancellationToken cancellationToken = default) =>
            inner.UnlockAtomicAsync(kind, key, auditRecord, cancellationToken);

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> RemoveExpiredAtomicAsync(
            Func<ActiveRateLimitBlockInfo, AuditRecord> auditRecordFactory,
            CancellationToken cancellationToken = default) =>
            inner.RemoveExpiredAtomicAsync(auditRecordFactory, cancellationToken);
    }

    private sealed class GatedWriteStore(IActiveRateLimitBlockStore inner) : IActiveRateLimitBlockStore
    {
        private readonly TaskCompletionSource _writeStarted =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _releaseWrite =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task WriteStarted => _writeStarted.Task;

        public void ReleaseWrite() => _releaseWrite.TrySetResult();

        public async Task SaveActiveAsync(
            RateLimitKind kind,
            string key,
            DateTimeOffset blockedUntil,
            int failureCount,
            CancellationToken cancellationToken = default)
        {
            _writeStarted.TrySetResult();
            await _releaseWrite.Task.WaitAsync(cancellationToken);
            await inner.SaveActiveAsync(kind, key, blockedUntil, failureCount, cancellationToken);
        }

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> GetActiveAsync(
            CancellationToken cancellationToken = default) => inner.GetActiveAsync(cancellationToken);

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default) =>
            inner.ClearAfterSuccessAsync(blocks, cancellationToken);

        public Task UnlockAtomicAsync(
            RateLimitKind kind,
            string key,
            AuditRecord auditRecord,
            CancellationToken cancellationToken = default) =>
            inner.UnlockAtomicAsync(kind, key, auditRecord, cancellationToken);

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> RemoveExpiredAtomicAsync(
            Func<ActiveRateLimitBlockInfo, AuditRecord> auditRecordFactory,
            CancellationToken cancellationToken = default) =>
            inner.RemoveExpiredAtomicAsync(auditRecordFactory, cancellationToken);
    }

    private sealed class FlakyWriteStore(IActiveRateLimitBlockStore inner) : IActiveRateLimitBlockStore
    {
        public bool FailWrites { get; set; }

        public Task SaveActiveAsync(
            RateLimitKind kind, string key, DateTimeOffset blockedUntil, int failureCount,
            CancellationToken cancellationToken = default) =>
            FailWrites
                ? throw new InvalidOperationException("write unavailable")
                : inner.SaveActiveAsync(kind, key, blockedUntil, failureCount, cancellationToken);

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> GetActiveAsync(
            CancellationToken cancellationToken = default) => inner.GetActiveAsync(cancellationToken);

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default) =>
            FailWrites
                ? throw new InvalidOperationException("write unavailable")
                : inner.ClearAfterSuccessAsync(blocks, cancellationToken);

        public Task UnlockAtomicAsync(
            RateLimitKind kind, string key, AuditRecord auditRecord,
            CancellationToken cancellationToken = default) =>
            FailWrites
                ? throw new InvalidOperationException("write unavailable")
                : inner.UnlockAtomicAsync(kind, key, auditRecord, cancellationToken);

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> RemoveExpiredAtomicAsync(
            Func<ActiveRateLimitBlockInfo, AuditRecord> auditRecordFactory,
            CancellationToken cancellationToken = default) =>
            FailWrites
                ? throw new InvalidOperationException("write unavailable")
                : inner.RemoveExpiredAtomicAsync(auditRecordFactory, cancellationToken);
    }

    private sealed class NoopAuditService : IAuditService
    {
        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;
    }
}
