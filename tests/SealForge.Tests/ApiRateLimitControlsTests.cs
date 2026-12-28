using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

public sealed class ApiRateLimitControlsTests : IAsyncLifetime
{
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(60);

    private readonly PostgreSqlContainer _container = PostgreSqlFixture.CreateContainer();
    private ServiceProvider _provider = null!;

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        var connectionString = _container.GetConnectionString();
        await using (var db = new SealForgeDbContext(PostgreSqlFixture.CreateOptions(connectionString)))
        {
            await db.Database.MigrateAsync();
        }

        var services = new ServiceCollection();
        services.AddDbContext<SealForgeDbContext>(builder => builder.UseNpgsql(connectionString));
        _provider = services.BuildServiceProvider();
    }

    public async Task DisposeAsync()
    {
        await _provider.DisposeAsync();
        await _container.DisposeAsync();
    }

    [Fact]
    public async Task SlidingWindow_Default100_Allows100ThenRejects101WithRetryAfter()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var limiter = CreateLimiter(clock);
        var client = await CreateClientAsync();

        for (var i = 0; i < 100; i++)
            Assert.True((await limiter.AcquireAsync(client, 100, Window)).IsAllowed);

        var rejected = await limiter.AcquireAsync(client, 100, Window);
        Assert.False(rejected.IsAllowed);
        Assert.Equal(Window, rejected.RetryAfter);

        clock.Advance(TimeSpan.FromSeconds(59));
        Assert.False((await limiter.AcquireAsync(client, 100, Window)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(1));
        for (var i = 0; i < 100; i++)
            Assert.True((await limiter.AcquireAsync(client, 100, Window)).IsAllowed);
        Assert.False((await limiter.AcquireAsync(client, 100, Window)).IsAllowed);
    }

    [Fact]
    public async Task LoweringLimit_RetainsHistoryAndWaitsForEnoughOldEntriesToExpire()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = CreateLimiter(clock);
        var client = await CreateClientAsync();
        for (var i = 0; i < 5; i++)
            Assert.True((await limiter.AcquireAsync(client, 5, Window)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(10));
        var rejected = await limiter.AcquireAsync(client, 3, Window);
        Assert.False(rejected.IsAllowed);
        Assert.Equal(TimeSpan.FromSeconds(50), rejected.RetryAfter);

        clock.Advance(TimeSpan.FromSeconds(49));
        Assert.False((await limiter.AcquireAsync(client, 3, Window)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(1));
        for (var i = 0; i < 3; i++)
            Assert.True((await limiter.AcquireAsync(client, 3, Window)).IsAllowed);
        Assert.False((await limiter.AcquireAsync(client, 3, Window)).IsAllowed);
    }

    [Fact]
    public async Task RejectedRequests_DoNotEnterHistoryOrExtendTheWindow()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = CreateLimiter(clock);
        var client = await CreateClientAsync();
        Assert.True((await limiter.AcquireAsync(client, 1, Window)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.False((await limiter.AcquireAsync(client, 1, Window)).IsAllowed);
        clock.Advance(TimeSpan.FromSeconds(29));
        Assert.False((await limiter.AcquireAsync(client, 1, Window)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True((await limiter.AcquireAsync(client, 1, Window)).IsAllowed);
    }

    [Fact]
    public async Task Clients_AreIndependent_AndSameClientHistorySurvivesLimitChanges()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = CreateLimiter(clock);
        var a = await CreateClientAsync();
        var b = await CreateClientAsync();
        Assert.True((await limiter.AcquireAsync(a, 2, Window)).IsAllowed);
        Assert.True((await limiter.AcquireAsync(a, 2, Window)).IsAllowed);
        Assert.False((await limiter.AcquireAsync(a, 2, Window)).IsAllowed);

        Assert.True((await limiter.AcquireAsync(b, 2, Window)).IsAllowed);
        Assert.True((await limiter.AcquireAsync(a, 4, Window)).IsAllowed);
        Assert.True((await limiter.AcquireAsync(a, 4, Window)).IsAllowed);
        Assert.False((await limiter.AcquireAsync(a, 4, Window)).IsAllowed);

        IApiClientRateLimitAdministration admin = limiter;
        await admin.UnlockAsync(a, new AuditRecord(
            "ApiClientManagement",
            AuditEventTypes.ApiClientRateLimitUnlocked,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            Metadata: new Dictionary<string, object?>()));
        Assert.True((await limiter.AcquireAsync(a, 1, Window)).IsAllowed);
    }

    [Fact]
    public async Task SlidingWindow_ConcurrentRequests_AcceptExactlyLimit()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = CreateLimiter(clock);
        var client = await CreateClientAsync();
        var accepted = 0;
        var tasks = Enumerable.Range(0, 20).Select(_ => Task.Run(async () =>
        {
            if ((await limiter.AcquireAsync(client, 10, Window)).IsAllowed)
                Interlocked.Increment(ref accepted);
        }));
        await Task.WhenAll(tasks);

        Assert.Equal(10, accepted);
    }

    [Fact]
    public async Task InvalidConfiguredBound_ZeroRequests_IsRejectedWithoutUnlimitedMode()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = CreateLimiter(clock);
        var client = Guid.NewGuid();

        var decision = await limiter.AcquireAsync(client, 0, Window);

        Assert.False(decision.IsAllowed);
        Assert.True(decision.RetryAfter >= TimeSpan.FromSeconds(1));
    }

    private PostgresApiClientRateLimiter CreateLimiter(TimeProvider timeProvider) =>
        new(_provider.GetRequiredService<IServiceScopeFactory>(), timeProvider);

    private async Task<Guid> CreateClientAsync()
    {
        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var suffix = Guid.NewGuid().ToString("N");
        var client = new ApiClient($"rl-test-{suffix}", "sf_test", $"hash-{suffix}");
        db.ApiClients.Add(client);
        await db.SaveChangesAsync();
        return client.Id;
    }

    private sealed class ManualTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }
}
