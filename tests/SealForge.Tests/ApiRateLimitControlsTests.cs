using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Security;

namespace SealForge.Tests;

public sealed class ApiRateLimitControlsTests
{
    [Fact]
    public void SlidingWindow_Default100_Allows100ThenRejects101WithRetryAfter()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var limiter = new TestSlidingWindowApiClientRateLimiter(100, 60, clock);
        var client = Guid.NewGuid();

        for (var i = 0; i < 100; i++)
            Assert.True(limiter.Acquire(client, 100, TimeSpan.FromSeconds(60)).IsAllowed);

        var rejected = limiter.Acquire(client, 100, TimeSpan.FromSeconds(60));
        Assert.False(rejected.IsAllowed);
        Assert.Equal(TimeSpan.FromSeconds(60), rejected.RetryAfter);

        clock.Advance(TimeSpan.FromSeconds(59));
        Assert.False(limiter.Acquire(client, 100, TimeSpan.FromSeconds(60)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(1));
        for (var i = 0; i < 100; i++)
            Assert.True(limiter.Acquire(client, 100, TimeSpan.FromSeconds(60)).IsAllowed);
        Assert.False(limiter.Acquire(client, 100, TimeSpan.FromSeconds(60)).IsAllowed);
    }

    [Fact]
    public void LoweringLimit_RetainsHistoryAndWaitsForEnoughOldEntriesToExpire()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = new TestSlidingWindowApiClientRateLimiter(100, 60, clock);
        var client = Guid.NewGuid();
        for (var i = 0; i < 5; i++)
            Assert.True(limiter.Acquire(client, 5, TimeSpan.FromSeconds(60)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(10));
        var rejected = limiter.Acquire(client, 3, TimeSpan.FromSeconds(60));
        Assert.False(rejected.IsAllowed);
        Assert.Equal(TimeSpan.FromSeconds(50), rejected.RetryAfter);

        clock.Advance(TimeSpan.FromSeconds(49));
        Assert.False(limiter.Acquire(client, 3, TimeSpan.FromSeconds(60)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(1));
        for (var i = 0; i < 3; i++)
            Assert.True(limiter.Acquire(client, 3, TimeSpan.FromSeconds(60)).IsAllowed);
        Assert.False(limiter.Acquire(client, 3, TimeSpan.FromSeconds(60)).IsAllowed);
    }

    [Fact]
    public void RejectedRequests_DoNotEnterHistoryOrExtendTheWindow()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = new TestSlidingWindowApiClientRateLimiter(100, 60, clock);
        var client = Guid.NewGuid();
        Assert.True(limiter.Acquire(client, 1, TimeSpan.FromSeconds(60)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.False(limiter.Acquire(client, 1, TimeSpan.FromSeconds(60)).IsAllowed);
        clock.Advance(TimeSpan.FromSeconds(29));
        Assert.False(limiter.Acquire(client, 1, TimeSpan.FromSeconds(60)).IsAllowed);

        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.True(limiter.Acquire(client, 1, TimeSpan.FromSeconds(60)).IsAllowed);
    }

    [Fact]
    public void Clients_AreIndependent_AndSameClientHistorySurvivesLimitChanges()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = new TestSlidingWindowApiClientRateLimiter(100, 60, clock);
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        Assert.True(limiter.Acquire(a, 2, TimeSpan.FromSeconds(60)).IsAllowed);
        Assert.True(limiter.Acquire(a, 2, TimeSpan.FromSeconds(60)).IsAllowed);
        Assert.False(limiter.Acquire(a, 2, TimeSpan.FromSeconds(60)).IsAllowed);

        Assert.True(limiter.Acquire(b, 2, TimeSpan.FromSeconds(60)).IsAllowed);
        Assert.True(limiter.Acquire(a, 4, TimeSpan.FromSeconds(60)).IsAllowed);
        Assert.True(limiter.Acquire(a, 4, TimeSpan.FromSeconds(60)).IsAllowed);
        Assert.False(limiter.Acquire(a, 4, TimeSpan.FromSeconds(60)).IsAllowed);

        limiter.Reset(a);
        Assert.True(limiter.Acquire(a, 1, TimeSpan.FromSeconds(60)).IsAllowed);
    }

    [Fact]
    public async Task SlidingWindow_ConcurrentRequests_AcceptExactlyLimit()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = new TestSlidingWindowApiClientRateLimiter(100, 60, clock);
        var client = Guid.NewGuid();
        var accepted = 0;
        var tasks = Enumerable.Range(0, 200).Select(_ => Task.Run(() =>
        {
            if (limiter.Acquire(client, 100, TimeSpan.FromSeconds(60)).IsAllowed)
                Interlocked.Increment(ref accepted);
        }));
        await Task.WhenAll(tasks);

        Assert.Equal(100, accepted);
    }

    [Fact]
    public void InvalidConfiguredBound_ZeroRequests_IsRejectedWithoutUnlimitedMode()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var limiter = new TestSlidingWindowApiClientRateLimiter(100, 60, clock);
        var client = Guid.NewGuid();

        var decision = limiter.Acquire(client, 0, TimeSpan.FromSeconds(60));

        Assert.False(decision.IsAllowed);
        Assert.True(decision.RetryAfter >= TimeSpan.FromSeconds(1));
    }

    private sealed class ManualTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }
}
