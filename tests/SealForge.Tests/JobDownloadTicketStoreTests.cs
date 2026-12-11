using Microsoft.Extensions.Caching.Memory;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class JobDownloadTicketStoreTests
{
    [Fact]
    public void TryConsume_BindsTicketToOwnerAndJob_AndConsumesItOnce()
    {
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var store = new JobDownloadTicketStore(cache, new TestTimeProvider(DateTimeOffset.UtcNow));
        var ownerId = Guid.NewGuid();
        var jobId = Guid.NewGuid();
        var ticket = store.Issue(ownerId, jobId);

        Assert.False(store.TryConsume(Guid.NewGuid(), jobId, ticket));
        Assert.False(store.TryConsume(ownerId, Guid.NewGuid(), ticket));
        Assert.True(store.TryConsume(ownerId, jobId, ticket));
        Assert.False(store.TryConsume(ownerId, jobId, ticket));
    }

    [Fact]
    public void Issue_ReplacesPreviousTicketForOwnerAndJob()
    {
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var store = new JobDownloadTicketStore(cache, new TestTimeProvider(DateTimeOffset.UtcNow));
        var ownerId = Guid.NewGuid();
        var jobId = Guid.NewGuid();
        var firstTicket = store.Issue(ownerId, jobId);
        var secondTicket = store.Issue(ownerId, jobId);

        Assert.False(store.TryConsume(ownerId, jobId, firstTicket));
        Assert.True(store.TryConsume(ownerId, jobId, secondTicket));
    }

    [Fact]
    public void TryConsume_RejectsExpiredTicket()
    {
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var timeProvider = new TestTimeProvider(DateTimeOffset.UtcNow);
        var store = new JobDownloadTicketStore(cache, timeProvider);
        var ownerId = Guid.NewGuid();
        var jobId = Guid.NewGuid();
        var ticket = store.Issue(ownerId, jobId);

        timeProvider.Advance(TimeSpan.FromMinutes(2));

        Assert.False(store.TryConsume(ownerId, jobId, ticket));
    }

    [Fact]
    public void TryConsume_AllowsOnlyOneConcurrentConsumer()
    {
        using var cache = new MemoryCache(new MemoryCacheOptions());
        var store = new JobDownloadTicketStore(cache, new TestTimeProvider(DateTimeOffset.UtcNow));
        var ownerId = Guid.NewGuid();
        var jobId = Guid.NewGuid();
        var ticket = store.Issue(ownerId, jobId);
        var results = new bool[32];

        Parallel.For(0, results.Length, index =>
            results[index] = store.TryConsume(ownerId, jobId, ticket));

        Assert.Single(results, consumed => consumed);
    }

    private sealed class TestTimeProvider(DateTimeOffset initialTime) : TimeProvider
    {
        private DateTimeOffset _utcNow = initialTime;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan elapsed) => _utcNow += elapsed;
    }
}
