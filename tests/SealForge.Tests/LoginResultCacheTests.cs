using System.Security.Claims;
using SealForge.Web.Auth;

namespace SealForge.Tests;

public sealed class LoginResultCacheTests
{
    [Fact]
    public void Consume_ReturnsPrincipal_WhenBindingMatches()
    {
        var cache = new LoginResultCache();
        var principal = Principal();
        var nonce = cache.Store(principal, "client-binding");

        var consumed = cache.Consume(nonce, "client-binding");

        Assert.Same(principal, consumed);
    }

    [Fact]
    public void Consume_RejectsMismatchedBinding_AndRemovesNonce()
    {
        var cache = new LoginResultCache();
        var nonce = cache.Store(Principal(), "client-a");

        Assert.Null(cache.Consume(nonce, "client-b"));
        Assert.Null(cache.Consume(nonce, "client-a"));
    }

    [Fact]
    public void Consume_RejectsReusedNonce()
    {
        var cache = new LoginResultCache();
        var nonce = cache.Store(Principal(), "client-a");

        Assert.NotNull(cache.Consume(nonce, "client-a"));
        Assert.Null(cache.Consume(nonce, "client-a"));
    }

    [Fact]
    public void Consume_RejectsExpiredEntry_AfterThirtySeconds()
    {
        var clock = new MutableTimeProvider(DateTimeOffset.UtcNow);
        var cache = new LoginResultCache(clock);
        var nonce = cache.Store(Principal(), "client-a");

        clock.Advance(TimeSpan.FromSeconds(31));

        Assert.Null(cache.Consume(nonce, "client-a"));
    }

    [Fact]
    public void Store_EvictsExpiredEntries()
    {
        var clock = new MutableTimeProvider(DateTimeOffset.UtcNow);
        var cache = new LoginResultCache(clock);
        var expired = cache.Store(Principal(), "client-a");

        clock.Advance(TimeSpan.FromSeconds(31));
        cache.Store(Principal(), "client-b");

        Assert.Null(cache.Consume(expired, "client-a"));
    }

    private static ClaimsPrincipal Principal() =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.Name, "test")], "Test"));

    private sealed class MutableTimeProvider(DateTimeOffset initialTime) : TimeProvider
    {
        private DateTimeOffset _now = initialTime;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan duration) => _now += duration;
    }
}
