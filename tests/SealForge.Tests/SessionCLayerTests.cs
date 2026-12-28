using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Infrastructure;
using SealForge.Web.Services;

namespace SealForge.Tests;

/// <summary>
/// Unit tests for the session C-layer: revalidating provider,
/// session authorization guard, and reconnect validation.
/// </summary>
public sealed class SessionCLayerTests
{
    // ── Provider validation logic ──────────────────────────────

    [Fact]
    public async Task ValidateAuthenticationState_AnonymousPrincipal_ReturnsFalse()
    {
        var provider = CreateProvider();
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity());
        var authState = new AuthenticationState(anonymous);

        var changed = await provider.TestValidateAsync(authState);

        Assert.False(changed);
    }

    [Fact]
    public async Task ValidateAuthenticationState_ApiKeyPrincipal_ReturnsTrue()
    {
        var provider = CreateProvider();
        var identity = new ClaimsIdentity("ApiKey");
        identity.AddClaim(new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodApiKey));
        var principal = new ClaimsPrincipal(identity);
        var authState = new AuthenticationState(principal);

        var changed = await provider.TestValidateAsync(authState);

        Assert.True(changed);
    }

    [Fact]
    public async Task ValidateAuthenticationState_MissingSidClaim_ReturnsFalse()
    {
        var provider = CreateProvider();
        var identity = new ClaimsIdentity("InteractiveCookie");
        identity.AddClaim(new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive));
        var principal = new ClaimsPrincipal(identity);
        var authState = new AuthenticationState(principal);

        var changed = await provider.TestValidateAsync(authState);

        Assert.False(changed);
        Assert.NotNull(provider.LastSessionEndReason);
    }

    [Fact]
    public async Task ValidateAuthenticationState_StoreEntryNotFound_ReturnsFalse()
    {
        var provider = CreateProvider(withStore: false);
        var identity = CreateInteractiveIdentity("sid-nonexistent");
        var principal = new ClaimsPrincipal(identity);
        var authState = new AuthenticationState(principal);

        var changed = await provider.TestValidateAsync(authState);

        Assert.False(changed);
        Assert.Equal("session-expired", provider.LastSessionEndReason);
    }

    [Fact]
    public async Task ValidateAuthenticationState_ValidSession_ReturnsTrue()
    {
        var sid = "sid-valid-provider";
        var userId = Guid.NewGuid();

        // Seed the in-memory DB with a matching user so stamp validation passes
        var db = CreateInMemoryDbContext();
        var user = new SealForge.Domain.Entities.User("test", isAdmin: true);
        typeof(SealForge.Domain.Entities.User).GetProperty("Id")!.SetValue(user, userId);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var stamp = user.SecurityStamp;

        var provider = CreateProvider(sid, userId, DateTimeOffset.UtcNow, db, withStore: true);

        var identity = CreateInteractiveIdentity(sid, userId, DateTimeOffset.UtcNow, stamp);
        var principal = new ClaimsPrincipal(identity);
        var authState = new AuthenticationState(principal);

        var changed = await provider.TestValidateAsync(authState);

        Assert.True(changed);
        Assert.Null(provider.LastSessionEndReason);
    }

    [Fact]
    public async Task ValidateAuthenticationState_RevokedSession_ReturnsFalse()
    {
        var sid = "sid-revoked-provider";
        var userId = Guid.NewGuid();

        // Seed DB + store with a valid session, then revoke it
        var db = CreateInMemoryDbContext();
        var user = new SealForge.Domain.Entities.User("test", isAdmin: true);
        typeof(SealForge.Domain.Entities.User).GetProperty("Id")!.SetValue(user, userId);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var stamp = user.SecurityStamp;

        var store = new SessionActivityStore(
            new MemoryCache(new MemoryCacheOptions()),
            TimeProvider.System,
            NullLogger<SessionActivityStore>.Instance);
        store.Register(sid, userId, DateTimeOffset.UtcNow);
        store.Revoke(sid, "test-revoke");

        var provider = CreateProviderWithStore(store, db);

        var identity = CreateInteractiveIdentity(sid, userId, DateTimeOffset.UtcNow, stamp);
        var principal = new ClaimsPrincipal(identity);
        var authState = new AuthenticationState(principal);

        var changed = await provider.TestValidateAsync(authState);

        Assert.False(changed);
        Assert.Equal("session-ended", provider.LastSessionEndReason);
    }

    [Fact]
    public async Task ValidateAuthenticationState_StampMismatch_ReturnsFalse()
    {
        var sid = "sid-stamp-mismatch";
        var userId = Guid.NewGuid();

        // Seed DB with user whose stamp doesn't match the claim
        var db = CreateInMemoryDbContext();
        var user = new SealForge.Domain.Entities.User("test", isAdmin: true);
        typeof(SealForge.Domain.Entities.User).GetProperty("Id")!.SetValue(user, userId);
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var store = new SessionActivityStore(
            new MemoryCache(new MemoryCacheOptions()),
            TimeProvider.System,
            NullLogger<SessionActivityStore>.Instance);
        store.Register(sid, userId, DateTimeOffset.UtcNow);

        var provider = CreateProviderWithStore(store, db);

        // Use a WRONG stamp in the claim
        var identity = CreateInteractiveIdentity(sid, userId, DateTimeOffset.UtcNow, "wrong-stamp-value");
        var principal = new ClaimsPrincipal(identity);
        var authState = new AuthenticationState(principal);

        var changed = await provider.TestValidateAsync(authState);

        Assert.False(changed);
        Assert.Equal("session-ended", provider.LastSessionEndReason);
    }

    // ── Guard tests ────────────────────────────────────────────

    [Fact]
    public async Task Guard_AnonymousPrincipal_ReturnsDenied()
    {
        var guard = CreateGuard();
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity());

        var result = await guard.AuthorizeAsync(
            anonymous, "Test", requireAdmin: false, requireMfaFresh: false);

        Assert.False(result.IsAuthorized);
        Assert.Contains("Not authenticated", result.FailureReason);
    }

    [Fact]
    public async Task Guard_ApiKeyPrincipal_ReturnsDenied()
    {
        var guard = CreateGuard();
        var identity = new ClaimsIdentity("ApiKey");
        identity.AddClaim(new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodApiKey));
        var principal = new ClaimsPrincipal(identity);

        var result = await guard.AuthorizeAsync(
            principal, "Test", requireAdmin: false, requireMfaFresh: false);

        Assert.False(result.IsAuthorized);
        Assert.Contains("API key", result.FailureReason);
    }

    [Fact]
    public async Task Guard_MissingSidClaim_ReturnsDenied()
    {
        var guard = CreateGuard();
        var identity = CreateInteractiveIdentity(sid: null);
        var principal = new ClaimsPrincipal(identity);

        var result = await guard.AuthorizeAsync(
            principal, "Test", requireAdmin: false, requireMfaFresh: false);

        Assert.False(result.IsAuthorized);
        Assert.Contains("Session identifier is missing", result.FailureReason);
    }

    [Fact]
    public async Task Guard_StoreEntryNotFound_ReturnsDenied()
    {
        var guard = CreateGuard(); // No store entry
        var identity = CreateInteractiveIdentity("sid-nonexistent-guard");
        var principal = new ClaimsPrincipal(identity);

        var result = await guard.AuthorizeAsync(
            principal, "Test", requireAdmin: false, requireMfaFresh: false);

        Assert.False(result.IsAuthorized);
        Assert.Contains("Session entry not found", result.FailureReason);
    }

    [Fact]
    public async Task Guard_RevokedSession_ReturnsDenied()
    {
        var sid = "sid-revoked-guard";
        var userId = Guid.NewGuid();
        var store = new SessionActivityStore(
            new MemoryCache(new MemoryCacheOptions()),
            TimeProvider.System,
            NullLogger<SessionActivityStore>.Instance);
        store.Register(sid, userId, DateTimeOffset.UtcNow);
        store.Revoke(sid, "test");

        var guard = CreateGuard(store);
        var identity = CreateInteractiveIdentity(sid, userId);
        var principal = new ClaimsPrincipal(identity);

        var result = await guard.AuthorizeAsync(
            principal, "Test", requireAdmin: false, requireMfaFresh: false);

        Assert.False(result.IsAuthorized);
        Assert.Contains("revoked", result.FailureReason);
    }

    [Fact]
    public async Task Guard_ValidSession_ReturnsAuthorized()
    {
        var sid = "sid-valid-guard";
        var userId = Guid.NewGuid();

        var db = CreateInMemoryDbContext();
        var user = new SealForge.Domain.Entities.User("test", isAdmin: true);
        typeof(SealForge.Domain.Entities.User).GetProperty("Id")!.SetValue(user, userId);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var stamp = user.SecurityStamp;

        var store = new SessionActivityStore(
            new MemoryCache(new MemoryCacheOptions()),
            TimeProvider.System,
            NullLogger<SessionActivityStore>.Instance);
        store.Register(sid, userId, DateTimeOffset.UtcNow);

        var guard = CreateGuard(store, db);
        var identity = CreateInteractiveIdentity(sid, userId, securityStamp: stamp);
        var principal = new ClaimsPrincipal(identity);

        var result = await guard.AuthorizeAsync(
            principal, "Test", requireAdmin: false, requireMfaFresh: false);

        Assert.True(result.IsAuthorized);
        Assert.Null(result.FailureReason);
    }

    // ── Reconnect validation: provider checks on first tick ────

    [Fact]
    public async Task ValidateAuthenticationState_OnReconnect_StoreMissing_FailsClosed()
    {
        var provider = CreateProvider(withStore: false);
        var identity = CreateInteractiveIdentity("sid-reconnect-test");
        var principal = new ClaimsPrincipal(identity);
        var authState = new AuthenticationState(principal);

        var changed = await provider.TestValidateAsync(authState);

        Assert.False(changed); // Fail-closed: session not revived (false = INVALID → anonymous)
    }

    // ── Helpers ────────────────────────────────────────────────

    private static ClaimsIdentity CreateInteractiveIdentity(
        string? sid = "sid-test",
        Guid? userId = null,
        DateTimeOffset? createdAt = null,
        string? securityStamp = null)
    {
        var id = userId ?? Guid.NewGuid();
        var identity = new ClaimsIdentity("InteractiveCookie");
        identity.AddClaim(new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive));
        identity.AddClaim(new Claim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue));
        identity.AddClaim(new Claim(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue));
        identity.AddClaim(new Claim(ClaimTypes.Role, "InteractiveUser"));
        identity.AddClaim(new Claim(AuthConstants.AdminUserIdClaim, id.ToString()));

        if (sid is not null)
            identity.AddClaim(new Claim(AuthConstants.SessionIdClaim, sid));

        var stamp = securityStamp ?? Guid.NewGuid().ToString("N");
        identity.AddClaim(new Claim(AuthConstants.SecurityStampClaim, stamp));

        var ts = createdAt ?? DateTimeOffset.UtcNow;
        identity.AddClaim(new Claim(AuthConstants.SessionCreatedAtClaim, ts.ToString("O")));

        return identity;
    }

    private static SealForgeRevalidatingAuthenticationStateProvider CreateProvider(
        string? sid = null,
        Guid? userId = null,
        DateTimeOffset? createdAt = null,
        SealForgeDbContext? db = null,
        bool withStore = true)
    {
        var store = new SessionActivityStore(
            new MemoryCache(new MemoryCacheOptions()),
            TimeProvider.System,
            NullLogger<SessionActivityStore>.Instance);

        if (withStore && sid is not null && userId.HasValue)
        {
            store.Register(sid, userId.Value, createdAt ?? DateTimeOffset.UtcNow);
        }

        return CreateProviderWithStore(store, db);
    }

    private static SealForgeRevalidatingAuthenticationStateProvider CreateProviderWithStore(
        ISessionActivityStore store,
        SealForgeDbContext? db = null)
    {
        var services = new ServiceCollection();
        services.AddSingleton(store);
        services.AddSingleton(db ?? CreateInMemoryDbContext());
        services.AddScoped<SecurityStampValidator>();
        var sp = services.BuildServiceProvider();
        var scopeFactory = new TestScopeFactory(sp);

        return new SealForgeRevalidatingAuthenticationStateProvider(
            scopeFactory, NullLoggerFactory.Instance);
    }

    private static SessionAuthorizationGuard CreateGuard(
        ISessionActivityStore? store = null,
        SealForgeDbContext? db = null)
    {
        var services = new ServiceCollection();
        services.AddSingleton(store ?? new SessionActivityStore(
            new MemoryCache(new MemoryCacheOptions()),
            TimeProvider.System,
            NullLogger<SessionActivityStore>.Instance));
        services.AddSingleton(db ?? CreateInMemoryDbContext());
        services.AddScoped<SecurityStampValidator>();

        // MfaReVerificationTicketStore needs IMemoryCache + TimeProvider
        var memoryCache = new MemoryCache(new MemoryCacheOptions());
        services.AddSingleton<IMemoryCache>(memoryCache);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<MfaReVerificationTicketStore>();

        services.AddSingleton<AuthenticationStateProvider>(
            new TestAuthStateProvider(new ClaimsPrincipal(new ClaimsIdentity())));

        var sp = services.BuildServiceProvider();
        var scopeFactory = new TestScopeFactory(sp);

        return new SessionAuthorizationGuard(
            scopeFactory,
            sp.GetRequiredService<MfaReVerificationTicketStore>(),
            sp.GetRequiredService<AuthenticationStateProvider>(),
            NullLogger<SessionAuthorizationGuard>.Instance);
    }

    private static SealForgeDbContext CreateInMemoryDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"SessionCLayer-{Guid.NewGuid()}")
            .Options;
        return new SealForgeDbContext(options);
    }
}

/// <summary>
/// Minimal IServiceScopeFactory that always returns the same root provider.
/// Suitable for tests where the "fresh scope" is the test container itself.
/// </summary>
internal sealed class TestScopeFactory : IServiceScopeFactory
{
    private readonly IServiceProvider _provider;

    public TestScopeFactory(IServiceProvider provider) => _provider = provider;

    public IServiceScope CreateScope() => new TestScope(_provider);
}

internal sealed class TestScope : IServiceScope
{
    public IServiceProvider ServiceProvider { get; }

    public TestScope(IServiceProvider provider) => ServiceProvider = provider;

    public void Dispose() { }
}

/// <summary>
/// Minimal AuthenticationStateProvider stub for tests.
/// </summary>
internal sealed class TestAuthStateProvider : AuthenticationStateProvider
{
    private readonly AuthenticationState _state;

    public TestAuthStateProvider(ClaimsPrincipal principal)
        => _state = new AuthenticationState(principal);

    public override Task<AuthenticationState> GetAuthenticationStateAsync()
        => Task.FromResult(_state);
}
