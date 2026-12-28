using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;
using SealForge.Web.Auth;

namespace SealForge.Tests;

/// <summary>
/// Integration tests for GET /admin/rate-limits and POST /admin/rate-limits/unlock.
/// Verifies listing, unlocking, auth enforcement, and input validation.
/// </summary>
public sealed class AdminRateLimitEndpointsTests
{
    private const string IpUnderBlock = "203.0.113.42";
    private const string UsernameUnderBlock = "locked-user";

    [Fact]
    public async Task GetRateLimits_WithBlockedEntries_ReturnsList()
    {
        using var factory = CreateFactory();
        PrePopulateBlock(factory);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.GetAsync("/admin/rate-limits");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<RateLimitsResponse>();
        Assert.NotNull(body);
        Assert.NotEmpty(body!.Entries);
        Assert.Contains(body.Entries, e => e.Key == IpUnderBlock);
        Assert.Contains(body.Entries, e => e.Key == UsernameUnderBlock);
    }

    [Fact]
    public async Task GetRateLimits_NoBlockedEntries_ReturnsEmptyList()
    {
        using var factory = CreateFactory();
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.GetAsync("/admin/rate-limits");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<RateLimitsResponse>();
        Assert.NotNull(body);
        Assert.Empty(body!.Entries);
        Assert.True(body.ApiClientEntries is null || body.ApiClientEntries.Count == 0);
    }

    [Fact]
    public async Task GetRateLimits_WithBlockedApiClient_ReturnsTrafficEntry()
    {
        using var factory = CreateFactory();
        var clientId = SeedBlockedApiClient(factory, limit: 2);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.GetAsync("/admin/rate-limits");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<RateLimitsResponse>();
        Assert.NotNull(body);
        var entry = Assert.Single(body!.ApiClientEntries!);
        Assert.Equal(clientId, entry.ClientId);
        Assert.Equal("ci-runner", entry.Name);
        Assert.Equal(2, entry.AcceptedRequests);
        Assert.Equal(2, entry.EffectiveLimit);
        Assert.True(entry.BlockedUntil > DateTimeOffset.UtcNow);
    }

    [Fact]
    public async Task PostUnlock_ValidApiClient_ClearsWindowAndPublishesAudit()
    {
        using var factory = CreateFactory();
        var clientId = SeedBlockedApiClient(factory, limit: 2);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "apiClient",
            value = clientId.ToString()
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Equal(0, await db.ApiClientRateLimitEntries.CountAsync(entry => entry.ApiClientId == clientId));
        var audit = await db.AuditEvents.SingleAsync(
            entry => entry.EventType == AuditEventTypes.ApiClientRateLimitUnlocked);
        Assert.Equal("ApiClientManagement", audit.Category);
        Assert.Equal(AuditActorTypes.AdminUser, audit.ActorType);
        Assert.Contains(clientId.ToString(), audit.SanitizedData);
    }

    [Fact]
    public async Task PostUnlock_ApiClientWithInvalidId_ReturnsBadRequest()
    {
        using var factory = CreateFactory();
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "apiClient",
            value = "not-a-guid"
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task GetRateLimits_Unauthenticated_ReturnsUnauthorized()
    {
        using var factory = CreateFactory();
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/admin/rate-limits");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task PostUnlock_ValidIp_ReturnsOkAndUnblocks()
    {
        using var factory = CreateFactory();
        PrePopulateBlock(factory);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "ip",
            value = IpUnderBlock
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        // Verify that the IP is now unblocked.
        var rateLimiter = factory.Services.GetRequiredService<IInteractiveLoginRateLimiter>();
        Assert.Equal(TimeSpan.Zero, rateLimiter.GetRemainingIpBlockTime(IpUnderBlock));
    }

    [Fact]
    public async Task PostUnlock_ValidUsername_ReturnsOkAndUnblocks()
    {
        using var factory = CreateFactory();
        PrePopulateBlock(factory);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "username",
            value = UsernameUnderBlock
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var rateLimiter = factory.Services.GetRequiredService<IInteractiveLoginRateLimiter>();
        Assert.Equal(TimeSpan.Zero, rateLimiter.GetRemainingUsernameBlockTime(UsernameUnderBlock));
    }

    [Fact]
    public async Task PostUnlock_InvalidJson_ReturnsBadRequest()
    {
        using var factory = CreateFactory();
        using var client = CreateAuthenticatedClient(factory);

        var content = new StringContent("not json", System.Text.Encoding.UTF8, "application/json");
        var response = await client.PostAsync("/admin/rate-limits/unlock", content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task PostUnlock_MissingType_ReturnsBadRequest()
    {
        using var factory = CreateFactory();
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            value = "203.0.113.42"
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task PostUnlock_MissingValue_ReturnsBadRequest()
    {
        using var factory = CreateFactory();
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "ip"
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task PostUnlock_InvalidType_ReturnsBadRequest()
    {
        using var factory = CreateFactory();
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "invalid",
            value = "203.0.113.42"
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task PostUnlock_Unauthenticated_ReturnsUnauthorized()
    {
        using var factory = CreateFactory();
        using var client = factory.CreateClient();

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "ip",
            value = "203.0.113.42"
        });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task PostUnlock_StaleMfa_ReturnsForbiddenAndKeepsBlock()
    {
        using var factory = CreateFactory();
        PrePopulateBlock(factory);
        using var client = CreateAuthenticatedClient(factory, mfaFresh: false);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "ip",
            value = IpUnderBlock
        });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var rateLimiter = factory.Services.GetRequiredService<IInteractiveLoginRateLimiter>();
        Assert.NotEqual(TimeSpan.Zero, rateLimiter.GetRemainingIpBlockTime(IpUnderBlock));
    }

    [Fact]
    public async Task PostUnlock_NonAdmin_ReturnsForbidden()
    {
        using var factory = CreateFactory(nonAdmin: true);
        using var client = CreateNonAdminClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "ip",
            value = "203.0.113.42"
        });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Theory]
    [InlineData("ip", IpUnderBlock, RateLimitKind.LoginIp)]
    [InlineData("username", UsernameUnderBlock, RateLimitKind.LoginUsername)]
    [InlineData("consume", "198.51.100.9", RateLimitKind.PasswordResetConsume)]
    [InlineData("generate", "198.51.100.10", RateLimitKind.PasswordResetGenerate)]
    public async Task PostUnlock_RemovesPersistedBlockForEveryKind(
        string type,
        string value,
        RateLimitKind expectedKind)
    {
        using var factory = CreateFactory();
        PrePopulateBlock(factory);
        var store = GetBlockStore(factory);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new { type, value });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var unlocked = Assert.Single(store.Unlocked);
        Assert.Equal(expectedKind, unlocked.Kind);
        Assert.Equal(value, unlocked.Key);
        Assert.Equal(AuditEventTypes.LoginRateLimitUnlocked, unlocked.Audit.EventType);
    }

    [Fact]
    public async Task PostUnlock_PasswordResetEntry_PublishesAuditEvent()
    {
        using var factory = CreateFactory();
        var store = GetBlockStore(factory);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "consume",
            value = "198.51.100.9"
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var unlocked = Assert.Single(store.Unlocked);
        Assert.Equal(RateLimitKind.PasswordResetConsume, unlocked.Kind);
        Assert.Equal(AuditActorTypes.AdminUser, unlocked.Audit.ActorType);
        Assert.NotNull(unlocked.Audit.Metadata);
        Assert.Equal("198.51.100.9", unlocked.Audit.Metadata!["UnlockedKey"]);
        Assert.Equal("consume", unlocked.Audit.Metadata["EntryType"]);
    }

    [Fact]
    public async Task PostUnlock_AuditFailure_ReturnsServerErrorAndKeepsTheLocalBlock()
    {
        using var factory = CreateFactory(blockStoreOverride: new ThrowingUnlockStore());
        PrePopulateBlock(factory);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "ip",
            value = IpUnderBlock
        });

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);

        // The commit failed, so local memory must not be unlocked.
        var rateLimiter = factory.Services.GetRequiredService<IInteractiveLoginRateLimiter>();
        Assert.True(rateLimiter.GetRemainingIpBlockTime(IpUnderBlock) > TimeSpan.Zero);
    }

    private static RecordingActiveRateLimitBlockStore GetBlockStore(WebApplicationFactory<Program> factory) =>
        factory.Services.GetRequiredService<RecordingActiveRateLimitBlockStore>();

    private static Guid SeedBlockedApiClient(WebApplicationFactory<Program> factory, int limit)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var client = new ApiClient("ci-runner", "sf_test", new string('x', 32));
        client.SetRequestsPerMinuteOverride(limit);
        db.ApiClients.Add(client);

        var now = DateTimeOffset.UtcNow;
        db.ApiClientRateLimitEntries.Add(new ApiClientRateLimitEntry(client.Id, now.AddSeconds(-10)));
        db.ApiClientRateLimitEntries.Add(new ApiClientRateLimitEntry(client.Id, now.AddSeconds(-9)));
        db.SaveChanges();
        return client.Id;
    }

    private static void PrePopulateBlock(WebApplicationFactory<Program> factory)
    {
        var rateLimiter = factory.Services.GetRequiredService<IInteractiveLoginRateLimiter>();
        // Block an IP (5 failures needed, default threshold)
        for (int i = 0; i < 5; i++)
            rateLimiter.IncrementIpFailure(IpUnderBlock);

        // Block a username (5 failures needed)
        for (int i = 0; i < 5; i++)
            rateLimiter.IncrementUsernameFailure(UsernameUnderBlock);
    }

    private static WebApplicationFactory<Program> CreateFactory(
        bool nonAdmin = false,
        IActiveRateLimitBlockStore? blockStoreOverride = null)
    {
        var factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("environment", "IntegrationTest");
                builder.ConfigureServices(services =>
                {
                    // Remove DataProtection persistence to avoid /var/lib/sealforge access errors.
                    services.RemoveAll<IDataProtectionProvider>();
                    foreach (var d in services
                        .Where(s => s.ServiceType.Namespace != null &&
                                    s.ServiceType.Namespace.StartsWith("Microsoft.AspNetCore.DataProtection"))
                        .ToList())
                    {
                        services.Remove(d);
                    }
                    services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());

                    // Remove all EF Core provider extensions (Npgsql) before switching to InMemory.
                    var efExtensions = services
                        .Where(d => d.ServiceType.FullName != null &&
                                    d.ServiceType.FullName.Contains("DbContextOptionsExtension"))
                        .ToList();
                    foreach (var ext in efExtensions)
                        services.Remove(ext);

                    services.RemoveAll<SealForgeDbContext>();
                    services.RemoveAll<DbContextOptions<SealForgeDbContext>>();
                    services.RemoveAll<DbContextOptions>();
                    var dbOptions = new DbContextOptionsBuilder<SealForgeDbContext>()
                        .UseInMemoryDatabase($"rate-limit-admin-{Guid.NewGuid():N}")
                        .Options;
                    services.AddScoped(_ => new SealForgeDbContext(dbOptions));

                    services.RemoveAll<IAuditService>();
                    services.AddSingleton<IAuditService>(new SpyAuditService());

                    // Ensure LoginRateLimitAuditPublisher is registered (depends on IAuditService)
                    services.RemoveAll<ILoginRateLimitAuditPublisher>();
                    services.AddScoped<ILoginRateLimitAuditPublisher, LoginRateLimitAuditPublisher>();

                    // Track persisted active-block removals instead of touching a database.
                    services.RemoveAll<IActiveRateLimitBlockStore>();
                    var blockStore = new RecordingActiveRateLimitBlockStore();
                    services.AddSingleton<IActiveRateLimitBlockStore>(blockStoreOverride ?? blockStore);
                    services.AddSingleton(blockStore);

                    var scheme = nonAdmin ? NonAdminTestAuthHandler.SchemeName : AdminTestAuthHandler.SchemeName;
                    var handlerType = nonAdmin ? typeof(NonAdminTestAuthHandler) : typeof(AdminTestAuthHandler);
                    services.AddAuthentication(scheme)
                        .AddScheme<AuthenticationSchemeOptions, AdminTestAuthHandler>(AdminTestAuthHandler.SchemeName, _ => { })
                        .AddScheme<AuthenticationSchemeOptions, NonAdminTestAuthHandler>(NonAdminTestAuthHandler.SchemeName, _ => { });

                    services.PostConfigure<AuthorizationOptions>(options =>
                    {
                        options.AddPolicy(AuthConstants.InteractiveAdminPolicy, policy =>
                        {
                            policy.AuthenticationSchemes.Clear();
                            policy.AuthenticationSchemes.Add(scheme);
                            policy.RequireAuthenticatedUser();
                            policy.RequireClaim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive);
                            policy.RequireClaim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue);
                            policy.RequireClaim(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue);
                            policy.RequireRole("InteractiveUser");
                        });
                    });
                });
            });

        // Seed setup-complete data so BootstrapRedirectMiddleware passes through.
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.AuthRealms.Add(new AuthRealm("Local Realm", AuthRealmProviderType.Local));
            db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "TRUE"));
            db.SaveChanges();
        }

        return factory;
    }

    private static HttpClient CreateAuthenticatedClient(WebApplicationFactory<Program> factory, bool mfaFresh = true)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(AdminTestAuthHandler.HeaderName, "1");
        if (!mfaFresh)
            client.DefaultRequestHeaders.Add(AdminTestAuthHandler.StaleMfaHeaderName, "1");
        var context = new DefaultHttpContext
        {
            RequestServices = factory.Services,
            User = AdminTestAuthHandler.CreatePrincipal()
        };
        var antiforgery = factory.Services.GetRequiredService<Microsoft.AspNetCore.Antiforgery.IAntiforgery>();
        var tokens = antiforgery.GetAndStoreTokens(context);
        var cookieHeader = string.Join("; ", context.Response.Headers.SetCookie
            .Select(value => (value ?? string.Empty).Split(';', 2)[0]));
        client.DefaultRequestHeaders.TryAddWithoutValidation("Cookie", cookieHeader);
        client.DefaultRequestHeaders.Add("X-SealForge-Antiforgery", tokens.RequestToken!);
        return client;
    }

    private static HttpClient CreateNonAdminClient(WebApplicationFactory<Program> factory)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add(NonAdminTestAuthHandler.HeaderName, "1");
        var context = new DefaultHttpContext
        {
            RequestServices = factory.Services,
            User = NonAdminTestAuthHandler.CreatePrincipal()
        };
        var antiforgery = factory.Services.GetRequiredService<Microsoft.AspNetCore.Antiforgery.IAntiforgery>();
        var tokens = antiforgery.GetAndStoreTokens(context);
        var cookieHeader = string.Join("; ", context.Response.Headers.SetCookie
            .Select(value => (value ?? string.Empty).Split(';', 2)[0]));
        client.DefaultRequestHeaders.TryAddWithoutValidation("Cookie", cookieHeader);
        client.DefaultRequestHeaders.Add("X-SealForge-Antiforgery", tokens.RequestToken!);
        return client;
    }

    private sealed class AdminTestAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
    {
        public const string SchemeName = "AdminRateLimitTest";
        public const string HeaderName = "X-Test-Admin-Auth";
        public const string StaleMfaHeaderName = "X-Test-Admin-Stale-Mfa";

        public AdminTestAuthHandler(
            IOptionsMonitor<AuthenticationSchemeOptions> options,
            ILoggerFactory logger,
            UrlEncoder encoder)
            : base(options, logger, encoder)
        {
        }

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.ContainsKey(HeaderName))
                return Task.FromResult(AuthenticateResult.NoResult());

            return Task.FromResult(AuthenticateResult.Success(
                new AuthenticationTicket(
                    CreatePrincipal(mfaFresh: !Request.Headers.ContainsKey(StaleMfaHeaderName)),
                    SchemeName)));
        }

        public static ClaimsPrincipal CreatePrincipal(bool mfaFresh = true)
        {
            var claims = new List<Claim>
            {
                new(ClaimTypes.NameIdentifier, "00000000-0000-0000-0000-000000000001"),
                new(AuthConstants.AdminUserIdClaim, "00000000-0000-0000-0000-000000000001"),
                new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
                new(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue),
                new(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue),
                new(ClaimTypes.Role, "InteractiveUser")
            };
            if (mfaFresh)
            {
                claims.Add(new Claim(
                    AuthConstants.MfaVerifiedAtClaim,
                    DateTimeOffset.UtcNow.ToString("O", System.Globalization.CultureInfo.InvariantCulture)));
            }

            return new ClaimsPrincipal(new ClaimsIdentity(claims, SchemeName));
        }
    }

    private sealed class NonAdminTestAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
    {
        public const string SchemeName = "NonAdminRateLimitTest";
        public const string HeaderName = "X-Test-NonAdmin-Auth";

        public NonAdminTestAuthHandler(
            IOptionsMonitor<AuthenticationSchemeOptions> options,
            ILoggerFactory logger,
            UrlEncoder encoder)
            : base(options, logger, encoder)
        {
        }

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.ContainsKey(HeaderName))
                return Task.FromResult(AuthenticateResult.NoResult());

            return Task.FromResult(AuthenticateResult.Success(
                new AuthenticationTicket(CreatePrincipal(), SchemeName)));
        }

        public static ClaimsPrincipal CreatePrincipal()
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "00000000-0000-0000-0000-000000000002"),
                new Claim(AuthConstants.AdminUserIdClaim, "00000000-0000-0000-0000-000000000002"),
                new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
                new Claim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue),
                // Intentionally missing AdminRoleClaim.
                new Claim(ClaimTypes.Role, "InteractiveUser")
            };
            return new ClaimsPrincipal(new ClaimsIdentity(claims, SchemeName));
        }
    }

    private sealed class RecordingActiveRateLimitBlockStore : IActiveRateLimitBlockStore
    {
        private readonly List<(RateLimitKind Kind, string Key, AuditRecord Audit)> _unlocked = new();
        private readonly object _sync = new();

        public IReadOnlyList<(RateLimitKind Kind, string Key, AuditRecord Audit)> Unlocked
        {
            get
            {
                lock (_sync)
                {
                    return _unlocked.ToList();
                }
            }
        }

        public Task SaveActiveAsync(
            RateLimitKind kind,
            string key,
            DateTimeOffset blockedUntil,
            int failureCount,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task UnlockAtomicAsync(
            RateLimitKind kind,
            string key,
            AuditRecord auditRecord,
            CancellationToken cancellationToken = default)
        {
            lock (_sync)
            {
                _unlocked.Add((kind, key, auditRecord));
            }

            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> GetActiveAsync(
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ActiveRateLimitBlockInfo>>(Array.Empty<ActiveRateLimitBlockInfo>());

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> RemoveExpiredAtomicAsync(
            Func<ActiveRateLimitBlockInfo, AuditRecord> auditRecordFactory,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ActiveRateLimitBlockInfo>>(Array.Empty<ActiveRateLimitBlockInfo>());
    }

    private sealed class ThrowingUnlockStore : IActiveRateLimitBlockStore
    {
        public Task SaveActiveAsync(
            RateLimitKind kind,
            string key,
            DateTimeOffset blockedUntil,
            int failureCount,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task UnlockAtomicAsync(
            RateLimitKind kind,
            string key,
            AuditRecord auditRecord,
            CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("audit unavailable");

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> GetActiveAsync(
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ActiveRateLimitBlockInfo>>(Array.Empty<ActiveRateLimitBlockInfo>());

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<ActiveRateLimitBlockInfo>> RemoveExpiredAtomicAsync(
            Func<ActiveRateLimitBlockInfo, AuditRecord> auditRecordFactory,
            CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ActiveRateLimitBlockInfo>>(Array.Empty<ActiveRateLimitBlockInfo>());
    }

    private sealed class SpyAuditService : IAuditService
    {
        private readonly List<AuditRecord> _records = new();
        public IReadOnlyList<AuditRecord> Records => _records;

        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
        {
            _records.Add(record);
            return Task.CompletedTask;
        }

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed record RateLimitsResponse(
        List<RateLimitEntry> Entries,
        List<ApiClientTrafficEntry>? ApiClientEntries = null);
    private sealed record RateLimitEntry(string Key, string Type, DateTimeOffset BlockedUntil, int FailureCount);
    private sealed record ApiClientTrafficEntry(
        Guid ClientId,
        string Name,
        DateTimeOffset BlockedUntil,
        int AcceptedRequests,
        int EffectiveLimit);

    [Fact]
    public async Task PostUnlock_PublishesAuditEvent()
    {
        using var factory = CreateFactory();
        PrePopulateBlock(factory);
        var store = GetBlockStore(factory);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "ip",
            value = IpUnderBlock
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var unlocked = Assert.Single(store.Unlocked);
        var unlockRecord = unlocked.Audit;
        Assert.Equal(AuditActorTypes.AdminUser, unlockRecord.ActorType);
        Assert.Equal(AuditOutcomes.Success, unlockRecord.Outcome);
        Assert.NotNull(unlockRecord.Metadata);
        Assert.Equal(IpUnderBlock, unlockRecord.Metadata!["UnlockedKey"]);
        Assert.Equal("ip", unlockRecord.Metadata!["EntryType"]);
    }

    [Fact]
    public async Task PostUnlock_NoAuditEventForInvalidRequest()
    {
        using var factory = CreateFactory();
        var store = GetBlockStore(factory);
        using var client = CreateAuthenticatedClient(factory);

        var response = await client.PostAsJsonAsync("/admin/rate-limits/unlock", new
        {
            type = "invalid",
            value = "203.0.113.42"
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(store.Unlocked);
    }
}
