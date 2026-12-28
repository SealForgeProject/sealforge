using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Auth;

namespace SealForge.Tests;

/// <summary>
/// Integration tests for the dual-mode /health endpoint.
/// Public (no key) → minimal {"status":"Healthy"}.
/// With health:read API key → detailed component breakdown.
/// With non-health API key → minimal (graceful fallback, never 401/403).
/// </summary>
public class HealthEndpointIntegrationTests
{
    // ── Public /health tests ───────────────────────────────────

    [Fact]
    public async Task PublicGetAllHealthy_Returns200AndHealthyStatus()
    {
        using var factory = CreateFactory(allHealthy: true);
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/health");
        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", json["status"]!.ToString());
        // Public endpoint must NOT expose components/duration
        Assert.Null(json["components"]);
        Assert.Null(json["duration"]);
    }

    [Fact]
    public async Task PublicGetAllHealthy_JsonHasStatusAndCheckedAt()
    {
        using var factory = CreateFactory(allHealthy: true);
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/health");
        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;

        // Only "status" and "checkedAt" fields — no component details
        Assert.Equal(2, json.AsObject().Count);
        Assert.NotNull(json["status"]);
        Assert.NotNull(json["checkedAt"]);
    }

    [Fact]
    public async Task PublicResponseContentType_IsJson()
    {
        using var factory = CreateFactory(allHealthy: true);
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/health");
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task PublicSingleDegraded_Returns200AndWarning()
    {
        using var factory = CreateFactory(componentStatuses: new Dictionary<string, HealthStatus>
        {
            ["postgres"] = HealthStatus.Degraded,
        });
        using var client = factory.CreateClient();
        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;
        Assert.Equal("Warning", json["status"]!.ToString());
        Assert.DoesNotContain("Degraded", body);
    }

    [Fact]
    public async Task PublicTokenNotConfigured_DoesNotLowerAggregateStatus()
    {
        var (factory, healthKey, _) = CreateFactoryWithApiKeys(
            componentStatuses: new Dictionary<string, HealthStatus>
            {
                ["token-health"] = HealthStatus.Healthy
            },
            componentData: new Dictionary<string, Dictionary<string, object>>
            {
                ["token-health"] = new() { ["tokenRegistered"] = false }
            });
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", healthKey);

        var response = await client.GetAsync("/health");
        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;
        var tokenHealth = json["components"]!.AsArray()
            .Single(component => component!["name"]!.GetValue<string>() == "token-health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", json["status"]!.ToString());
        Assert.Equal("NotConfigured", tokenHealth!["status"]!.ToString());
    }

    [Fact]
    public async Task HealthDetailedMode_MapsDegradedAggregateAndComponentToWarning()
    {
        var (factory, healthKey, _) = CreateFactoryWithApiKeys(
            componentStatuses: new Dictionary<string, HealthStatus>
            {
                ["postgres"] = HealthStatus.Degraded
            });
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", healthKey);

        var response = await client.GetAsync("/health");
        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;
        var postgres = json["components"]!.AsArray()
            .Single(component => component!["name"]!.GetValue<string>() == "postgres");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Warning", json["status"]!.ToString());
        Assert.Equal("Warning", postgres!["status"]!.ToString());
    }

    [Fact]
    public async Task PublicSingleUnhealthy_Returns503()
    {
        using var factory = CreateFactory(componentStatuses: new Dictionary<string, HealthStatus>
        {
            ["postgres"] = HealthStatus.Unhealthy,
        });
        using var client = factory.CreateClient();
        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;
        Assert.Equal("Unhealthy", json["status"]!.ToString());
    }

    [Fact]
    public async Task PublicWorkerUnhealthy_Returns503()
    {
        using var factory = CreateFactory(componentStatuses: new Dictionary<string, HealthStatus>
        {
            ["worker"] = HealthStatus.Unhealthy,
        });
        using var client = factory.CreateClient();
        var response = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    [Fact]
    public async Task PublicDiskSpaceUnhealthy_Returns503()
    {
        using var factory = CreateFactory(componentStatuses: new Dictionary<string, HealthStatus>
        {
            ["disk-space"] = HealthStatus.Unhealthy,
        });
        using var client = factory.CreateClient();
        var response = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    [Fact]
    public async Task PublicAllUnhealthy_Returns503()
    {
        using var factory = CreateFactory(componentStatuses: new Dictionary<string, HealthStatus>
        {
            ["postgres"] = HealthStatus.Unhealthy,
            ["worker"] = HealthStatus.Unhealthy,
            ["disk-space"] = HealthStatus.Unhealthy,
        });
        using var client = factory.CreateClient();
        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;
        Assert.Equal("Unhealthy", json["status"]!.ToString());
    }

    [Fact]
    public async Task PublicMixedDegradedAndUnhealthy_Returns503()
    {
        using var factory = CreateFactory(componentStatuses: new Dictionary<string, HealthStatus>
        {
            ["postgres"] = HealthStatus.Degraded,
            ["disk-space"] = HealthStatus.Unhealthy,
        });
        using var client = factory.CreateClient();
        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;
        Assert.Equal("Unhealthy", json["status"]!.ToString());
    }

    // ── Dual-mode /health tests with API key ───────────────────

    [Fact]
    public async Task HealthWithHealthReadKey_ReturnsDetailedJson()
    {
        var (factory, healthKey, _) = CreateFactoryWithApiKeys(allHealthy: true);
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", healthKey);

        var response = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;

        // Detailed fields present
        Assert.NotNull(json["status"]);
        Assert.NotNull(json["duration"]);
        Assert.NotNull(json["components"]);

        // Components array populated
        var components = json["components"]!.AsArray();
        Assert.NotEmpty(components);
        foreach (var component in components)
        {
            Assert.NotNull(component!["name"]);
            Assert.NotNull(component!["status"]);
            Assert.NotNull(component!["description"]);
            Assert.True(component!["duration"]!.GetValue<double>() >= 0);
        }
    }

    [Fact]
    public async Task HealthWithSubmitKey_ReturnsMinimalJson()
    {
        var (factory, _, submitKey) = CreateFactoryWithApiKeys(allHealthy: true);
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", submitKey);

        var response = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;

        // Must fall back to minimal response — no components
        Assert.NotNull(json["status"]);
        Assert.Null(json["components"]);
        Assert.Null(json["duration"]);
    }

    [Fact]
    public async Task HealthWithInvalidKey_ReturnsMinimalJson()
    {
        using var factory = CreateFactory(allHealthy: true);
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", "sf_invalidkey00000000000000");

        var response = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;

        // Invalid key → graceful fallback, never 401/403
        Assert.NotNull(json["status"]);
        Assert.Null(json["components"]);
    }

    [Fact]
    public async Task HealthWithMalformedAuthHeader_ReturnsMinimalJson()
    {
        using var factory = CreateFactory(allHealthy: true);
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", "dummy");

        var response = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        var json = JsonNode.Parse(body)!;
        Assert.NotNull(json["status"]);
        Assert.Null(json["components"]);
    }

    [Fact]
    public async Task HealthDetailedMode_HasCacheControlNoStore()
    {
        var (factory, healthKey, _) = CreateFactoryWithApiKeys(allHealthy: true);
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", healthKey);

        var response = await client.GetAsync("/health");
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
    }

    // ── Rate limiting test ─────────────────────────────────────

    [Fact]
    public async Task HealthDetailedMode_RateLimitExceeded_Returns429()
    {
        // Factory with a tight rate limit: 2 requests per 60s
        var (factory, healthKey, _) = CreateFactoryWithApiKeys(
            allHealthy: true, maxRequests: 2);
        await factory.Services.GetRequiredService<IRuntimeConfigurationService>()
            .RefreshAsync();
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", healthKey);

        // Exhaust the bucket: first two should succeed (detailed or minimal depending on double-check)
        // The third should be rate-limited.
        HttpStatusCode? lastStatus = null;
        for (int i = 0; i < 5; i++)
        {
            var response = await client.GetAsync("/health");
            lastStatus = response.StatusCode;
            if (lastStatus == HttpStatusCode.TooManyRequests)
                break;
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, lastStatus);
    }

    // ── Factory helpers ────────────────────────────────────────

    private static WebApplicationFactory<Program> CreateFactory(
        bool allHealthy = false,
        Dictionary<string, HealthStatus>? componentStatuses = null)
    {
        componentStatuses ??= new Dictionary<string, HealthStatus>();

        var factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("environment", "IntegrationTest");

                var tempDpPath = Path.Combine(Path.GetTempPath(), "sf-health-dp-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(tempDpPath);
                builder.UseSetting("HealthChecks:DataProtectionKeysPath", tempDpPath);

                builder.ConfigureServices(services =>
                {
                    // ── Use InMemory database so tests don't need PostgreSQL ──
                    services.RemoveAll<SealForgeDbContext>();
                    var dbOptions = new DbContextOptionsBuilder<SealForgeDbContext>()
                        .UseSealForgeInMemoryDatabase($"health-test-{Guid.NewGuid():N}")
                        .Options;
                    services.AddScoped(_ => new SealForgeDbContext(dbOptions));

                    // ── Stub audit service ────────────────────────
                    services.RemoveAll<IAuditService>();
                    services.AddSingleton<IAuditService, StubAuditService>();

                    // ── Replace health checks with stubs ──────────
                    services.RemoveAll<IHealthCheck>();
                    services.PostConfigure<HealthCheckServiceOptions>(options =>
                    {
                        options.Registrations.Clear();
                        foreach (var name in new[] { "postgres", "worker", "disk-space", "token-health" })
                        {
                            var status = allHealthy
                                ? HealthStatus.Healthy
                                : componentStatuses.GetValueOrDefault(name, HealthStatus.Healthy);
                            var description = allHealthy
                                ? $"{name} OK"
                                : $"Simulated {status} for {name}";

                            options.Registrations.Add(new HealthCheckRegistration(
                                name,
                                sp => new StubHealthCheck(name, status, description),
                                failureStatus: null,
                                tags: null));
                        }
                    });

                    // ── Test auth for authenticated endpoint ──────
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

    private static (WebApplicationFactory<Program> Factory, string HealthKey, string SubmitKey)
        CreateFactoryWithApiKeys(
            bool allHealthy = false,
            Dictionary<string, HealthStatus>? componentStatuses = null,
            int maxRequests = 100,
            Dictionary<string, Dictionary<string, object>>? componentData = null)
    {
        componentStatuses ??= new Dictionary<string, HealthStatus>();

        // Generate API keys before building the factory
        var healthKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var healthPrefix = healthKey[..10];
        var submitKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var submitPrefix = submitKey[..10];

        var hasher = new ApiKeyHasher();
        var healthHash = hasher.Hash(healthKey);
        var submitHash = hasher.Hash(submitKey);

        var factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("environment", "IntegrationTest");

                var tempDpPath = Path.Combine(Path.GetTempPath(), "sf-health-dp-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(tempDpPath);
                builder.UseSetting("HealthChecks:DataProtectionKeysPath", tempDpPath);

                builder.ConfigureServices(services =>
                {
                    // ── Use InMemory database ──
                    services.RemoveAll<SealForgeDbContext>();
                    var dbOptions = new DbContextOptionsBuilder<SealForgeDbContext>()
                        .UseSealForgeInMemoryDatabase($"health-test-{Guid.NewGuid():N}")
                        .Options;
                    services.AddScoped(_ => new SealForgeDbContext(dbOptions));

                    // ── Stub audit service ──
                    services.RemoveAll<IAuditService>();
                    services.AddSingleton<IAuditService, StubAuditService>();

                    // ── Fixed-limit limiter for /health 429 contract tests ──
                    services.RemoveAll<IApiClientRateLimiter>();
                    services.AddSingleton<IApiClientRateLimiter>(
                        new FixedLimitRateLimiter(maxRequests));

                    // ── Replace health checks with stubs ──
                    services.RemoveAll<IHealthCheck>();
                    services.PostConfigure<HealthCheckServiceOptions>(options =>
                    {
                        options.Registrations.Clear();
                        foreach (var name in new[] { "postgres", "worker", "disk-space", "token-health" })
                        {
                            var status = allHealthy
                                ? HealthStatus.Healthy
                                : componentStatuses.GetValueOrDefault(name, HealthStatus.Healthy);
                            var description = allHealthy
                                ? $"{name} OK"
                                : $"Simulated {status} for {name}";

                            options.Registrations.Add(new HealthCheckRegistration(
                                name,
                                sp => new StubHealthCheck(
                                    name,
                                    status,
                                    description,
                                    componentData?.GetValueOrDefault(name)),
                                failureStatus: null,
                                tags: null));
                        }
                    });
                });
            });

        // Seed API clients and setup-complete data
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.AuthRealms.Add(new AuthRealm("Local Realm", AuthRealmProviderType.Local));
            db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "TRUE"));
            db.RuntimeConfigurations.Add(new RuntimeConfiguration(
                RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey,
                maxRequests.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "Test rate limit",
                isRuntimeModifiable: true));
            db.ApiClients.Add(new ApiClient(
                "health-reader", healthPrefix, healthHash,
                ApiScope.HealthRead.GetName()));
            db.ApiClients.Add(new ApiClient(
                "submit-client", submitPrefix, submitHash,
                $"{ApiScope.Submit.GetName()};{ApiScope.Status.GetName()};{ApiScope.Download.GetName()}"));
            db.SaveChanges();
        }

        return (factory, healthKey, submitKey);
    }

    // ── Stub implementations ──────────────────────────────────────

    private sealed class StubHealthCheck : IHealthCheck
    {
        private readonly HealthStatus _status;
        private readonly string _description;
        private readonly Dictionary<string, object>? _data;

        public StubHealthCheck(
            string name,
            HealthStatus status,
            string description,
            Dictionary<string, object>? data = null)
        {
            _status = status;
            _description = description;
            _data = data;
        }

        public Task<HealthCheckResult> CheckHealthAsync(
            HealthCheckContext context,
            CancellationToken cancellationToken = default)
        {
            return Task.FromResult(new HealthCheckResult(
                _status,
                _description,
                data: _data ?? new Dictionary<string, object>
                {
                    ["stub"] = true
                }));
        }
    }

    private sealed class FixedLimitRateLimiter(int maxRequests) : IApiClientRateLimiter
    {
        private int _accepted;

        public ValueTask<ApiClientRateLimitDecision> AcquireAsync(
            Guid clientId,
            int requestedMaxRequests,
            TimeSpan window,
            CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Interlocked.Increment(ref _accepted) <= maxRequests
                ? ApiClientRateLimitDecision.Allowed
                : new ApiClientRateLimitDecision(false, TimeSpan.FromSeconds(1)));
    }

    private sealed class StubAuditService : IAuditService
    {
        public Task RecordAuditAsync(AuditRecord record, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAccessAsync(AccessRecord record, CancellationToken ct = default) => Task.CompletedTask;
    }
}
