using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;

namespace SealForge.Tests;

public class AuditLogExportIntegrationTests : IAsyncLifetime
{
    private WebApplicationFactory<Program> _factory = null!;
    private DateTimeOffset _today;

    public Task InitializeAsync()
    {
        _today = DateTimeOffset.UtcNow.Date;
        _factory = CreateFactory();
        SeedAuditData();
        return Task.CompletedTask;
    }

    public Task DisposeAsync()
    {
        _factory?.Dispose();
        return Task.CompletedTask;
    }

    private static WebApplicationFactory<Program> CreateFactory()
    {
        return new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("environment", "IntegrationTest");
                builder.ConfigureServices(services =>
                {
                    services.RemoveAll<SealForgeDbContext>();
                    services.RemoveAll<DbContextOptions<SealForgeDbContext>>();
                    services.RemoveAll<DbContextOptions>();

                    var dbOptions = new DbContextOptionsBuilder<SealForgeDbContext>()
                        .UseSealForgeInMemoryDatabase($"audit-export-{Guid.NewGuid():N}")
                        .Options;
                    services.AddScoped<SealForgeDbContext>(_ =>
                        new SealForgeDbContext(dbOptions));

                    const string TestScheme = "TestAdmin";
                    services.AddAuthentication()
                        .AddScheme<AuthenticationSchemeOptions, TestAdminAuthHandler>(
                            TestScheme, null);

                    services.PostConfigure<AuthorizationOptions>(options =>
                    {
                        options.AddPolicy(AuthConstants.InteractiveAdminPolicy, policy =>
                        {
                            policy.AuthenticationSchemes.Add(TestScheme);
                            policy.RequireAuthenticatedUser();
                            policy.RequireClaim(AuthConstants.AuthMethodClaim,
                                AuthConstants.AuthMethodInteractive);
                            policy.RequireClaim(AuthConstants.MfaAuthenticatedClaim,
                                AuthConstants.MfaAuthenticatedValue);
                            policy.RequireClaim(AuthConstants.AdminRoleClaim,
                                AuthConstants.AdminRoleValue);
                            policy.RequireRole("InteractiveUser");
                        });
                    });

                    services.PostConfigure<AuthenticationOptions>(options =>
                    {
                        options.DefaultAuthenticateScheme = TestScheme;
                        options.DefaultChallengeScheme = TestScheme;
                    });

                    services.AddDataProtection()
                        .PersistKeysToFileSystem(new DirectoryInfo(
                            Path.Combine(Path.GetTempPath(),
                                $"sf-test-dp-{Guid.NewGuid():N}")));

                    services.RemoveAll<IArtifactTypeDetector>();
                    services.AddSingleton<IArtifactTypeDetector>(
                        new StubArtifactTypeDetector());

                    services.RemoveAll<IArtifactStorage>();
                    services.AddSingleton<IArtifactStorage>(
                        new StubArtifactStorage());
                });
            });
    }

    private void SeedAuditData()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        db.Database.EnsureCreated();

        // Seed setup-complete data so BootstrapRedirectMiddleware passes through.
        db.AuthRealms.Add(new AuthRealm("Local Realm", AuthRealmProviderType.Local));
        db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "TRUE"));

        // Use explicit DateTimeOffset construction to avoid any conversion issues
        var now = DateTimeOffset.UtcNow;
        var day3 = new DateTimeOffset(now.Year, now.Month, now.Day, 0, 0, 0, TimeSpan.Zero);
        var day2 = day3.AddDays(-1);
        var day1 = day3.AddDays(-2);

        db.AuditEvents.Add(MakeEvent("InteractiveLoginFailure", "Failure", day1, "corr-a"));
        db.AuditEvents.Add(MakeEvent("InteractiveLoginFailure", "Failure", day1, "corr-b"));
        db.AuditEvents.Add(MakeEvent("InteractiveLoginSuccess", "Success", day1, "corr-c"));

        db.AuditEvents.Add(MakeEvent("AuditExport", "Success", day2, "corr-d"));
        db.AuditEvents.Add(MakeEvent("AuditExport", "Failure", day2, "corr-e"));
        db.AuditEvents.Add(MakeEvent("JobSubmit", "Success", day2, "corr-f"));
        db.AuditEvents.Add(MakeEvent("CredentialCheck", "Failure", day2, "corr-g"));

        db.AuditEvents.Add(MakeEvent("InteractiveLoginSuccess", "Success", day3, "corr-h"));
        db.AuditEvents.Add(MakeEvent("AuditExport", "Success", day3, "corr-i"));

        db.SaveChanges();
    }

    private static AuditEvent MakeEvent(
        string eventType, string outcome, DateTimeOffset occurredAt,
        string clientCorrelationId, string actorType = "AdminUser",
        Guid? actorUserId = null, Guid? actorApiClientId = null)
    {
        var e = new AuditEvent(
            category: "Authentication",
            eventType: eventType,
            outcome: outcome,
            actorType: actorType,
            actorUserId: actorUserId ?? Guid.NewGuid(),
            actorApiClientId: actorApiClientId ?? Guid.NewGuid(),
            sourceIp: "192.168.1.100",
            jobId: Guid.NewGuid(),
            clientCorrelationId: clientCorrelationId,
            requestId: Guid.NewGuid().ToString("N"),
            data: "apiKey=secret-key-123, password=super-secret, message=ok");

        // Set OccurredAt via backing field (EF Core InMemory tracks the field, not the property)
        var backingField = typeof(AuditEvent)
            .GetField("<OccurredAt>k__BackingField",
                BindingFlags.Instance | BindingFlags.NonPublic);
        if (backingField != null)
            backingField.SetValue(e, occurredAt);
        else
            typeof(AuditEvent)
                .GetProperty(nameof(AuditEvent.OccurredAt),
                    BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!
                .SetValue(e, occurredAt);

        return e;
    }

    private HttpClient CreateAdminClient()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });
        client.DefaultRequestHeaders.Add("X-Test-Admin", "true");
        return client;
    }

    private HttpClient CreateUnauthenticatedClient()
    {
        return _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });
    }

    // ── CSV tests ─────────────────────────────────────────────

    [Fact]
    public async Task Export_WithStaleMfa_ReturnsForbidden()
    {
        var c = CreateAdminClient();
        c.DefaultRequestHeaders.Add("X-Test-Mfa-Stale", "true");

        var r = await c.GetAsync("/admin/audit/export?format=csv");

        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
    }

    [Fact]
    public async Task ExportCsv_ContentTypeAndAttachment()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=csv");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal("text/csv; charset=utf-8", r.Content.Headers.ContentType?.ToString());
        Assert.Equal("attachment", r.Content.Headers.ContentDisposition!.DispositionType);
        Assert.EndsWith(".csv", r.Content.Headers.ContentDisposition!.FileName!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ExportCsv_HeaderRow()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=csv");
        var csv = await r.Content.ReadAsStringAsync();
        Assert.StartsWith("Id,OccurredAt,Category,EventType,Outcome,ActorType,"
            + "ActorUserId,ActorApiClientId,JobId,"
            + "ClientCorrelationId,RequestId,SanitizedData", csv, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportCsv_NoSourceIp()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=csv");
        var csv = await r.Content.ReadAsStringAsync();
        Assert.DoesNotContain("SourceIp", csv, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("192.168.1.100", csv, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportCsv_NoHttpMetadataColumns()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=csv");
        var csv = await r.Content.ReadAsStringAsync();
        Assert.DoesNotContain("Endpoint", csv, StringComparison.Ordinal);
        Assert.DoesNotContain("HttpMethod", csv, StringComparison.Ordinal);
        Assert.DoesNotContain("HttpStatus", csv, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportCsv_Sanitized()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=csv");
        var csv = await r.Content.ReadAsStringAsync();
        Assert.Contains("[REDACTED]", csv, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret-key-123", csv, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportCsv_EscapesCommas()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var e = new AuditEvent(
            category: "CategoryX",
            eventType: "Type,Y",
            outcome: "Success",
            actorType: "System",
            sourceIp: "10.0.0.1",
            data: "field=value");
        var backingField2 = typeof(AuditEvent)
            .GetField("<OccurredAt>k__BackingField",
                BindingFlags.Instance | BindingFlags.NonPublic);
        if (backingField2 != null)
            backingField2.SetValue(e, _today);
        else
            typeof(AuditEvent).GetProperty(nameof(AuditEvent.OccurredAt),
                BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!
                .SetValue(e, _today);
        db.AuditEvents.Add(e);
        db.SaveChanges();

        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=csv&limit=100");
        var csv = await r.Content.ReadAsStringAsync();
        Assert.Contains("\"Type,Y\"", csv, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportCsv_NewestFirst()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=csv");
        var csv = await r.Content.ReadAsStringAsync();
        var lines = csv.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains(_today.ToString("yyyy-MM-dd"), lines[1], StringComparison.Ordinal);
    }

    // ── JSON tests ────────────────────────────────────────────

    [Fact]
    public async Task ExportJson_ContentTypeAndAttachment()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal("application/json; charset=utf-8", r.Content.Headers.ContentType?.ToString());
        Assert.Equal("attachment", r.Content.Headers.ContentDisposition!.DispositionType);
        Assert.EndsWith(".json", r.Content.Headers.ContentDisposition!.FileName!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ExportJson_ArrayFormat()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json");
        var json = await r.Content.ReadAsStringAsync();
        Assert.StartsWith("[", json.Trim(), StringComparison.Ordinal);
        Assert.EndsWith("]", json.TrimEnd(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportJson_CamelCase()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json");
        var json = await r.Content.ReadAsStringAsync();
        Assert.Contains("\"occurredAt\"", json, StringComparison.Ordinal);
        using var document = JsonDocument.Parse(json);
        var occurredAt = document.RootElement[0].GetProperty("occurredAt").GetString();
        Assert.EndsWith("+00:00", Assert.IsType<string>(occurredAt), StringComparison.Ordinal);
        Assert.Contains("\"eventType\"", json, StringComparison.Ordinal);
        Assert.Contains("\"sanitizedData\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportJson_NoSourceIp()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json");
        var json = await r.Content.ReadAsStringAsync();
        Assert.DoesNotContain("\"sourceIp\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168.1.100", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportJson_NoHttpMetadata()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json");
        var json = await r.Content.ReadAsStringAsync();
        Assert.DoesNotContain("\"endpoint\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\"httpMethod\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("\"httpStatus\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportJson_Sanitized()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json");
        var json = await r.Content.ReadAsStringAsync();
        Assert.Contains("[REDACTED]", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret-key-123", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExportJson_AllFieldsPresent()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&limit=1");
        var json = await r.Content.ReadAsStringAsync();
        foreach (var f in new[] { "id", "occurredAt", "category", "eventType",
            "outcome", "actorType", "sanitizedData" })
            Assert.Contains($"\"{f}\"", json, StringComparison.Ordinal);
    }

    // ── Date filtering ────────────────────────────────────────

    [Fact]
    public async Task Export_FilterStartDate()
    {
        var y = _today.AddDays(-1).ToString("yyyy-MM-dd");
        var c = CreateAdminClient();
        var r = await c.GetAsync($"/admin/audit/export?format=json&startDate={y}");
        var json = await r.Content.ReadAsStringAsync();
        Assert.Contains("corr-d", json, StringComparison.Ordinal);
        Assert.DoesNotContain("corr-a", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Export_FilterEndDate()
    {
        var y = _today.AddDays(-1).ToString("yyyy-MM-dd");
        var c = CreateAdminClient();
        var r = await c.GetAsync($"/admin/audit/export?format=json&endDate={y}");
        var json = await r.Content.ReadAsStringAsync();
        Assert.Contains("corr-a", json, StringComparison.Ordinal);
        Assert.DoesNotContain("corr-h", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Export_FilterDateRange()
    {
        var d = _today.AddDays(-1).ToString("yyyy-MM-dd");
        var c = CreateAdminClient();
        var r = await c.GetAsync(
            $"/admin/audit/export?format=json&startDate={d}&endDate={d}");
        var json = await r.Content.ReadAsStringAsync();
        Assert.DoesNotContain("corr-a", json, StringComparison.Ordinal);
        Assert.Contains("corr-d", json, StringComparison.Ordinal);
        Assert.DoesNotContain("corr-h", json, StringComparison.Ordinal);
    }

    // ── EventType filtering ───────────────────────────────────

    [Fact]
    public async Task Export_FilterEventType()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&eventType=AuditExport");
        var json = await r.Content.ReadAsStringAsync();
        Assert.Contains("AuditExport", json, StringComparison.Ordinal);
        Assert.DoesNotContain("InteractiveLoginFailure", json, StringComparison.Ordinal);
    }

    // ── Outcome filtering ─────────────────────────────────────

    [Fact]
    public async Task Export_FilterOutcomeSuccess()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&outcome=Success");
        var json = await r.Content.ReadAsStringAsync();
        Assert.DoesNotContain("\"outcome\": \"Failure\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Export_FilterOutcomeFailure()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&outcome=failure");
        var json = await r.Content.ReadAsStringAsync();
        Assert.DoesNotContain("\"outcome\": \"Success\"", json, StringComparison.Ordinal);
    }

    // ── Combined ──────────────────────────────────────────────

    [Fact]
    public async Task Export_CombinedFilters()
    {
        var y = _today.AddDays(-1).ToString("yyyy-MM-dd");
        var c = CreateAdminClient();
        var url = $"/admin/audit/export?format=json&startDate={y}" +
                  "&eventType=AuditExport&outcome=Success";
        var r = await c.GetAsync(url);
        var json = await r.Content.ReadAsStringAsync();
        Assert.Contains("corr-d", json, StringComparison.Ordinal);
        Assert.Contains("corr-i", json, StringComparison.Ordinal);
        Assert.DoesNotContain("corr-e", json, StringComparison.Ordinal);
    }

    // ── from/to aliases ───────────────────────────────────────

    [Fact]
    public async Task Export_FromAlias()
    {
        var y = _today.AddDays(-1).ToString("yyyy-MM-dd");
        var c = CreateAdminClient();
        var r = await c.GetAsync($"/admin/audit/export?format=json&from={y}");
        var json = await r.Content.ReadAsStringAsync();
        Assert.Contains("corr-d", json, StringComparison.Ordinal);
        Assert.DoesNotContain("corr-a", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Export_ToAlias()
    {
        var y = _today.AddDays(-1).ToString("yyyy-MM-dd");
        var c = CreateAdminClient();
        var r = await c.GetAsync($"/admin/audit/export?format=json&to={y}");
        var json = await r.Content.ReadAsStringAsync();
        Assert.Contains("corr-a", json, StringComparison.Ordinal);
        Assert.DoesNotContain("corr-h", json, StringComparison.Ordinal);
    }

    // ── Actor filtering ───────────────────────────────────────

    [Fact]
    public async Task Export_FilterActorUserName_MatchesBeforeLimit()
    {
        var (userId, _) = SeedNamedActors();
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.AuditEvents.Add(MakeEvent(
                "UserActorMatch", "Success", _today.AddDays(-2), "corr-user",
                actorType: "User", actorUserId: userId));
            db.SaveChanges();
        }

        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&limit=1&actor=Alice");
        var json = await r.Content.ReadAsStringAsync();

        Assert.Contains("corr-user", json, StringComparison.Ordinal);
        Assert.DoesNotContain("corr-a", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Export_FilterActorClientNameAndType()
    {
        var (_, clientId) = SeedNamedActors();
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.AuditEvents.Add(MakeEvent(
                "ClientActorMatch", "Success", _today.AddDays(-2), "corr-client",
                actorType: "ApiClient", actorApiClientId: clientId));
            db.SaveChanges();
        }

        var c = CreateAdminClient();

        var byName = await c.GetAsync("/admin/audit/export?format=json&limit=1&actor=Runner");
        var nameJson = await byName.Content.ReadAsStringAsync();
        Assert.Contains("corr-client", nameJson, StringComparison.Ordinal);

        var byType = await c.GetAsync("/admin/audit/export?format=json&limit=1&actor=Client");
        var typeJson = await byType.Content.ReadAsStringAsync();
        Assert.Contains("corr-client", typeJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Export_FilterActorUnknown_ReturnsEmpty()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&actor=NoSuchActor");
        var json = await r.Content.ReadAsStringAsync();

        Assert.Equal("[]", json.Trim());
    }

    private (Guid UserId, Guid ClientId) SeedNamedActors()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var user = new User("Alice Example");
        var client = new ApiClient("CI Runner", "sf_actor_seed", "actor-seed-hash");
        db.Users.Add(user);
        db.ApiClients.Add(client);
        db.SaveChanges();
        return (user.Id, client.Id);
    }

    // ── Pagination ────────────────────────────────────────────

    [Fact]
    public async Task Export_PaginationHeaders()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&limit=5&offset=2");
        Assert.Contains("X-Audit-Export-Limit", r.Headers.Select(h => h.Key));
        Assert.Contains("X-Audit-Export-Offset", r.Headers.Select(h => h.Key));
        Assert.Contains("X-Audit-Export-Returned", r.Headers.Select(h => h.Key));
    }

    [Fact]
    public async Task Export_OffsetSkips()
    {
        var c = CreateAdminClient();
        var r0 = await c.GetAsync("/admin/audit/export?format=json&limit=2&offset=0");
        var r2 = await c.GetAsync("/admin/audit/export?format=json&limit=2&offset=2");
        Assert.NotEqual(
            await r0.Content.ReadAsStringAsync(),
            await r2.Content.ReadAsStringAsync());
    }

    // ── Security headers ──────────────────────────────────────

    [Fact]
    public async Task Export_CacheControlNoStore()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=csv");
        Assert.NotNull(r.Headers.CacheControl);
        Assert.Contains("no-store", r.Headers.CacheControl!.ToString(),
            StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Export_NosniffHeader()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json");
        Assert.Contains("X-Content-Type-Options", r.Headers.Select(h => h.Key));
    }

    // ── Error cases ───────────────────────────────────────────

    [Fact]
    public async Task Export_NoFormat_BadRequest()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export");
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    [Fact]
    public async Task Export_BadFormat_BadRequest()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=xml");
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    [Fact]
    public async Task Export_BadDate_BadRequest()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&startDate=01-01-2026");
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    [Fact]
    public async Task Export_StartAfterEnd_BadRequest()
    {
        var c = CreateAdminClient();
        var t = _today.ToString("yyyy-MM-dd");
        var y = _today.AddDays(-1).ToString("yyyy-MM-dd");
        var r = await c.GetAsync(
            $"/admin/audit/export?format=json&startDate={t}&endDate={y}");
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    [Fact]
    public async Task Export_BadOutcome_BadRequest()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&outcome=Maybe");
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    [Fact]
    public async Task Export_LimitTooHigh_BadRequest()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&limit=10001");
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    [Fact]
    public async Task Export_NegativeOffset_BadRequest()
    {
        var c = CreateAdminClient();
        var r = await c.GetAsync("/admin/audit/export?format=json&offset=-1");
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    // ── Auth ──────────────────────────────────────────────────

    [Fact]
    public async Task Export_NoAuth_UnauthorizedOrRedirect()
    {
        var c = CreateUnauthenticatedClient();
        var r = await c.GetAsync("/admin/audit/export?format=json");
        Assert.True(
            r.StatusCode == HttpStatusCode.Unauthorized ||
            r.StatusCode == HttpStatusCode.Redirect,
            $"Expected 401/redirect, got {r.StatusCode}");
    }

    // ── Empty result ──────────────────────────────────────────

    [Fact]
    public async Task Export_EmptyResult()
    {
        var c = CreateAdminClient();
        var farDate = _today.AddDays(365).ToString("yyyy-MM-dd");
        var r = await c.GetAsync(
            $"/admin/audit/export?format=json&startDate={farDate}");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        var json = await r.Content.ReadAsStringAsync();
        Assert.Equal("[]", json.Trim());
    }
}

// ── Test auth handler ────────────────────────────────────────

public class TestAdminAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public TestAdminAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : base(options, logger, encoder) { }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-Test-Admin", out var h) || h != "true")
            return Task.FromResult(AuthenticateResult.NoResult());

        var staleMfa = Request.Headers.TryGetValue("X-Test-Mfa-Stale", out var stale) && stale == "true";
        var claims = new[]
        {
            new Claim(ClaimTypes.Name, "test-admin"),
            new Claim(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString()),
            new Claim(ClaimTypes.Role, "InteractiveUser"),
            new Claim(AuthConstants.AdminUserIdClaim, Guid.NewGuid().ToString()),
            new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new Claim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue),
            new Claim(AuthConstants.MfaVerifiedAtClaim,
                (staleMfa ? DateTimeOffset.UtcNow.AddMinutes(-30) : DateTimeOffset.UtcNow).ToString("O")),
            new Claim(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue),
            new Claim(AuthConstants.DisplayNameClaim, "Test Admin"),
            new Claim(AuthConstants.SessionCreatedAtClaim, DateTimeOffset.UtcNow.ToString("O")),
            new Claim(AuthConstants.LastActivityAtClaim, DateTimeOffset.UtcNow.ToString("O")),
            new Claim(AuthConstants.SecurityStampClaim, Guid.NewGuid().ToString()),
        };

        var identity = new ClaimsIdentity(claims, "TestAdmin");
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), "TestAdmin");
        return Task.FromResult(AuthenticateResult.Success(ticket));
    }
}

// ── Stubs ────────────────────────────────────────────────────

public sealed class StubArtifactTypeDetector : IArtifactTypeDetector
{
    public Task<ArtifactTypeDetectionResult> DetectAsync(
        string fileName, Stream contentStream,
        CancellationToken cancellationToken = default)
        => Task.FromResult(ArtifactTypeDetectionResult.Success(ArtifactType.Exe));
}

public sealed class StubArtifactStorage : IArtifactStorage
{
    public Task<string> StoreAsync(string sourcePath, string category,
        CancellationToken ct = default) => Task.FromResult(Guid.NewGuid().ToString());
    public Task<string> StoreInputAsync(Stream stream, string fileName,
        CancellationToken ct = default) => Task.FromResult(Guid.NewGuid().ToString());
    public Task<string> PrepareForProcessingAsync(string artifactReference,
        CancellationToken ct = default) => Task.FromResult(artifactReference);
    public Task<Stream> RetrieveAsync(string artifactReference,
        CancellationToken ct = default) => throw new NotImplementedException();
    public Task DeleteAsync(string artifactReference,
        CancellationToken ct = default) => Task.CompletedTask;
    public Task DeleteInputAsync(string inputPath,
        CancellationToken ct = default) => Task.CompletedTask;
    public Task<long> GetAvailableFreeSpaceAsync(
        CancellationToken ct = default) => Task.FromResult(long.MaxValue);
}
