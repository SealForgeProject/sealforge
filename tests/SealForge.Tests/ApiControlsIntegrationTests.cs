using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Infrastructure.Storage;
using SealForge.Web.Auth;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

public sealed class ApiControlsIntegrationTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container = PostgreSqlFixture.CreateContainer();
    private WebApplicationFactory<Program> _factory = null!;
    private string _tempDir = null!;
    private string _tokenId = "";
    private TokenCertificate _certificate = null!;

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        var connectionString = _container.GetConnectionString();
        _tempDir = Path.Combine(Path.GetTempPath(), "sf-api-controls-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        var storage = new LocalArtifactStorage(_tempDir);

        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseSetting("environment", "IntegrationTest");
            builder.UseSetting("SEALFORGE_UPDATE_CHECK", "off");
            builder.ConfigureServices(services =>
            {
                foreach (var type in new[]
                         {
                             typeof(SealForgeDbContext),
                             typeof(DbContextOptions<SealForgeDbContext>),
                             typeof(DbContextOptions)
                         })
                {
                    var descriptor = services.SingleOrDefault(d => d.ServiceType == type);
                    if (descriptor is not null)
                        services.Remove(descriptor);
                }
                services.AddScoped(_ => new SealForgeDbContext(
                    new DbContextOptionsBuilder<SealForgeDbContext>().UseNpgsql(connectionString).Options));

                var storageDescriptor = services.SingleOrDefault(d => d.ServiceType == typeof(IArtifactStorage));
                if (storageDescriptor is not null)
                    services.Remove(storageDescriptor);
                services.AddSingleton<IArtifactStorage>(storage);

                var detectorDescriptor = services.SingleOrDefault(d => d.ServiceType == typeof(IArtifactTypeDetector));
                if (detectorDescriptor is not null)
                    services.Remove(detectorDescriptor);
                services.AddSingleton<IArtifactTypeDetector>(new TestArtifactTypeDetector());

                foreach (var hosted in services
                             .Where(d => d.ServiceType == typeof(IHostedService))
                             .ToList())
                {
                    services.Remove(hosted);
                }
            });
        });

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        await db.Database.MigrateAsync();
        var token = SigningTestInventory.Token();
        _certificate = SigningTestInventory.Certificate(token, "API controls certificate");
        db.RegisteredTokens.Add(token);
        db.TokenCertificates.Add(_certificate);
        await db.SaveChangesAsync();
        _tokenId = token.Id.ToString();
        await scope.ServiceProvider.GetRequiredService<IRuntimeConfigurationService>().RefreshAsync();
    }

    public async Task DisposeAsync()
    {
        if (_factory is not null)
            _factory.Dispose();
        await _container.DisposeAsync();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [Fact]
    public async Task ApiTraffic_SystemAndClientOverrideLimits_Return429WithRetryAfterAndAudit()
    {
        var runtime = _factory.Services.GetRequiredService<IRuntimeConfigurationService>();
        var (clientId, key, _) = await CreateAuthorizedClientAsync("traffic-default");
        try
        {
            await runtime.SetValueAsync(RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "2");
            using var http = CreateClient(key);
            for (var i = 0; i < 2; i++)
                Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/api/v1/signing-permissions")).StatusCode);

            var limited = await http.GetAsync("/api/v1/signing-permissions");
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            var retryAfter = int.Parse(Assert.Single(limited.Headers.GetValues("Retry-After")));
            Assert.InRange(retryAfter, 1, 60);
            using var json = JsonDocument.Parse(await limited.Content.ReadAsStringAsync());
            Assert.Equal("API_RATE_LIMITED", json.RootElement.GetProperty("errorCode").GetString());

            using (var scope = _factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
                Assert.Contains(await db.AccessEvents.AsNoTracking().ToListAsync(), record =>
                    record.EventType == AuditEventTypes.ApiAuthentication &&
                    record.Outcome == AuditOutcomes.RateLimited &&
                    record.HttpStatus == 429 &&
                    record.ActorApiClientId == clientId);
            }

            var (overrideClientId, overrideKey, _) = await CreateAuthorizedClientAsync("traffic-override");
            using (var scope = _factory.Services.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
                var client = await db.ApiClients.SingleAsync(item => item.Id == overrideClientId);
                client.SetRequestsPerMinuteOverride(3);
                await db.SaveChangesAsync();
            }
            using var overrideHttp = CreateClient(overrideKey);
            for (var i = 0; i < 3; i++)
                Assert.Equal(HttpStatusCode.OK, (await overrideHttp.GetAsync("/api/v1/signing-permissions")).StatusCode);
            Assert.Equal(HttpStatusCode.TooManyRequests, (await overrideHttp.GetAsync("/api/v1/signing-permissions")).StatusCode);

            var (_, invalidKey, _) = await CreateAuthorizedClientAsync("traffic-invalid");
            using var invalidHttp = CreateClient(invalidKey + "x");
            Assert.Equal(HttpStatusCode.Unauthorized, (await invalidHttp.GetAsync("/api/v1/signing-permissions")).StatusCode);
        }
        finally
        {
            await runtime.SetValueAsync(RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "100");
        }
    }

    [Fact]
    public async Task ApiTraffic_CounterIsSharedAcrossLimiterInstances()
    {
        Guid clientId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var client = new ApiClient($"shared-{Guid.NewGuid():N}", "sf_test", new string('x', 32));
            db.ApiClients.Add(client);
            await db.SaveChangesAsync();
            clientId = client.Id;
        }
        var scopeFactory = _factory.Services.GetRequiredService<IServiceScopeFactory>();
        var first = new PostgresApiClientRateLimiter(scopeFactory, TimeProvider.System);
        var second = new PostgresApiClientRateLimiter(scopeFactory, TimeProvider.System);
        var window = TimeSpan.FromSeconds(60);

        Assert.True((await first.AcquireAsync(clientId, 2, window)).IsAllowed);
        Assert.True((await first.AcquireAsync(clientId, 2, window)).IsAllowed);

        var rejected = await second.AcquireAsync(clientId, 2, window);
        Assert.False(rejected.IsAllowed);
        Assert.InRange(rejected.RetryAfter, TimeSpan.FromSeconds(1), window);
    }

    [Fact]
    public async Task ApiTraffic_BlockedWindowIsListedAndUnlockedByAdmin()
    {
        var scopeFactory = _factory.Services.GetRequiredService<IServiceScopeFactory>();
        Guid clientId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var client = new ApiClient($"admin-listed-{Guid.NewGuid():N}", "sf_test", new string('x', 32));
            client.SetRequestsPerMinuteOverride(2);
            db.ApiClients.Add(client);
            await db.SaveChangesAsync();
            clientId = client.Id;
        }

        var limiter = new PostgresApiClientRateLimiter(
            scopeFactory,
            TimeProvider.System,
            _factory.Services.GetRequiredService<IRuntimeConfigurationService>());
        var admin = _factory.Services.GetRequiredService<IApiClientRateLimitAdministration>();
        var window = TimeSpan.FromSeconds(60);

        Assert.True((await limiter.AcquireAsync(clientId, 2, window)).IsAllowed);
        Assert.True((await limiter.AcquireAsync(clientId, 2, window)).IsAllowed);
        Assert.False((await limiter.AcquireAsync(clientId, 2, window)).IsAllowed);

        var blocked = Assert.Single(
            await admin.GetBlockedEntriesAsync(),
            entry => entry.ApiClientId == clientId);
        Assert.Equal(2, blocked.AcceptedRequests);
        Assert.Equal(2, blocked.EffectiveLimit);
        Assert.True(blocked.BlockedUntil > DateTimeOffset.UtcNow);

        await admin.UnlockAsync(clientId, new AuditRecord(
            "ApiClientManagement",
            AuditEventTypes.ApiClientRateLimitUnlocked,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: Guid.NewGuid(),
            Metadata: new Dictionary<string, object?> { ["ApiClientId"] = clientId.ToString() }));

        Assert.DoesNotContain(await admin.GetBlockedEntriesAsync(), entry => entry.ApiClientId == clientId);
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            Assert.Equal(0, await db.RateLimitEntries.CountAsync(entry => entry.ApiClientId == clientId));
            Assert.True(await db.AuditEvents.AnyAsync(
                entry => entry.EventType == AuditEventTypes.ApiClientRateLimitUnlocked));
        }

        Assert.True((await limiter.AcquireAsync(clientId, 2, window)).IsAllowed);
    }

    [Fact]
    public async Task Idempotency_ReplaysSameRequestAndRejectsDifferentRequest()
    {
        var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("idem-replay");
        using var http = CreateClient(key);
        var idempotencyKey = $"\"{Guid.NewGuid():D}\"";
        var firstBytes = new byte[] { 0x4D, 0x5A, 0x01, 0x02 };
        var beforeFiles = Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length;

        using var firstForm = CreateForm(assignmentId, firstBytes, "first.exe", "corr-first");
        using var firstRequest = NewJobRequest(firstForm, idempotencyKey);
        using var firstResponse = await http.SendAsync(firstRequest);
        Assert.Equal(HttpStatusCode.Created, firstResponse.StatusCode);
        Assert.False(firstResponse.Headers.Contains("Idempotency-Replayed"));
        var first = await firstResponse.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.NotNull(first);
        Assert.Equal("corr-first", first!.ClientCorrelationId);
        Assert.Equal("Queued", first.Status);
        var afterFirstFiles = Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length;
        Assert.True(afterFirstFiles > beforeFiles);

        using var replayForm = CreateForm(assignmentId, firstBytes, "first.exe", "corr-changed");
        using var replayRequest = NewJobRequest(replayForm, idempotencyKey);
        using var replayResponse = await http.SendAsync(replayRequest);
        Assert.Equal(HttpStatusCode.OK, replayResponse.StatusCode);
        Assert.True(replayResponse.Headers.TryGetValues("Idempotency-Replayed", out var replayValues));
        Assert.Equal("true", Assert.Single(replayValues));
        Assert.EndsWith($"/api/v1/jobs/{first.JobId}", replayResponse.Headers.Location!.ToString());
        var replayed = await replayResponse.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.Equal(first.JobId, replayed!.JobId);
        Assert.Equal("corr-first", replayed.ClientCorrelationId);
        Assert.Equal("Queued", replayed.Status);
        Assert.Equal(afterFirstFiles, Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length);

        using var conflictForm = CreateForm(assignmentId, new byte[] { 0x4D, 0x5A, 0x01, 0x03 }, "first.exe", "corr-conflict");
        using var conflictRequest = NewJobRequest(conflictForm, idempotencyKey);
        using var conflictResponse = await http.SendAsync(conflictRequest);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, conflictResponse.StatusCode);
        using var conflictJson = JsonDocument.Parse(await conflictResponse.Content.ReadAsStringAsync());
        Assert.Equal("IDEMPOTENCY_KEY_REUSED", conflictJson.RootElement.GetProperty("errorCode").GetString());
        Assert.Equal(afterFirstFiles, Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var job = await db.SigningJobs.AsNoTracking()
                .SingleAsync(item => item.IdempotencyKey == Guid.Parse(idempotencyKey.Trim('"')));
            Assert.Equal(clientId, job.ApiClientId);
            Assert.Equal(first.JobId, job.Id);
            Assert.Equal(clientId, job.ApiClientId);
            Assert.Equal(64, job.IdempotencyRequestDigest!.Length);
            Assert.Single(await db.SigningJobs.AsNoTracking()
                .Where(item => item.ApiClientId == clientId).ToListAsync());
            var queued = Assert.Single(await db.JobEvents.AsNoTracking()
                .Where(item => item.SigningJobId == job.Id).ToListAsync());
            Assert.Equal("Enqueued", queued.EventType);
            var storage = _factory.Services.GetRequiredService<IArtifactStorage>();
            await using var input = await storage.RetrieveAsync(job.InputArtifactReference!);
            using var reader = new MemoryStream();
            await input.CopyToAsync(reader);
            Assert.Equal(firstBytes, reader.ToArray());
        }
    }

    [Fact]
    public async Task Idempotency_InvalidHeadersAndMultipleArtifacts_Return400WithoutConsumingKey()
    {
        var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("idem-invalid");
        using var http = CreateClient(key);
        var validKey = $"\"{Guid.NewGuid():D}\"";
        var invalidHeaders = new[]
        {
            Guid.NewGuid().ToString("D"),
            $"\"{Guid.NewGuid():D}\"".ToUpperInvariant(),
            "\"not-a-uuid\"",
            "\"\"",
            "\"00000000-0000-0000-0000-000000000000\"",
            validKey + "," + validKey,
            " "
        };

        foreach (var header in invalidHeaders)
        {
            using var form = CreateForm(assignmentId, [0x4D, 0x5A]);
            using var request = NewJobRequest(form, header);
            using var response = await http.SendAsync(request);
            Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"Header '{header}' -> {(int)response.StatusCode}");
        }

        using var duplicateArtifactForm = CreateForm(assignmentId, [0x4D, 0x5A], "one.exe");
        duplicateArtifactForm.Add(new ByteArrayContent([0x4D, 0x5A]), "artifact", "two.exe");
        using var duplicateRequest = NewJobRequest(duplicateArtifactForm, validKey);
        using var duplicateResponse = await http.SendAsync(duplicateRequest);
        Assert.Equal(HttpStatusCode.BadRequest, duplicateResponse.StatusCode);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            Assert.Empty(await db.SigningJobs.AsNoTracking().Where(job => job.ApiClientId == clientId).ToListAsync());
        }

        using var validForm = CreateForm(assignmentId, [0x4D, 0x5A], "valid.exe");
        using var validRequest = NewJobRequest(validForm, validKey);
        using var validResponse = await http.SendAsync(validRequest);
        Assert.Equal(HttpStatusCode.Created, validResponse.StatusCode);
    }

    [Fact]
    public async Task Idempotency_ConcurrentSubmissions_CreateOneJobAndReplayTheOther()
    {
        var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("idem-concurrent");
        var idempotencyKey = $"\"{Guid.NewGuid():D}\"";
        using var http = CreateClient(key);

        async Task<HttpResponseMessage> SubmitAsync()
        {
            using var form = CreateForm(assignmentId, [0x4D, 0x5A, 0x10, 0x20], "race.exe", "race");
            using var request = NewJobRequest(form, idempotencyKey);
            return await http.SendAsync(request);
        }

        var responses = await Task.WhenAll(SubmitAsync(), SubmitAsync());
        try
        {
            Assert.Equal(
                new[] { HttpStatusCode.OK, HttpStatusCode.Created },
                responses.Select(response => response.StatusCode).OrderBy(code => (int)code).ToArray());
            var bodies = await Task.WhenAll(responses.Select(r => r.Content.ReadFromJsonAsync<SigningJobStatusResponse>()));
            Assert.Single(bodies.Select(body => body!.JobId).Distinct());
            Assert.Single(responses, response => response.Headers.TryGetValues("Idempotency-Replayed", out _));

            using var scope = _factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            Assert.Single(await db.SigningJobs.AsNoTracking()
                .Where(job => job.ApiClientId == clientId).ToListAsync());
        }
        finally
        {
            foreach (var response in responses)
                response.Dispose();
        }
    }

    [Fact]
    public async Task Idempotency_PendingApprovalReplayRemainsImmutableAfterCancellation()
    {
        var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("idem-approval", requireApproval: true);
        using var http = CreateClient(key);
        var idempotencyKey = $"\"{Guid.NewGuid():D}\"";

        using var firstForm = CreateForm(assignmentId, [0x4D, 0x5A], "approval.exe");
        using var firstRequest = NewJobRequest(firstForm, idempotencyKey);
        using var firstResponse = await http.SendAsync(firstRequest);
        Assert.Equal(HttpStatusCode.Created, firstResponse.StatusCode);
        var first = await firstResponse.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.Equal("PendingApproval", first!.Status);

        using var cancelResponse = await http.PostAsync($"/api/v1/jobs/{first.JobId}/cancel", null);
        Assert.Equal(HttpStatusCode.OK, cancelResponse.StatusCode);

        using var replayForm = CreateForm(assignmentId, [0x4D, 0x5A], "approval.exe");
        using var replayRequest = NewJobRequest(replayForm, idempotencyKey);
        using var replayResponse = await http.SendAsync(replayRequest);
        Assert.Equal(HttpStatusCode.OK, replayResponse.StatusCode);
        Assert.True(replayResponse.Headers.TryGetValues("Idempotency-Replayed", out _));
        var replayed = await replayResponse.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.Equal(first.JobId, replayed!.JobId);
        Assert.Equal("PendingApproval", replayed.Status);
        Assert.Null(replayed.CompletedAt);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var jobs = await db.SigningJobs.AsNoTracking().Where(job => job.ApiClientId == clientId).ToListAsync();
        var job = Assert.Single(jobs);
        Assert.Equal(SigningJobStatus.Cancelled, job.Status);
    }

    [Fact]
    public async Task Idempotency_ReplayDeniedWhenCurrentPermissionChanged()
    {
        var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("idem-revoked");
        using var http = CreateClient(key);
        var idempotencyKey = $"\"{Guid.NewGuid():D}\"";

        using var firstForm = CreateForm(assignmentId, [0x4D, 0x5A, 0x30], "revoked.exe");
        using var firstRequest = NewJobRequest(firstForm, idempotencyKey);
        using var firstResponse = await http.SendAsync(firstRequest);
        Assert.Equal(HttpStatusCode.Created, firstResponse.StatusCode);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var permission = await db.SigningAssignments.SingleAsync(item => item.Id == assignmentId);
            permission.Configure(permission.Name, null, clientId, permission.TokenCertificateId, true,
                requiresAdminApproval: true);
            await db.SaveChangesAsync();
        }

        using var replayForm = CreateForm(assignmentId, [0x4D, 0x5A, 0x30], "revoked.exe");
        using var replayRequest = NewJobRequest(replayForm, idempotencyKey);
        using var replayResponse = await http.SendAsync(replayRequest);
        Assert.Equal(HttpStatusCode.Forbidden, replayResponse.StatusCode);
        using var scopeCheck = _factory.Services.CreateScope();
        var checkDb = scopeCheck.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Single(await checkDb.SigningJobs.AsNoTracking().Where(job => job.ApiClientId == clientId).ToListAsync());
    }

    [Fact]
    public async Task Idempotency_InProgressSubmissionTimeout_Returns409WithShortRetryAfter()
    {
        var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("idem-inprogress");
        var idempotencyKey = $"\"{Guid.NewGuid():D}\"";
        using var http = CreateClient(key);
        using var blockerScope = _factory.Services.CreateScope();
        var blockerDb = blockerScope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        await using var transaction = await blockerDb.Database.BeginTransactionAsync();
        try
        {
            var permission = await blockerDb.SigningAssignments
                .Include(item => item.TokenCertificate).ThenInclude(certificate => certificate.RegisteredToken)
                .SingleAsync(item => item.Id == assignmentId);
            var keyGuid = Guid.Parse(idempotencyKey.Trim('"'));
            await blockerDb.Database.ExecuteSqlRawAsync(
                "SELECT pg_advisory_xact_lock(hashtextextended({0}, 0))",
                $"{clientId:N}:{keyGuid:N}");
            var blocker = new SigningJob("in-progress.exe", ArtifactType.Exe);
            blocker.BindPermission(permission, permission.TokenCertificate, permission.TokenCertificate.RegisteredToken);
            blocker.SetInputArtifactReference("blocker-input");
            blocker.BindIdempotency(keyGuid, new string('a', 64));
            blocker.Enqueue();
            blockerDb.SigningJobs.Add(blocker);
            await blockerDb.SaveChangesAsync();

            using var form = CreateForm(assignmentId, [0x4D, 0x5A, 0x40], "in-progress.exe");
            using var request = NewJobRequest(form, idempotencyKey);
            using var response = await http.SendAsync(request);

            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            Assert.Equal("1", Assert.Single(response.Headers.GetValues("Retry-After")));
            using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            Assert.Equal("IDEMPOTENCY_IN_PROGRESS", json.RootElement.GetProperty("errorCode").GetString());
            using var checkScope = _factory.Services.CreateScope();
            var checkDb = checkScope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            Assert.Empty(await checkDb.SigningJobs.AsNoTracking()
                .Where(job => job.ApiClientId == clientId).ToListAsync());
        }
        finally
        {
            await transaction.RollbackAsync();
        }
    }

    [Fact]
    public async Task SigningPermissions_AdvertisesIdempotencySupportAndStatusExposesDigestOnlyWhenEligible()
    {
        var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("digest-status");
        using var http = CreateClient(key);
        using var permissionsResponse = await http.GetAsync("/api/v1/signing-permissions");
        Assert.Equal(HttpStatusCode.OK, permissionsResponse.StatusCode);
        Assert.Equal("v1", Assert.Single(permissionsResponse.Headers.GetValues("SealForge-Job-Idempotency")));
        Assert.Equal(JsonValueKind.Array,
            JsonDocument.Parse(await permissionsResponse.Content.ReadAsStringAsync()).RootElement.ValueKind);

        var digest = Convert.ToHexStringLower(SHA256.HashData("ready-bytes"u8.ToArray()));
        Guid readyId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var permission = await db.SigningAssignments
                .Include(item => item.TokenCertificate).ThenInclude(cert => cert.RegisteredToken)
                .SingleAsync(item => item.Id == assignmentId);
            var job = new SigningJob("ready.exe", ArtifactType.Exe);
            job.BindPermission(permission, permission.TokenCertificate, permission.TokenCertificate.RegisteredToken);
            job.Enqueue();
            job.StartProcessing();
            job.RecordSignSuccess();
            job.RecordTimestampSuccess();
            job.RecordVerifySuccess();
            job.MarkReadyForDownload("output/ready-ref", digest);
            job.SetArtifactExpiry(DateTimeOffset.UtcNow.AddMinutes(30));
            db.SigningJobs.Add(job);
            await db.SaveChangesAsync();
            readyId = job.Id;
        }

        using var readyResponse = await http.GetAsync($"/api/v1/jobs/{readyId}");
        Assert.Equal(HttpStatusCode.OK, readyResponse.StatusCode);
        using var readyJson = JsonDocument.Parse(await readyResponse.Content.ReadAsStringAsync());
        Assert.Equal(digest, readyJson.RootElement.GetProperty("outputSha256").GetString());

        using var expiredUpdateScope = _factory.Services.CreateScope();
        var updateDb = expiredUpdateScope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var ready = await updateDb.SigningJobs.SingleAsync(item => item.Id == readyId);
        ready.SetArtifactExpiry(DateTimeOffset.UtcNow.AddMinutes(-1));
        await updateDb.SaveChangesAsync();
        using var expiredResponse = await http.GetAsync($"/api/v1/jobs/{readyId}");
        Assert.Equal(HttpStatusCode.OK, expiredResponse.StatusCode);
        Assert.DoesNotContain("outputSha256", await expiredResponse.Content.ReadAsStringAsync());

        var (_, otherKey, _) = await CreateAuthorizedClientAsync("digest-foreign");
        using var foreignHttp = CreateClient(otherKey);
        Assert.Equal(HttpStatusCode.NotFound, (await foreignHttp.GetAsync($"/api/v1/jobs/{readyId}")).StatusCode);
    }

    [Fact]
    public async Task SigningPermissions_CanSuppressIdempotencyAdvertisementDuringMixedRollout()
    {
        var (_, key, _) = await CreateAuthorizedClientAsync("idem-header-off");
        using var restrictedFactory = _factory.WithWebHostBuilder(builder =>
            builder.UseSetting("SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE", "off"));
        using var http = restrictedFactory.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", key);

        using var response = await http.GetAsync("/api/v1/signing-permissions");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains("SealForge-Job-Idempotency"));
    }

    [Fact]
    public async Task Idempotency_UnrelatedDatabaseErrorIsNotReportedAsInProgress()
    {
        var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("idem-sql-timeout");
        var idempotencyKey = $"\"{Guid.NewGuid():D}\"";
        using var http = CreateClient(key);
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.ExecuteSqlRawAsync("""
                CREATE OR REPLACE FUNCTION reject_unrelated_timeout() RETURNS trigger AS $$
                BEGIN
                    RAISE EXCEPTION 'simulated unrelated query cancellation' USING ERRCODE = '57014';
                END;
                $$ LANGUAGE plpgsql;
                CREATE TRIGGER trg_reject_unrelated_timeout
                    BEFORE INSERT ON signing_jobs
                    FOR EACH ROW EXECUTE FUNCTION reject_unrelated_timeout();
                """);
        }

        try
        {
            using var form = CreateForm(assignmentId, [0x4D, 0x5A, 0x51], "sql-timeout.exe");
            using var request = NewJobRequest(form, idempotencyKey);
            HttpResponseMessage? response = null;
            try
            {
                response = await http.SendAsync(request);
            }
            catch (Exception)
            {
                // An unhandled database failure is normal failure flow, not 409.
            }
            if (response is not null)
            {
                using (response)
                {
                    Assert.NotEqual(HttpStatusCode.Conflict, response.StatusCode);
                    Assert.DoesNotContain("IDEMPOTENCY_IN_PROGRESS",
                        await response.Content.ReadAsStringAsync());
                }
            }
        }
        finally
        {
            using var scope = _factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.ExecuteSqlRawAsync("""
                DROP TRIGGER IF EXISTS trg_reject_unrelated_timeout ON signing_jobs;
                DROP FUNCTION IF EXISTS reject_unrelated_timeout();
                """);
        }

        using var checkScope = _factory.Services.CreateScope();
        var checkDb = checkScope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(await checkDb.SigningJobs.AsNoTracking()
            .Where(job => job.ApiClientId == clientId).ToListAsync());
        Assert.Empty(Directory.GetFiles(Path.Combine(_tempDir, "input")));
    }

    [Fact]
    public async Task Idempotency_AmbiguousCommitPreservesInputAndRetryCreatesOneJobAndQueueEvent()
    {
        var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("idem-ambiguous-commit");
        var idempotencyKey = $"\"{Guid.NewGuid():D}\"";
        var bytes = new byte[] { 0x4D, 0x5A, 0x52, 0x53 };
        using var http = CreateClient(key);
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.ExecuteSqlRawAsync("""
                CREATE OR REPLACE FUNCTION reject_ambiguous_commit() RETURNS trigger AS $$
                BEGIN
                    RAISE EXCEPTION 'simulated connection loss at commit' USING ERRCODE = '08006';
                END;
                $$ LANGUAGE plpgsql;
                CREATE CONSTRAINT TRIGGER trg_reject_ambiguous_commit
                    AFTER INSERT ON signing_jobs
                    DEFERRABLE INITIALLY DEFERRED
                    FOR EACH ROW EXECUTE FUNCTION reject_ambiguous_commit();
                """);
        }

        try
        {
            using var firstForm = CreateForm(assignmentId, bytes, "ambiguous.exe");
            using var firstRequest = NewJobRequest(firstForm, idempotencyKey);
            try
            {
                using var firstResponse = await http.SendAsync(firstRequest);
                Assert.NotEqual(HttpStatusCode.Created, firstResponse.StatusCode);
            }
            catch (Exception)
            {
                // The connection-loss simulation can surface as a test-server exception.
            }
        }
        finally
        {
            using var scope = _factory.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            await db.Database.ExecuteSqlRawAsync("""
                DROP TRIGGER IF EXISTS trg_reject_ambiguous_commit ON signing_jobs;
                DROP FUNCTION IF EXISTS reject_ambiguous_commit();
                """);
        }

        var inputDirectory = Path.Combine(_tempDir, "input");
        var preservedInputs = Directory.GetFiles(inputDirectory);
        var preserved = Assert.Single(preservedInputs);
        Assert.Equal(bytes, await File.ReadAllBytesAsync(preserved));
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            Assert.Empty(await db.SigningJobs.AsNoTracking()
                .Where(job => job.ApiClientId == clientId).ToListAsync());
        }

        using var retryForm = CreateForm(assignmentId, bytes, "ambiguous.exe");
        using var retryRequest = NewJobRequest(retryForm, idempotencyKey);
        using var retryResponse = await http.SendAsync(retryRequest);
        Assert.Equal(HttpStatusCode.Created, retryResponse.StatusCode);

        using var checkScope = _factory.Services.CreateScope();
        var checkDb = checkScope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var job = Assert.Single(await checkDb.SigningJobs.AsNoTracking()
            .Where(item => item.ApiClientId == clientId).ToListAsync());
        var queued = Assert.Single(await checkDb.JobEvents.AsNoTracking()
            .Where(item => item.SigningJobId == job.Id).ToListAsync());
        Assert.Equal("Enqueued", queued.EventType);
        var storage = _factory.Services.GetRequiredService<IArtifactStorage>();
        await using var savedInput = await storage.RetrieveAsync(job.InputArtifactReference!);
        using var reader = new MemoryStream();
        await savedInput.CopyToAsync(reader);
        Assert.Equal(bytes, reader.ToArray());
    }

    [Fact]
    public async Task NupkgInnerLimitPolicy_UsesAssignmentThresholdsAndRecordsJobSnapshot()
    {
        var temp = Directory.CreateTempSubdirectory("sf-nupkg-api-");
        try
        {
            var packagePath = NupkgFixture.WritePackage(temp.FullName,
                ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
                ("lib/B.dll", NupkgFixture.PortableExecutable(withSignature: false)),
                ("lib/C.dll", NupkgFixture.PortableExecutable(withSignature: false)));
            var packageBytes = await File.ReadAllBytesAsync(packagePath);
            var detector = (TestArtifactTypeDetector)_factory.Services.GetRequiredService<IArtifactTypeDetector>();
            detector.DetectedType = ArtifactType.Nupkg;
            try
            {
                var (clientId, key, assignmentId) = await CreateAuthorizedClientAsync("nupkg-limits");
                using (var scope = _factory.Services.CreateScope())
                {
                    var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
                    var assignment = await db.SigningAssignments.SingleAsync(item => item.Id == assignmentId);
                    assignment.Configure(assignment.Name, null, clientId, assignment.TokenCertificateId, true,
                        nupkgInnerLimitPolicy: NupkgInnerLimitPolicy.Reject,
                        nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 2));
                    await db.SaveChangesAsync();
                }
                using var http = CreateClient(key);

                MultipartFormDataContent Form() 
                {
                    var form = new MultipartFormDataContent();
                    form.Add(new StringContent(assignmentId.ToString()), "assignmentId");
                    var artifact = new ByteArrayContent(packageBytes);
                    artifact.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                    form.Add(artifact, "artifact", "package.nupkg");
                    form.Add(new StringContent("lib/A.dll"), "innerEntries");
                    form.Add(new StringContent("lib/B.dll"), "innerEntries");
                    form.Add(new StringContent("lib/C.dll"), "innerEntries");
                    return form;
                }

                using (var rejectedForm = Form())
                using (var rejected = await http.PostAsync("/api/v1/jobs", rejectedForm))
                {
                    Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);
                    Assert.Contains("NUPKG_INNER_LIMIT_EXCEEDED", await rejected.Content.ReadAsStringAsync());
                }

                using (var scope = _factory.Services.CreateScope())
                {
                    var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
                    var assignment = await db.SigningAssignments.SingleAsync(item => item.Id == assignmentId);
                    assignment.Configure(assignment.Name, null, clientId, assignment.TokenCertificateId, true,
                        nupkgInnerLimitPolicy: NupkgInnerLimitPolicy.RequireAdminApproval,
                        nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 2));
                    await db.SaveChangesAsync();
                }

                using (var approvalForm = Form())
                using (var created = await http.PostAsync("/api/v1/jobs", approvalForm))
                {
                    Assert.Equal(HttpStatusCode.Created, created.StatusCode);
                    var body = await created.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
                    Assert.Equal("PendingApproval", body!.Status);
                }

                using var checkScope = _factory.Services.CreateScope();
                var checkDb = checkScope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
                var job = await checkDb.SigningJobs.SingleAsync(item => item.ApiClientId == clientId);
                Assert.True(job.NupkgInnerLimitOverride);
                Assert.True(job.RequiresAdminApproval);
                Assert.Equal(RuntimeConfigurationDefaults.NupkgInnerMaxTargetsMaximum, job.NupkgInnerMaxTargets);
            }
            finally
            {
                detector.DetectedType = ArtifactType.Exe;
            }
        }
        finally
        {
            Directory.Delete(temp.FullName, recursive: true);
        }
    }

    private async Task<(Guid ClientId, string Key, Guid AssignmentId)> CreateAuthorizedClientAsync(
        string name, bool requireApproval = false)
    {
        var key = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var hash = new ApiKeyHasher().Hash(key);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var client = new ApiClient(
            name + "-" + Guid.NewGuid().ToString("N")[..6],
            key[..10],
            hash,
            scopes: $"{ApiScope.Submit.GetName()};{ApiScope.Status.GetName()};{ApiScope.Download.GetName()}");
        db.ApiClients.Add(client);
        var assignment = new SigningAssignment("Permission " + name);
        assignment.Configure(assignment.Name, null, client.Id, _certificate.Id, true,
            requiresAdminApproval: requireApproval);
        db.SigningAssignments.Add(assignment);
        await db.SaveChangesAsync();
        return (client.Id, key, assignment.Id);
    }

    private HttpClient CreateClient(string apiKey)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
        return client;
    }

    private static MultipartFormDataContent CreateForm(
        Guid assignmentId, byte[] bytes, string fileName = "artifact.exe", string? correlationId = null)
    {
        var form = new MultipartFormDataContent();
        form.Add(new StringContent(assignmentId.ToString()), "assignmentId");
        var artifact = new ByteArrayContent(bytes);
        artifact.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(artifact, "artifact", fileName);
        if (correlationId is not null)
            form.Add(new StringContent(correlationId), "clientCorrelationId");
        return form;
    }

    private static HttpRequestMessage NewJobRequest(HttpContent content, string idempotencyKey)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/jobs")
        {
            Content = content
        };
        request.Headers.TryAddWithoutValidation("Idempotency-Key", idempotencyKey);
        return request;
    }
}
