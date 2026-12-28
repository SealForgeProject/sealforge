using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;

namespace SealForge.Tests;

public sealed class JobDownloadEndpointIntegrationTests
{
    private static readonly Guid OwnerId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
    private static readonly Guid OtherOwnerId = Guid.Parse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");

    [Fact]
    public async Task InteractiveDownload_IsOwnerBoundSingleUseAndRecordsRetentionAndAudit()
    {
        using var factory = CreateFactory(
            out var dbOptions,
            out var storage,
            out var audit,
            out _);
        var readyJob = CreateReadyJob(OwnerId, "ready.exe", "output/ready.exe");
        var foreignJob = CreateReadyJob(OtherOwnerId, "foreign.exe", "output/foreign.exe");
        var queuedJob = new SigningJob("queued.exe", ArtifactType.Exe);
        queuedJob.AssignToUser(OwnerId);
        queuedJob.Enqueue();
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.AuthRealms.Add(new AuthRealm("Local Realm", AuthRealmProviderType.Local));
            db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "TRUE"));
            db.SigningJobs.AddRange(readyJob, foreignJob, queuedJob);
            db.SaveChanges();
        }

        using var client = CreateAuthenticatedClient(factory);
        using var issueResponse = await client.PostAsync(
            $"/jobs/{readyJob.Id:D}/download-ticket",
            content: null);

        Assert.Equal(HttpStatusCode.NoContent, issueResponse.StatusCode);
        var setCookie = Assert.Single(
            issueResponse.Headers.GetValues("Set-Cookie"),
            value => value.StartsWith(
                "SealForge.JobDownloadTicket=",
                StringComparison.Ordinal));
        Assert.Contains("HttpOnly", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Secure", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SameSite=Strict", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains($"/jobs/{readyJob.Id:D}/download", setCookie, StringComparison.Ordinal);
        var ticketCookie = setCookie.Split(';', 2)[0];
        Assert.True(client.DefaultRequestHeaders.TryAddWithoutValidation("Cookie", ticketCookie));

        using var downloadResponse = await client.GetAsync($"/jobs/{readyJob.Id:D}/download");
        Assert.Equal(HttpStatusCode.OK, downloadResponse.StatusCode);
        Assert.Equal("download-artifact", await downloadResponse.Content.ReadAsStringAsync());

        using var replayResponse = await client.GetAsync($"/jobs/{readyJob.Id:D}/download");
        Assert.Equal(HttpStatusCode.Forbidden, replayResponse.StatusCode);

        using var foreignClient = CreateAuthenticatedClient(factory);
        using var foreignIssueResponse = await foreignClient.PostAsync(
            $"/jobs/{foreignJob.Id:D}/download-ticket",
            content: null);
        Assert.Equal(HttpStatusCode.NotFound, foreignIssueResponse.StatusCode);

        using var queuedIssueResponse = await client.PostAsync(
            $"/jobs/{queuedJob.Id:D}/download-ticket",
            content: null);
        Assert.Equal(HttpStatusCode.Forbidden, queuedIssueResponse.StatusCode);

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var downloaded = await db.SigningJobs.AsNoTracking()
                .SingleAsync(job => job.Id == readyJob.Id);
            Assert.NotNull(downloaded.DownloadedAt);
            Assert.NotNull(downloaded.ArtifactExpiresAt);

            var auditEvent = await db.AuditEvents.AsNoTracking()
                .SingleAsync(record =>
                    record.EventType == AuditEventTypes.ArtifactDownload &&
                    record.JobId == readyJob.Id);
            Assert.Equal(AuditOutcomes.Success, auditEvent.Outcome);
            Assert.Equal(AuditActorTypes.User, auditEvent.ActorType);
            Assert.Equal(OwnerId, auditEvent.ActorUserId);
            Assert.Null(auditEvent.ActorApiClientId);
            Assert.Contains("ready.exe", auditEvent.SanitizedData, StringComparison.Ordinal);
            Assert.Contains("interactive", auditEvent.SanitizedData, StringComparison.Ordinal);
            Assert.DoesNotContain(
                await db.AuditEvents.AsNoTracking()
                    .Where(record => record.JobId == readyJob.Id &&
                        record.EventType == AuditEventTypes.ArtifactDownload)
                    .ToListAsync(),
                record => record.Outcome != AuditOutcomes.Success);
        }

        Assert.Equal(1, storage.RetrieveCount);
        Assert.Contains(audit.AccessRecords, record =>
            record.EventType == AuditEventTypes.ArtifactDownload &&
            record.Outcome == AuditOutcomes.Success &&
            record.JobId == readyJob.Id);
        Assert.Contains(audit.AccessRecords, record =>
            record.EventType == AuditEventTypes.ArtifactDownload &&
            record.Outcome == AuditOutcomes.Denied &&
            record.JobId == readyJob.Id);
    }

    [Fact]
    public async Task DownloadTicket_IsDeniedWhenThePermissionNoLongerAuthorizesTheJob()
    {
        using var factory = CreateFactory(
            out _,
            out var storage,
            out _,
            out var permissions);
        permissions.Allow = false;
        var readyJob = CreateReadyJob(OwnerId, "revoked.exe", "output/revoked.exe");
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.AuthRealms.Add(new AuthRealm("Local Realm", AuthRealmProviderType.Local));
            db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "TRUE"));
            db.SigningJobs.Add(readyJob);
            db.SaveChanges();
        }

        using var client = CreateAuthenticatedClient(factory);
        using var response = await client.PostAsync(
            $"/jobs/{readyJob.Id:D}/download-ticket", content: null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, storage.RetrieveCount);
    }

    [Fact]
    public async Task InteractiveDownload_IsDeniedForClientJob_EvenForClientOwner()
    {
        using var factory = CreateFactory(
            out _,
            out var storage,
            out _,
            out _);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var apiClient = new ApiClient("Owned Client", "owned-client", "hash", "submit");
        apiClient.AssignOwner(OwnerId);
        var permission = SigningTestInventory.Permission(certificate, apiClientId: apiClient.Id);
        var clientJob = CreateReadyClientJob(permission, certificate, token, "client.exe", "output/client.exe");
        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.AuthRealms.Add(new AuthRealm("Local Realm", AuthRealmProviderType.Local));
            db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "TRUE"));
            db.AddRange(token, certificate, apiClient, permission, clientJob);
            db.SaveChanges();
        }

        using var client = CreateAuthenticatedClient(factory);
        using var issueResponse = await client.PostAsync(
            $"/jobs/{clientJob.Id:D}/download-ticket",
            content: null);
        Assert.Equal(HttpStatusCode.NotFound, issueResponse.StatusCode);

        using var downloadResponse = await client.GetAsync($"/jobs/{clientJob.Id:D}/download");
        Assert.Equal(HttpStatusCode.NotFound, downloadResponse.StatusCode);
        Assert.Equal(0, storage.RetrieveCount);

        using (var scope = factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var job = await db.SigningJobs.AsNoTracking().SingleAsync(item => item.Id == clientJob.Id);
            Assert.Null(job.DownloadedAt);
            Assert.Null(job.ArtifactExpiresAt);
        }
    }

    private static WebApplicationFactory<Program> CreateFactory(
        out DbContextOptions<SealForgeDbContext> dbOptions,
        out TestArtifactStorage storage,
        out RecordingAuditService audit,
        out SigningTestPermission permissions)
    {
        var databaseName = $"job-download-{Guid.NewGuid():N}";
        dbOptions = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(databaseName)
            .Options;
        storage = new TestArtifactStorage();
        audit = new RecordingAuditService();
        permissions = new SigningTestPermission();
        var configuredDbOptions = dbOptions;
        var configuredStorage = storage;
        var configuredAudit = audit;
        var configuredPermissions = permissions;

        return new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("environment", "IntegrationTest");
                builder.ConfigureServices(services =>
                {
                    services.RemoveAll<IDataProtectionProvider>();
                    foreach (var service in services
                                 .Where(item => item.ServiceType.Namespace is not null &&
                                     item.ServiceType.Namespace.StartsWith(
                                         "Microsoft.AspNetCore.DataProtection",
                                         StringComparison.Ordinal))
                                 .ToList())
                    {
                        services.Remove(service);
                    }
                    services.AddSingleton<IDataProtectionProvider>(
                        new EphemeralDataProtectionProvider());

                    foreach (var extension in services
                                 .Where(item => item.ServiceType.FullName is not null &&
                                     item.ServiceType.FullName.Contains(
                                         "DbContextOptionsExtension",
                                         StringComparison.Ordinal))
                                 .ToList())
                    {
                        services.Remove(extension);
                    }
                    services.RemoveAll<SealForgeDbContext>();
                    services.RemoveAll<DbContextOptions<SealForgeDbContext>>();
                    services.RemoveAll<DbContextOptions>();
                    services.AddScoped(_ => new SealForgeDbContext(configuredDbOptions));

                    services.RemoveAll<IArtifactStorage>();
                    services.AddSingleton<IArtifactStorage>(configuredStorage);
                    services.RemoveAll<IAuditService>();
                    services.AddSingleton<IAuditService>(configuredAudit);
                    services.RemoveAll<ISigningPermissionAuthorizationService>();
                    services.AddSingleton<ISigningPermissionAuthorizationService>(configuredPermissions);
                    services.RemoveAll<IRuntimeConfigurationService>();
                    services.AddSingleton<IRuntimeConfigurationService>(
                        new TestRuntimeConfigurationService());

                    services.AddAuthentication(options =>
                    {
                        options.DefaultAuthenticateScheme = InteractiveTestAuthHandler.SchemeName;
                        options.DefaultChallengeScheme = InteractiveTestAuthHandler.SchemeName;
                        options.DefaultForbidScheme = InteractiveTestAuthHandler.SchemeName;
                    }).AddScheme<AuthenticationSchemeOptions, InteractiveTestAuthHandler>(
                        InteractiveTestAuthHandler.SchemeName,
                        _ => { });
                    services.PostConfigure<AuthorizationOptions>(options =>
                    {
                        options.AddPolicy(AuthConstants.InteractiveUserPolicy, policy =>
                        {
                            policy.AuthenticationSchemes.Clear();
                            policy.AuthenticationSchemes.Add(InteractiveTestAuthHandler.SchemeName);
                            policy.RequireAuthenticatedUser();
                            policy.RequireClaim(
                                AuthConstants.AuthMethodClaim,
                                AuthConstants.AuthMethodInteractive);
                            policy.RequireClaim(
                                AuthConstants.MfaAuthenticatedClaim,
                                AuthConstants.MfaAuthenticatedValue);
                        });
                    });
                });
            });
    }

    private static HttpClient CreateAuthenticatedClient(WebApplicationFactory<Program> factory)
    {
        var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });
        client.DefaultRequestHeaders.Add(InteractiveTestAuthHandler.HeaderName, "1");
        return client;
    }

    private static SigningJob CreateReadyJob(Guid ownerId, string fileName, string outputReference)
    {
        var job = new SigningJob(fileName, ArtifactType.Exe);
        job.AssignToUser(ownerId);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload(outputReference);
        return job;
    }

    private static SigningJob CreateReadyClientJob(
        SigningAssignment permission,
        TokenCertificate certificate,
        RegisteredToken token,
        string fileName,
        string outputReference)
    {
        var job = new SigningJob(fileName, ArtifactType.Exe);
        job.BindPermission(permission, certificate, token);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload(outputReference);
        return job;
    }

    private sealed class InteractiveTestAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
    {
        public const string SchemeName = "JobDownloadTest";
        public const string HeaderName = "X-Test-Interactive-Auth";

        public InteractiveTestAuthHandler(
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

            var claims = new[]
            {
                new Claim(ClaimTypes.NameIdentifier, OwnerId.ToString()),
                new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
                new Claim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue)
            };
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, SchemeName));
            return Task.FromResult(AuthenticateResult.Success(
                new AuthenticationTicket(principal, SchemeName)));
        }
    }

    private sealed class TestArtifactStorage : IArtifactStorage
    {
        public int RetrieveCount { get; private set; }

        public Task<string> StoreAsync(
            string sourcePath,
            string category,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<string> StoreInputAsync(
            Stream stream,
            string fileName,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<string> PrepareForProcessingAsync(
            string artifactReference,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<Stream> RetrieveAsync(
            string artifactReference,
            CancellationToken cancellationToken = default)
        {
            RetrieveCount++;
            return Task.FromResult<Stream>(new MemoryStream("download-artifact"u8.ToArray()));
        }

        public Task DeleteAsync(
            string artifactReference,
            CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task DeleteInputAsync(
            string inputPath,
            CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task<long> GetAvailableFreeSpaceAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(long.MaxValue);
    }

    private sealed class RecordingAuditService : IAuditService
    {
        public List<AccessRecord> AccessRecords { get; } = [];

        public Task RecordAuditAsync(
            AuditRecord record,
            CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task RecordAccessAsync(
            AccessRecord record,
            CancellationToken cancellationToken = default)
        {
            AccessRecords.Add(record);
            return Task.CompletedTask;
        }
    }

    private sealed class TestRuntimeConfigurationService : IRuntimeConfigurationService
    {
        public RuntimeConfigurationSnapshot Current { get; } = RuntimeConfigurationSnapshot.Defaults;

        public Task<RuntimeConfigurationSnapshot> RefreshAsync(
            CancellationToken cancellationToken = default)
            => Task.FromResult(Current);

        public Task<RuntimeConfigurationChange> SetValueAsync(
            string key,
            string value,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new RuntimeConfigurationChange(key, string.Empty, value, true));
    }
}

internal sealed class SigningTestPermission : ISigningPermissionAuthorizationService
{
    public bool Allow { get; set; } = true;

    public Task<SigningPermissionDecision> AuthorizeAsync(
        Guid assignmentId, Guid? userId, Guid? apiClientId,
        CancellationToken cancellationToken = default)
        => Task.FromResult(Decision());

    public Task<SigningPermissionDecision> AuthorizeJobAsync(
        SigningJob job, CancellationToken cancellationToken = default)
        => Task.FromResult(Decision());

    private SigningPermissionDecision Decision()
    {
        if (!Allow)
            return SigningPermissionDecision.Denied();
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var permission = SigningTestInventory.Permission(certificate, userId: Guid.NewGuid());
        return new SigningPermissionDecision(permission, certificate);
    }
}
