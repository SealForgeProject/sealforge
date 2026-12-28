using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Mime;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Auth;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

/// <summary>
/// Integration tests exercising the REST API through the real HTTP pipeline,
/// using WebApplicationFactory{Program} with PostgreSQL Testcontainers.
/// 
/// Requires Docker. Full verification is NOT VALID without Docker.
/// </summary>
public class ApiIntegrationTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container;
    private WebApplicationFactory<Program> _factory = null!;
    private string _plaintextKey = null!;
    private string _disabledPlaintextKey = null!;
    private string _expiredPlaintextKey = null!;
    private string _allowlistPlaintextKey = null!;
    private string _submitOnlyPlaintextKey = null!;
    private string _statusOnlyPlaintextKey = null!;
    private string _tempDir = null!;
    private Guid _primaryPermissionId;
    private Guid _primaryCertificateId;
    private string _primaryCertificateFingerprint = null!;
    private Guid _disabledPermissionId;
    private Guid _foreignPermissionId;
    private string _otherClientPlaintextKey = null!;

    public ApiIntegrationTests()
    {
        _container = PostgreSqlFixture.CreateContainer();
    }

    public async Task InitializeAsync()
    {
        // Start PostgreSQL container
        await _container.StartAsync();
        var connectionString = _container.GetConnectionString();

        // Build PostgreSQL options
        var dbOptions = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseNpgsql(connectionString)
            .Options;

        // Generate the API keys BEFORE building the factory
        _plaintextKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var prefix = _plaintextKey[..10];
        var hasher = new ApiKeyHasher();
        var hash = hasher.Hash(_plaintextKey);

        _disabledPlaintextKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var disabledPrefix = _disabledPlaintextKey[..10];
        var disabledHash = hasher.Hash(_disabledPlaintextKey);

        _expiredPlaintextKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var expiredPrefix = _expiredPlaintextKey[..10];
        var expiredHash = hasher.Hash(_expiredPlaintextKey);

        _allowlistPlaintextKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var allowlistPrefix = _allowlistPlaintextKey[..10];
        var allowlistHash = hasher.Hash(_allowlistPlaintextKey);

        _submitOnlyPlaintextKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var submitOnlyPrefix = _submitOnlyPlaintextKey[..10];
        var submitOnlyHash = hasher.Hash(_submitOnlyPlaintextKey);

        _statusOnlyPlaintextKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var statusOnlyPrefix = _statusOnlyPlaintextKey[..10];
        var statusOnlyHash = hasher.Hash(_statusOnlyPlaintextKey);

        _otherClientPlaintextKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var otherClientPrefix = _otherClientPlaintextKey[..10];
        var otherClientHash = hasher.Hash(_otherClientPlaintextKey);

        // Create a temp directory for artifact storage
        _tempDir = Path.Combine(Path.GetTempPath(), "sf_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);

        _factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("environment", "IntegrationTest");
                builder.ConfigureServices(services =>
                {
                    // Remove conflicting DbContext registrations from production
                    var ctxReg = services.SingleOrDefault(d => d.ServiceType == typeof(SealForgeDbContext));
                    if (ctxReg != null) services.Remove(ctxReg);
                    var optsReg = services.SingleOrDefault(d => d.ServiceType == typeof(DbContextOptions<SealForgeDbContext>));
                    if (optsReg != null) services.Remove(optsReg);
                    var dbOptsReg = services.SingleOrDefault(d => d.ServiceType == typeof(DbContextOptions));
                    if (dbOptsReg != null) services.Remove(dbOptsReg);

                    // Register PostgreSQL DbContext using a direct factory
                    services.AddScoped<SealForgeDbContext>(_ =>
                        new SealForgeDbContext(dbOptions));

                    // Override rate limiter to permissive values
                    var rateDesc = services.SingleOrDefault(
                        d => d.ServiceType == typeof(IApiClientRateLimiter));
                    if (rateDesc != null)
                        services.Remove(rateDesc);
                    services.AddSingleton<IApiClientRateLimiter>(
                        new TestPermissiveRateLimiter());

                    // Override artifact storage with temp-dir-backed implementation
                    var storageDesc = services.SingleOrDefault(
                        d => d.ServiceType == typeof(IArtifactStorage));
                    if (storageDesc != null)
                        services.Remove(storageDesc);
                    services.AddSingleton<IArtifactStorage>(
                        new TestArtifactStorage(_tempDir));

                    // Override artifact type detector to return success for any file
                    var detectorDesc = services.SingleOrDefault(
                        d => d.ServiceType == typeof(IArtifactTypeDetector));
                    if (detectorDesc != null)
                        services.Remove(detectorDesc);
                    services.AddSingleton<IArtifactTypeDetector>(
                        new TestArtifactTypeDetector());

                    // Remove retention hosted service
                    var retentionHosted = services
                        .Where(d => d.ServiceType == typeof(IHostedService) &&
                                    d.ImplementationType?.Name.Contains("ArtifactRetentionService") == true)
                        .ToList();
                    foreach (var desc in retentionHosted)
                        services.Remove(desc);
                });
            });

        // Seed ApiClient data into the PostgreSQL database
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.Database.EnsureCreated();
            var primaryClient = new ApiClient(
                "integration-test-client",
                prefix,
                hash,
                scopes: $"{ApiScope.Submit.GetName()};{ApiScope.Status.GetName()};{ApiScope.Download.GetName()}");
            db.ApiClients.Add(primaryClient);

            var disabledClient = new ApiClient("disabled-test-client", disabledPrefix, disabledHash);
            disabledClient.Disable();
            db.ApiClients.Add(disabledClient);

            var expiredClient = new ApiClient("expired-test-client", expiredPrefix, expiredHash);
            typeof(ApiClient).GetProperty("ExpiresAt")
                ?.SetValue(expiredClient, DateTimeOffset.UtcNow.AddDays(-1));
            db.ApiClients.Add(expiredClient);

            var allowlistClient = new ApiClient("allowlist-test-client", allowlistPrefix, allowlistHash);
            typeof(ApiClient).GetProperty("IpAllowlist")
                ?.SetValue(allowlistClient, "192.0.2.123");
            db.ApiClients.Add(allowlistClient);
            var submitOnlyClient = new ApiClient(
                "submit-only-test-client",
                submitOnlyPrefix,
                submitOnlyHash,
                scopes: ApiScope.Submit.GetName());
            db.ApiClients.Add(submitOnlyClient);
            db.ApiClients.Add(new ApiClient(
                "status-only-test-client",
                statusOnlyPrefix,
                statusOnlyHash,
                scopes: ApiScope.Status.GetName()));

            // A second fully-scoped client that owns no permission: it passes scope checks and
            // must still be denied by the ownership checks.
            db.ApiClients.Add(new ApiClient(
                "other-integration-test-client",
                otherClientPrefix,
                otherClientHash,
                scopes: $"{ApiScope.Submit.GetName()};{ApiScope.Status.GetName()};{ApiScope.Download.GetName()}"));

            // Enrolled token + certificate inventory and the signing permissions used by the
            // explicit-assignment contract: one usable permission for the primary client, one
            // revoked permission for that client, and one foreign permission (same certificate,
            // a different principal).
            var token = SigningTestInventory.Token();
            var certificate = SigningTestInventory.Certificate(token, "Integration");
            var otherCertificate = SigningTestInventory.Certificate(token, "Integration-Alt");
            var primaryPermission = SigningTestInventory.Permission(certificate, apiClientId: primaryClient.Id);
            var disabledPermission = SigningTestInventory.Permission(otherCertificate, apiClientId: primaryClient.Id);
            disabledPermission.Configure(disabledPermission.Name, null, primaryClient.Id, otherCertificate.Id, enabled: false);
            var foreignPermission = SigningTestInventory.Permission(certificate, apiClientId: submitOnlyClient.Id);
            db.AddRange(token, certificate, otherCertificate, primaryPermission, disabledPermission, foreignPermission);
            db.SaveChanges();
            _primaryPermissionId = primaryPermission.Id;
            _primaryCertificateId = certificate.Id;
            _primaryCertificateFingerprint = certificate.Fingerprint;
            _disabledPermissionId = disabledPermission.Id;
            _foreignPermissionId = foreignPermission.Id;
        }
    }

    public async Task DisposeAsync()
    {
        _factory?.Dispose();
        await _container.DisposeAsync();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [Fact]
    public async Task ApiStatus_WithoutApiKey_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        var response = await client.GetAsync("/api/v1/jobs/" + Guid.NewGuid());
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ApiStatus_WithInvalidApiKey_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", "sf_" + new string('z', 62));
        var response = await client.GetAsync("/api/v1/jobs/" + Guid.NewGuid());
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Contains(db.AccessEvents, e =>
            e.EventType == AuditEventTypes.ApiAuthentication &&
            e.Outcome == AuditOutcomes.Failure &&
            e.HttpStatus == 401);
    }

    [Fact]
    public async Task ApiStatus_WithValidApiKey_ReturnsNotFoundForUnknownJob()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        var response = await client.GetAsync("/api/v1/jobs/" + Guid.NewGuid());
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task ApiStatus_WithSubmitOnlyApiKey_ReturnsForbidden()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _submitOnlyPlaintextKey);

        var response = await client.GetAsync("/api/v1/jobs/" + Guid.NewGuid());

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithStatusOnlyApiKey_ReturnsForbidden()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _statusOnlyPlaintextKey);

        var artifactContent = new ByteArrayContent(new byte[] { 0x4D, 0x5A });
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "scope-test.exe");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Download_WithSubmitOnlyApiKey_ReturnsForbidden()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _submitOnlyPlaintextKey);

        var response = await client.GetAsync("/api/v1/jobs/" + Guid.NewGuid() + "/download");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithValidApiKeyAndMultipartArtifact_ReturnsCreatedOrAccepted()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent("bridge-083-test"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var job = db.SigningJobs.SingleOrDefault();
            Assert.NotNull(job);
            Assert.Equal("test.exe", job.FileName);
            Assert.Equal("bridge-083-test", job.ClientCorrelationId);
            Assert.Equal(SigningJobStatus.Queued, job.Status);
            // The job carries the immutable owner/permission/certificate binding.
            Assert.Null(job.UserId);
            Assert.NotNull(job.ApiClientId);
            Assert.Equal(_primaryPermissionId, job.SigningAssignmentId);
            Assert.Equal(_primaryCertificateId, job.TokenCertificateId);
            Assert.Equal(_primaryCertificateFingerprint, job.CertificateFingerprint);
            Assert.NotNull(job.PermissionRevision);

            Assert.Contains(db.AccessEvents, e =>
                e.EventType == AuditEventTypes.ApiAuthentication &&
                e.Outcome == AuditOutcomes.Success);
            Assert.Contains(db.AccessEvents, e =>
                e.EventType == AuditEventTypes.JobSubmit &&
                e.Outcome == AuditOutcomes.Success &&
                e.JobId == job.Id &&
                e.ClientCorrelationId == "bridge-083-test");
        }
    }

    [Fact]
    public async Task SubmitSigningJob_WithOversizedCorrelationId_RejectsBeforeStorage()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactContent = new ByteArrayContent(new byte[] { 0x4D, 0x5A });
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent(new string('x', 256)), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
        var expectedDirectory = Path.Combine(_tempDir, "input");
        Assert.True(!Directory.Exists(expectedDirectory) ||
            Directory.GetFiles(expectedDirectory).Length == 0);
    }

    [Fact]
    public async Task SubmitSigningJob_WithInnerExtensions_RecordsPackageInnerSelection()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        ((TestArtifactTypeDetector)_factory.Services.GetRequiredService<IArtifactTypeDetector>())
            .DetectedType = ArtifactType.Nupkg;

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(NupkgContent(), "artifact", "package.nupkg");
        formContent.Add(new StringContent(".exe"), "innerExtensions");
        formContent.Add(new StringContent(".dll"), "innerExtensions");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.Created, body);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var job = db.SigningJobs.Single();
        Assert.Equal(ArtifactType.Exe | ArtifactType.Dll, job.NupkgInnerArtifactTypes);
        var status = await response.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.Equal(new[] { ".exe", ".dll" }, status!.InnerExtensions);
    }

    [Fact]
    public async Task SubmitSigningJob_WithInnerEntries_RecordsExactSelection()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        ((TestArtifactTypeDetector)_factory.Services.GetRequiredService<IArtifactTypeDetector>())
            .DetectedType = ArtifactType.Nupkg;

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(NupkgContent(), "artifact", "package.nupkg");
        formContent.Add(new StringContent("lib/net8.0/MyCompany.Tool.dll"), "innerEntries");
        formContent.Add(new StringContent("tools/net8.0/any/MyTool.exe"), "innerEntries");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.Created, body);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var job = db.SigningJobs.Single();
        Assert.Equal(0, (int)job.NupkgInnerArtifactTypes);
        Assert.Equal(
            ["lib/net8.0/MyCompany.Tool.dll", "tools/net8.0/any/MyTool.exe"],
            job.NupkgInnerEntries);
        var status = await response.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.Equal(
            ["lib/net8.0/MyCompany.Tool.dll", "tools/net8.0/any/MyTool.exe"],
            status!.InnerEntries);
    }

    [Fact]
    public async Task SubmitSigningJob_WithBothInnerSelectors_ReturnsBadRequest()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        ((TestArtifactTypeDetector)_factory.Services.GetRequiredService<IArtifactTypeDetector>())
            .DetectedType = ArtifactType.Nupkg;

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(NupkgContent(), "artifact", "package.nupkg");
        formContent.Add(new StringContent(".dll"), "innerExtensions");
        formContent.Add(new StringContent("lib/net8.0/MyCompany.Tool.dll"), "innerEntries");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
    }

    [Fact]
    public async Task SubmitSigningJob_WithInnerEntriesOnExe_ReturnsBadRequest()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactContent = new ByteArrayContent(new byte[] { 0x4D, 0x5A });
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "tool.exe");
        formContent.Add(new StringContent("tools/tool.dll"), "innerEntries");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
    }

    [Theory]
    [InlineData("../tool.dll")]
    [InlineData("lib\\tool.dll")]
    [InlineData("lib/tool.txt")]
    public async Task SubmitSigningJob_WithInvalidInnerEntry_ReturnsBadRequest(string entry)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        ((TestArtifactTypeDetector)_factory.Services.GetRequiredService<IArtifactTypeDetector>())
            .DetectedType = ArtifactType.Nupkg;

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(NupkgContent(), "artifact", "package.nupkg");
        formContent.Add(new StringContent(entry), "innerEntries");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
    }

    [Fact]
    public async Task SubmitSigningJob_WithoutInnerExtensions_KeepsPackageOnly()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        ((TestArtifactTypeDetector)_factory.Services.GetRequiredService<IArtifactTypeDetector>())
            .DetectedType = ArtifactType.Nupkg;

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(NupkgContent(), "artifact", "package.nupkg");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var job = db.SigningJobs.Single();
        Assert.Equal(0, (int)job.NupkgInnerArtifactTypes);
    }

    [Fact]
    public async Task SubmitSigningJob_WithUnsupportedInnerExtension_ReturnsBadRequest()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        ((TestArtifactTypeDetector)_factory.Services.GetRequiredService<IArtifactTypeDetector>())
            .DetectedType = ArtifactType.Nupkg;

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(NupkgContent(), "artifact", "package.nupkg");
        formContent.Add(new StringContent(".msi"), "innerExtensions");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
    }

    [Fact]
    public async Task SubmitSigningJob_WithInnerExtensionsOnExe_ReturnsBadRequest()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactContent = new ByteArrayContent(new byte[] { 0x4D, 0x5A });
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "tool.exe");
        formContent.Add(new StringContent(".exe"), "innerExtensions");

        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
    }

    private static ByteArrayContent NupkgContent()
    {
        using var buffer = new MemoryStream();
        using (var archive = new System.IO.Compression.ZipArchive(
                   buffer, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("Test.nuspec");
            using var stream = entry.Open();
            stream.Write(System.Text.Encoding.UTF8.GetBytes(
                "<?xml version=\"1.0\"?><package><metadata><id>Test</id><version>1.0.0</version>" +
                "<authors>SealForge</authors><description>fixture</description></metadata></package>"));
        }

        var content = new ByteArrayContent(buffer.ToArray());
        content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        return content;
    }

    [Fact]
    public async Task GetStatus_AfterSubmitWithValidApiKey_ReturnsQueuedJob()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var corrId = "st-085-" + Guid.NewGuid().ToString("N")[..8];
        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent(corrId), "clientCorrelationId");

        var submitResponse = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Created, submitResponse.StatusCode);

        var submitBody = await submitResponse.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.NotNull(submitBody);
        var jobId = submitBody.JobId;

        var statusResponse = await client.GetAsync($"/api/v1/jobs/{jobId}");
        Assert.Equal(HttpStatusCode.OK, statusResponse.StatusCode);

        var statusBody = await statusResponse.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.NotNull(statusBody);
        Assert.Equal(jobId, statusBody.JobId);
        Assert.Equal("Queued", statusBody.Status);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Contains(db.AccessEvents, e =>
            e.EventType == AuditEventTypes.JobStatus &&
            e.Outcome == AuditOutcomes.Success &&
            e.JobId == jobId &&
            e.ClientCorrelationId == corrId);
    }

    [Fact]
    public async Task Download_QueuedJobWithValidApiKey_ReturnsForbidden()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var corrId = "dl-091-" + Guid.NewGuid().ToString("N")[..8];
        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent(corrId), "clientCorrelationId");

        var submitResponse = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Created, submitResponse.StatusCode);

        var submitBody = await submitResponse.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.NotNull(submitBody);
        var jobId = submitBody.JobId;

        var downloadResponse = await client.GetAsync($"/api/v1/jobs/{jobId}/download");
        Assert.Equal(HttpStatusCode.Forbidden, downloadResponse.StatusCode);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Contains(db.AccessEvents, e =>
            e.EventType == AuditEventTypes.ArtifactDownload &&
            e.Outcome == AuditOutcomes.Denied &&
            e.JobId == jobId &&
            e.ClientCorrelationId == corrId);
    }

    [Fact]
    public async Task ApiIntegrationFixture_CrossContextSigningJobUpdate_Persists()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var corrId = "ccu-101-" + Guid.NewGuid().ToString("N")[..8];
        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent(corrId), "clientCorrelationId");

        var submitResponse = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Created, submitResponse.StatusCode);
        var submitBody = await submitResponse.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.NotNull(submitBody);
        var jobId = submitBody.JobId;

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var job = db.SigningJobs.Single(j => j.Id == jobId);
            Assert.Equal(SigningJobStatus.Queued, job.Status);

            // Set status directly via reflection to avoid adding JobEvent
            var statusProp = typeof(SigningJob).GetProperty(
                "Status", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)!;
            statusProp.SetValue(job, SigningJobStatus.Processing);
            db.SaveChanges();
        }

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var job = db.SigningJobs.Single(j => j.Id == jobId);
            Assert.Equal(SigningJobStatus.Processing, job.Status);
        }
    }

    [Fact]
    public async Task Download_WithValidApiKey_ReturnsNotFoundForUnknownJob()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var unknownJobId = Guid.NewGuid();
        var response = await client.GetAsync($"/api/v1/jobs/{unknownJobId}/download");
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Download_WithoutApiKey_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        var unknownJobId = Guid.NewGuid();
        var response = await client.GetAsync($"/api/v1/jobs/{unknownJobId}/download");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Download_WithInvalidApiKey_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", "sf_" + new string('z', 62));

        var unknownJobId = Guid.NewGuid();
        var response = await client.GetAsync($"/api/v1/jobs/{unknownJobId}/download");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithoutApiKey_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent("unauth-submit-112"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithInvalidApiKey_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", "sf_" + new string('z', 62));

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent("inv-submit-113"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithValidApiKeyAndMissingArtifact_ReturnsBadRequest()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(new StringContent("missing-artifact-115"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithValidApiKeyAndEmptyArtifact_ReturnsBadRequest()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var emptyContent = new ByteArrayContent(Array.Empty<byte>());
        emptyContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(emptyContent, "artifact", "empty.exe");
        formContent.Add(new StringContent("empty-artifact-118"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithValidApiKeyAndNonMultipartRequest_ReturnsBadRequest()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var jsonContent = new StringContent(
            "{\"test\": true}",
            System.Text.Encoding.UTF8,
            "application/json");

        var response = await client.PostAsync("/api/v1/jobs", jsonContent);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithValidApiKeyAndNoClientCorrelationId_ReturnsCreated()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");

        var submitResponse = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Created, submitResponse.StatusCode);
        var body = await submitResponse.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.NotNull(body);
        Assert.NotEqual(Guid.Empty, body.JobId);
    }

    [Fact]
    public async Task SubmitSigningJob_WithValidApiKeyAndUnsupportedArtifact_ReturnsUnsupportedMediaType()
    {
        var detector = (TestArtifactTypeDetector)_factory.Services
            .GetRequiredService<IArtifactTypeDetector>();
        detector.FailWithUnsupported = true;

        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactBytes = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "unknown.xyz");
        formContent.Add(new StringContent("unsupported-121"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithValidApiKeyAndContentMismatch_ReturnsBadRequest()
    {
        var detector = (TestArtifactTypeDetector)_factory.Services
            .GetRequiredService<IArtifactTypeDetector>();
        detector.FailWithContentMismatch = true;

        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactBytes = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "mismatch.bin");
        formContent.Add(new StringContent("mismatch-123"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithDisabledApiKey_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _disabledPlaintextKey);

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent("disabled-key-126"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithExpiredApiKey_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _expiredPlaintextKey);

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent("expired-key-128"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithMalformedApiKeyPrefix_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", "invalid_" + Guid.NewGuid().ToString("N"));

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent("malformed-key-130"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithWrongAuthorizationScheme_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Basic", Convert.ToBase64String(
                System.Text.Encoding.UTF8.GetBytes("test:test")));

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent("wrong-scheme-131"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithApiKeyOutsideIpAllowlist_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _allowlistPlaintextKey);

        var artifactBytes = new byte[] { 0x4D, 0x5A };
        var artifactContent = new ByteArrayContent(artifactBytes);
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "test.exe");
        formContent.Add(new StringContent("allowlist-key-132"), "clientCorrelationId");

        var response = await client.PostAsync("/api/v1/jobs", formContent);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ApiStatus_WithMalformedBearerPrefix_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", "invalid_" + Guid.NewGuid().ToString("N"));

        var response = await client.GetAsync("/api/v1/jobs/" + Guid.NewGuid());
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Download_WithMalformedBearerPrefix_ReturnsUnauthorized()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", "invalid_" + Guid.NewGuid().ToString("N"));

        var response = await client.GetAsync("/api/v1/jobs/" + Guid.NewGuid() + "/download");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ApiStatus_WithWrongAuthScheme_ReturnsUnauthorized()
    {
        var request = new HttpRequestMessage(HttpMethod.Get,
            "/api/v1/jobs/" + Guid.NewGuid());
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Basic", Convert.ToBase64String(
                System.Text.Encoding.UTF8.GetBytes("test:test")));

        var client = _factory.CreateClient();
        var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Download_WithWrongAuthScheme_ReturnsUnauthorized()
    {
        var request = new HttpRequestMessage(HttpMethod.Get,
            "/api/v1/jobs/" + Guid.NewGuid() + "/download");
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Basic", Convert.ToBase64String(
                System.Text.Encoding.UTF8.GetBytes("test:test")));

        var client = _factory.CreateClient();
        var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SubmitSigningJob_WithoutAssignmentId_ReturnsBadRequestBeforeStoringTheArtifact()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactContent = new ByteArrayContent(new byte[] { 0x4D, 0x5A });
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var formContent = new MultipartFormDataContent();
        formContent.Add(artifactContent, "artifact", "no-assignment.exe");

        var storedBefore = Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length;
        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
        Assert.Equal(storedBefore, Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length);
    }

    [Fact]
    public async Task SubmitSigningJob_WithForeignAssignmentId_ReturnsForbiddenBeforeStoringTheArtifact()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactContent = new ByteArrayContent(new byte[] { 0x4D, 0x5A });
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_foreignPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "foreign-assignment.exe");

        var storedBefore = Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length;
        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
        Assert.Equal(storedBefore, Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length);
    }

    [Fact]
    public async Task SubmitSigningJob_WithRevokedPermission_ReturnsForbidden()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);

        var artifactContent = new ByteArrayContent(new byte[] { 0x4D, 0x5A });
        artifactContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var formContent = new MultipartFormDataContent();
        formContent.Add(new StringContent(_disabledPermissionId.ToString()), "assignmentId");
        formContent.Add(artifactContent, "artifact", "revoked-permission.exe");

        var storedBefore = Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length;
        var response = await client.PostAsync("/api/v1/jobs", formContent);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
        Assert.Equal(storedBefore, Directory.GetFiles(_tempDir, "*", SearchOption.AllDirectories).Length);
    }

    [Fact]
    public async Task GetStatusAndDownload_ForForeignClient_ReturnNotFoundWhileTheOwnerKeepsAccess()
    {
        Guid queuedJobId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var permission = db.SigningAssignments.Single(p => p.Id == _primaryPermissionId);
            var certificate = db.TokenCertificates.Single(c => c.Id == _primaryCertificateId);
            var job = new SigningJob(
                "owner.exe", ArtifactType.Exe);
            job.BindPermission(permission, certificate, db.RegisteredTokens.Single());
            job.SetInputArtifactReference("input/owner-reference");
            job.Enqueue();
            db.SigningJobs.Add(job);
            db.SaveChanges();
            queuedJobId = job.Id;
        }

        // Another fully-scoped API client still cannot see or download the job.
        var foreignClient = _factory.CreateClient();
        foreignClient.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _otherClientPlaintextKey);
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await foreignClient.GetAsync($"/api/v1/jobs/{queuedJobId}")).StatusCode);
        Assert.Equal(
            HttpStatusCode.NotFound,
            (await foreignClient.GetAsync($"/api/v1/jobs/{queuedJobId}/download")).StatusCode);

        var ownerClient = _factory.CreateClient();
        ownerClient.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        var ownerStatus = await ownerClient.GetAsync($"/api/v1/jobs/{queuedJobId}");
        Assert.Equal(HttpStatusCode.OK, ownerStatus.StatusCode);
        var body = await ownerStatus.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.NotNull(body);
        Assert.Equal(queuedJobId, body.JobId);
        Assert.Equal(SigningJobStatus.Queued.ToString(), body.Status);
        // The owner passes the ownership check and then hits the download gate (queued, not ready).
        Assert.Equal(
            HttpStatusCode.Forbidden,
            (await ownerClient.GetAsync($"/api/v1/jobs/{queuedJobId}/download")).StatusCode);
    }

    [Fact]
    public async Task CancelSigningJob_RequiresSubmitScopeAndOwnership_AndWorksBeforeApproval()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var permission = await db.SigningAssignments.SingleAsync(item => item.Id == _primaryPermissionId);
        permission.Configure(permission.Name, null, permission.ApiClientId, _primaryCertificateId, true, requiresAdminApproval: true);
        await db.SaveChangesAsync();

        using var owner = _factory.CreateClient();
        owner.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _plaintextKey);
        using var form = new MultipartFormDataContent();
        form.Add(new StringContent(_primaryPermissionId.ToString()), "assignmentId");
        form.Add(new ByteArrayContent([0x4D, 0x5A]), "artifact", "approval-required.exe");
        using var submission = await owner.PostAsync("/api/v1/jobs", form);
        Assert.Equal(HttpStatusCode.Created, submission.StatusCode);
        var submitted = (await submission.Content.ReadFromJsonAsync<SigningJobStatusResponse>())!;
        Assert.Equal(nameof(SigningJobStatus.PendingApproval), submitted.Status);

        var path = $"/api/v1/jobs/{submitted.JobId}/cancel";
        using var foreign = _factory.CreateClient();
        foreign.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _otherClientPlaintextKey);
        Assert.Equal(HttpStatusCode.NotFound, (await foreign.PostAsync(path, null)).StatusCode);
        using var statusOnly = _factory.CreateClient();
        statusOnly.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _statusOnlyPlaintextKey);
        Assert.Equal(HttpStatusCode.Forbidden, (await statusOnly.PostAsync(path, null)).StatusCode);

        using var cancelled = await owner.PostAsync(path, null);
        Assert.Equal(HttpStatusCode.OK, cancelled.StatusCode);
        var result = (await cancelled.Content.ReadFromJsonAsync<SigningJobStatusResponse>())!;
        Assert.Equal(nameof(SigningJobStatus.Cancelled), result.Status);
        Assert.NotNull(result.CompletedAt);
        Assert.Equal(HttpStatusCode.Conflict, (await owner.PostAsync(path, null)).StatusCode);
        var audit = await db.AuditEvents.SingleAsync(item => item.JobId == submitted.JobId && item.EventType == AuditEventTypes.JobCancelled);
        Assert.Equal(permission.ApiClientId, audit.ActorApiClientId);
    }

    [Fact]
    public async Task SigningPermissions_RequireSubmitScopeAndListOnlyOwnUsablePermissions()
    {
        var statusOnly = _factory.CreateClient();
        statusOnly.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _statusOnlyPlaintextKey);
        Assert.Equal(
            HttpStatusCode.Forbidden,
            (await statusOnly.GetAsync("/api/v1/signing-permissions")).StatusCode);

        var owner = _factory.CreateClient();
        owner.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        var response = await owner.GetAsync("/api/v1/signing-permissions");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var document = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var listedIds = document.RootElement.EnumerateArray()
            .Select(entry => Guid.Parse(entry.GetProperty("assignmentId").GetString()!))
            .ToList();
        Assert.Contains(_primaryPermissionId, listedIds);
        Assert.DoesNotContain(_disabledPermissionId, listedIds);
        Assert.DoesNotContain(_foreignPermissionId, listedIds);
        Assert.All(listedIds, id => Assert.NotEqual(Guid.Empty, id));

        var other = _factory.CreateClient();
        other.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _otherClientPlaintextKey);
        var otherResponse = await other.GetAsync("/api/v1/signing-permissions");
        Assert.Equal(HttpStatusCode.OK, otherResponse.StatusCode);
        Assert.Equal(
            "[]",
            (await otherResponse.Content.ReadAsStringAsync()).Replace(" ", string.Empty));
    }
}

internal class TestPermissiveRateLimiter : IApiClientRateLimiter
{
    public ValueTask<ApiClientRateLimitDecision> AcquireAsync(
        Guid clientId,
        int maxRequests,
        TimeSpan window,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(ApiClientRateLimitDecision.Allowed);
}

internal class TestArtifactStorage : IArtifactStorage
{
    private readonly string _baseDir;
    private int _counter;

    public TestArtifactStorage(string baseDir) => _baseDir = baseDir;

    public Task<string> StoreInputAsync(Stream stream, string fileName, CancellationToken ct = default)
    {
        var refId = $"test-ref-{Interlocked.Increment(ref _counter):000}";
        var targetPath = Path.Combine(_baseDir, refId);
        Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
        using (var fs = File.Create(targetPath))
            stream.CopyTo(fs);
        return Task.FromResult(refId);
    }

    public Task<string> PrepareForProcessingAsync(string artifactReference, CancellationToken ct = default)
    {
        var path = Path.Combine(_baseDir, artifactReference);
        if (!File.Exists(path))
            throw new FileNotFoundException($"Artifact {artifactReference} not found at {path}");
        return Task.FromResult(path);
    }

    public Task<long> GetAvailableFreeSpaceAsync(CancellationToken ct = default) =>
        Task.FromResult(long.MaxValue);

    public Task<string> StoreAsync(string sourcePath, string category, CancellationToken ct = default) =>
        throw new NotSupportedException("Test storage does not support StoreAsync.");

    public Task<Stream> RetrieveAsync(string artifactReference, CancellationToken ct = default)
    {
        var path = Path.Combine(_baseDir, artifactReference);
        if (!File.Exists(path))
            throw new FileNotFoundException($"Artifact {artifactReference} not found at {path}");
        return Task.FromResult<Stream>(File.OpenRead(path));
    }

    public Task DeleteAsync(string artifactReference, CancellationToken ct = default) =>
        Task.CompletedTask;

    public Task DeleteInputAsync(string inputPath, CancellationToken ct = default) =>
        Task.CompletedTask;
}

internal class TestArtifactTypeDetector : IArtifactTypeDetector
{
    public bool FailWithUnsupported { get; set; }
    public bool FailWithContentMismatch { get; set; }
    public ArtifactType DetectedType { get; set; } = ArtifactType.Exe;

    public Task<ArtifactTypeDetectionResult> DetectAsync(
        string fileName, Stream contentStream, CancellationToken ct = default)
    {
        if (FailWithContentMismatch)
            return Task.FromResult(
                ArtifactTypeDetectionResult.ContentMismatch(
                    "Test: content mismatch"));
        if (FailWithUnsupported)
            return Task.FromResult(
                ArtifactTypeDetectionResult.Unsupported(
                    "Test: unsupported artifact type"));
        return Task.FromResult(ArtifactTypeDetectionResult.Success(DetectedType));
    }
}
