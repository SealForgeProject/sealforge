using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Domain.Security;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Auth;
using Testcontainers.PostgreSql;
using Xunit;

namespace SealForge.Tests;

/// <summary>
/// REST API contract tests for VSTO bundle submission: the real artifact type
/// detector and VSTO preflight run in the HTTP pipeline, so malformed bundles,
/// missing permission opt-in and the capability advertisement are exercised
/// end-to-end at the API boundary.
/// </summary>
public sealed class VstoApiIntegrationTests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container;
    private WebApplicationFactory<Program> _factory = null!;
    private string _plaintextKey = null!;
    private string _tempDir = null!;
    private Guid _vstoPermissionId;
    private Guid _nonVstoPermissionId;
    private Guid _certificateId;

    public VstoApiIntegrationTests()
    {
        _container = PostgreSqlFixture.CreateContainer();
    }

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        var dbOptions = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseNpgsql(_container.GetConnectionString())
            .Options;

        _plaintextKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var prefix = _plaintextKey[..10];
        var hash = new ApiKeyHasher().Hash(_plaintextKey);

        _tempDir = Path.Combine(Path.GetTempPath(), "sf_vsto_api_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);

        _factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("environment", "IntegrationTest");
                builder.ConfigureServices(services =>
                {
                    foreach (var descriptor in services
                                 .Where(d => d.ServiceType == typeof(SealForgeDbContext)
                                             || d.ServiceType == typeof(DbContextOptions<SealForgeDbContext>)
                                             || d.ServiceType == typeof(DbContextOptions))
                                 .ToList())
                    {
                        services.Remove(descriptor);
                    }

                    services.AddScoped<SealForgeDbContext>(_ => new SealForgeDbContext(dbOptions));

                    var rateDesc = services.SingleOrDefault(d => d.ServiceType == typeof(IApiClientRateLimiter));
                    if (rateDesc != null) services.Remove(rateDesc);
                    services.AddSingleton<IApiClientRateLimiter>(new TestPermissiveRateLimiter());

                    var storageDesc = services.SingleOrDefault(d => d.ServiceType == typeof(IArtifactStorage));
                    if (storageDesc != null) services.Remove(storageDesc);
                    services.AddSingleton<IArtifactStorage>(new TestArtifactStorage(_tempDir));

                    // Keep the real ArtifactTypeDetector registered by Program: these
                    // tests must exercise the real VSTO detection and preflight path.

                    var retentionHosted = services
                        .Where(d => d.ServiceType == typeof(IHostedService) &&
                                    d.ImplementationType?.Name.Contains("ArtifactRetentionService") == true)
                        .ToList();
                    foreach (var descriptor in retentionHosted) services.Remove(descriptor);
                });
            });

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        db.Database.EnsureCreated();

        var apiClient = new ApiClient(
            "vsto-api-test-client",
            prefix,
            hash,
            scopes: $"{ApiScope.Submit.GetName()};{ApiScope.Status.GetName()};{ApiScope.Download.GetName()}");
        db.ApiClients.Add(apiClient);

        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token, "VSTO-API");
        var certificate2 = SigningTestInventory.Certificate(token, "VSTO-API-2");
        var vstoPermission = new SigningAssignment("vsto-enabled");
        vstoPermission.Configure(
            "vsto-enabled", null, apiClient.Id, certificate.Id, enabled: true, supportsVsto: true);
        var nonVstoPermission = new SigningAssignment("vsto-disabled");
        nonVstoPermission.Configure(
            "vsto-disabled", null, apiClient.Id, certificate2.Id, enabled: true, supportsVsto: false);
        db.AddRange(token, certificate, certificate2, vstoPermission, nonVstoPermission);
        db.SaveChanges();

        _vstoPermissionId = vstoPermission.Id;
        _nonVstoPermissionId = nonVstoPermission.Id;
        _certificateId = certificate.Id;
    }

    public async Task DisposeAsync()
    {
        _factory?.Dispose();
        await _container.DisposeAsync();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [Fact]
    public async Task SigningPermissions_AdvertiseSupportsVstoAndCapabilityHeader()
    {
        var client = CreateAuthenticatedClient();

        var response = await client.GetAsync("/api/v1/signing-permissions");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("v1", response.Headers.GetValues("SealForge-Vsto-Signing").Single());
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var entries = document.RootElement.EnumerateArray().ToList();
        Assert.Equal(2, entries.Count);
        var enabled = entries.Single(e => e.GetProperty("assignmentId").GetGuid() == _vstoPermissionId);
        Assert.True(enabled.GetProperty("supportsVsto").GetBoolean());
        var disabled = entries.Single(e => e.GetProperty("assignmentId").GetGuid() == _nonVstoPermissionId);
        Assert.False(disabled.GetProperty("supportsVsto").GetBoolean());
    }

    [Fact]
    public async Task SubmitVstoBundle_WithVstoEnabledPermission_QueuesVstoJob()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();

        var response = await SubmitAsync(zipPath, _vstoPermissionId);

        var body = await response.Content.ReadAsStringAsync();
        Assert.True(response.StatusCode == HttpStatusCode.Created, body);
        using var document = JsonDocument.Parse(body);
        Assert.Equal("Vsto", document.RootElement.GetProperty("artifactType").GetString());
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var job = db.SigningJobs.Single();
        Assert.Equal(ArtifactType.Vsto, job.ArtifactType);
        Assert.Equal("bundle.vsto.zip", job.FileName);
        Assert.Equal(SigningJobStatus.Queued, job.Status);
        Assert.Equal(_vstoPermissionId, job.SigningAssignmentId);
        Assert.Equal(_certificateId, job.TokenCertificateId);
    }

    [Fact]
    public async Task SubmitVstoBundle_WithoutVstoOptIn_Returns403AndCreatesNoJob()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();

        var response = await SubmitAsync(zipPath, _nonVstoPermissionId);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("VSTO signing is not enabled", body);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
    }

    [Fact]
    public async Task SubmitInvalidVstoZip_Returns400AndCreatesNoJob()
    {
        var badPath = Path.Combine(_tempDir, "broken.vsto.zip");
        await File.WriteAllBytesAsync(badPath, "<not-a-zip />"u8.ToArray());

        var response = await SubmitAsync(badPath, _vstoPermissionId);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
    }

    [Fact]
    public async Task SubmitPlainZip_Returns415UnsupportedArtifactType()
    {
        await using var fixture = await VstoTestFixture.CreateAsync();
        var zipPath = fixture.CreateBundle();
        var plainZipPath = Path.Combine(_tempDir, "bundle.zip");
        File.Copy(zipPath, plainZipPath, overwrite: true);

        var response = await SubmitAsync(plainZipPath, _vstoPermissionId);

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        Assert.Empty(db.SigningJobs);
    }

    private HttpClient CreateAuthenticatedClient()
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", _plaintextKey);
        return client;
    }

    private async Task<HttpResponseMessage> SubmitAsync(string artifactPath, Guid assignmentId)
    {
        var client = CreateAuthenticatedClient();
        var bytes = await File.ReadAllBytesAsync(artifactPath);
        var artifact = new ByteArrayContent(bytes);
        artifact.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        var form = new MultipartFormDataContent();
        form.Add(new StringContent(assignmentId.ToString()), "assignmentId");
        form.Add(artifact, "artifact", Path.GetFileName(artifactPath));
        return await client.PostAsync("/api/v1/jobs", form);
    }
}
