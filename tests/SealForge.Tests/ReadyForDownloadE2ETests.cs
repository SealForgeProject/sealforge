using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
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

[CollectionDefinition(nameof(RfdColl), DisableParallelization = true)]
public class RfdColl { }

[Collection(nameof(RfdColl))]
public class ReadyForDownloadE2ETests : IAsyncLifetime
{
    private readonly PostgreSqlContainer _container;
    private WebApplicationFactory<Program> _factory = null!;
    private string _plaintextKey = null!;
    private Guid _assignmentId;
    private string _tempDir = null!;
    private static readonly byte[] _artifactBytes = { 0x4D, 0x5A, 0x90, 0x00 };

    public ReadyForDownloadE2ETests() { _container = PostgreSqlFixture.CreateContainer(); }

    public async Task InitializeAsync()
    {
        await _container.StartAsync();
        var cs = _container.GetConnectionString();
        using (var ic = new SealForgeDbContext(new DbContextOptionsBuilder<SealForgeDbContext>().UseNpgsql(cs).Options))
            await ic.Database.EnsureCreatedAsync();
        _plaintextKey = "sf_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var hash = new ApiKeyHasher().Hash(_plaintextKey);
        _tempDir = Path.Combine(Path.GetTempPath(), "sf_e2e_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        var s = new E2EArtifactStorage(_tempDir);

        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("environment", "IntegrationTest");
            b.ConfigureServices(svcs =>
            {
                foreach (var t in new[] { typeof(SealForgeDbContext), typeof(DbContextOptions<SealForgeDbContext>), typeof(DbContextOptions) })
                { var r = svcs.SingleOrDefault(d => d.ServiceType == t); if (r != null) svcs.Remove(r); }
                svcs.AddDbContext<SealForgeDbContext>(o => o.UseNpgsql(cs));
                var rd = svcs.SingleOrDefault(d => d.ServiceType == typeof(IApiClientRateLimiter)); if (rd != null) svcs.Remove(rd);
                svcs.AddSingleton<IApiClientRateLimiter>(new TestPermissiveRateLimiter());
                var sd = svcs.SingleOrDefault(d => d.ServiceType == typeof(IArtifactStorage)); if (sd != null) svcs.Remove(sd);
                svcs.AddSingleton<IArtifactStorage>(s);
                var dd = svcs.SingleOrDefault(d => d.ServiceType == typeof(IArtifactTypeDetector)); if (dd != null) svcs.Remove(dd);
                svcs.AddSingleton<IArtifactTypeDetector>(new TestArtifactTypeDetector());
                // Remove ArtifactRetentionService — hosted service + singleton interface
                var rh = svcs.Where(d => d.ServiceType == typeof(IHostedService) || d.ServiceType == typeof(IArtifactRetentionService)).ToList();
                foreach (var d in rh) svcs.Remove(d);
            });
        });

        using (var sc = _factory.Services.CreateScope())
        {
            var db = sc.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var client = new ApiClient(
                "e2e",
                _plaintextKey[..10],
                hash,
                scopes: $"{ApiScope.Submit.GetName()};{ApiScope.Status.GetName()};{ApiScope.Download.GetName()}");
            db.ApiClients.Add(client);
            // Explicit signing permission: the API submit contract needs a real enrolled
            // certificate and a permission owned by this client.
            var token = SigningTestInventory.Token();
            var certificate = SigningTestInventory.Certificate(token, "E2E");
            var permission = SigningTestInventory.Permission(certificate, apiClientId: client.Id);
            db.AddRange(token, certificate, permission);
            await db.SaveChangesAsync();
            _assignmentId = permission.Id;
        }
    }

    public async Task DisposeAsync() { _factory?.Dispose(); await _container.DisposeAsync(); if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, true); }

    HttpClient AC() { var c = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false }); c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _plaintextKey); return c; }

    MultipartFormDataContent MP(string fn = "test.exe", string? cid = null) { var ac = new ByteArrayContent(_artifactBytes); ac.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream"); var f = new MultipartFormDataContent(); f.Add(new StringContent(_assignmentId.ToString()), "assignmentId"); f.Add(ac, "artifact", fn); if (cid != null) f.Add(new StringContent(cid), "clientCorrelationId"); return f; }

    async Task<Guid> SUB(HttpClient c, string? cid = null) { var r = await c.PostAsync("/api/v1/jobs", MP(cid: cid)); Assert.Equal(HttpStatusCode.Created, r.StatusCode); var b = await r.Content.ReadFromJsonAsync<SigningJobStatusResponse>(); return b!.JobId; }

    async Task PIPELINE(Guid jid, string oref)
    {
        // Step 1: Queued → Processing (separate scope to avoid tracking issues)
        using (var sc = _factory.Services.CreateScope())
        {
            var db = sc.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var job = await db.SigningJobs.SingleAsync(j => j.Id == jid);
            if (job.Status == SigningJobStatus.Queued)
            {
                job.StartProcessing();
                await db.SaveChangesAsync();
            }
        }

        // Step 2: Processing → ReadyForDownload (fresh scope, fresh entity)
        using (var sc = _factory.Services.CreateScope())
        {
            var db = sc.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var job = await db.SigningJobs.SingleAsync(j => j.Id == jid);

            if (job.Status != SigningJobStatus.Processing)
                throw new InvalidOperationException($"Expected Processing, got {job.Status}");

            typeof(SigningJob).GetField("_signSucceeded", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(job, true);
            typeof(SigningJob).GetField("_timestampSucceeded", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(job, true);
            typeof(SigningJob).GetField("_verifySucceeded", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(job, true);
            job.RecordSignSuccess(); job.RecordTimestampSuccess(); job.RecordVerifySuccess();
            job.MarkReadyForDownload(oref);
            await db.SaveChangesAsync();
        }
    }

    async Task<string> SO(string fn = "signed.exe") { var s = (E2EArtifactStorage)_factory.Services.GetRequiredService<IArtifactStorage>(); var b = "SIGNED_BY_FAKE_PROVIDER_"u8.ToArray(); await using var ms = new MemoryStream(b); return await s.StoreStreamAsync(ms, "output", fn); }

    [Fact] public async Task E2E_FullFlow()
    {
        var c = AC(); var cid = "e2e-"+Guid.NewGuid().ToString("N")[..8];
        var sr = await c.PostAsync("/api/v1/jobs", MP(cid: cid));
        Assert.Equal(HttpStatusCode.Created, sr.StatusCode);
        var sb = await sr.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        var jid = sb!.JobId; Assert.Equal("Queued", sb.Status);
        var s1 = await c.GetAsync($"/api/v1/jobs/{jid}");
        Assert.Equal("Queued", (await s1.Content.ReadFromJsonAsync<SigningJobStatusResponse>())!.Status);
        var oref = await SO("test_signed.exe"); await PIPELINE(jid, oref);
        var s2 = await c.GetAsync($"/api/v1/jobs/{jid}");
        var b2 = await s2.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.Equal("ReadyForDownload", b2!.Status); Assert.NotNull(b2.CompletedAt);
        var dl = await c.GetAsync($"/api/v1/jobs/{jid}/download");
        Assert.Equal(HttpStatusCode.OK, dl.StatusCode);
        Assert.Equal("application/octet-stream", dl.Content.Headers.ContentType?.MediaType);
        var bytes = await dl.Content.ReadAsByteArrayAsync();
        Assert.Equal("SIGNED_BY_FAKE_PROVIDER_", Encoding.UTF8.GetString(bytes));
    }

    [Fact] public async Task JobEventLifecycle()
    {
        var c = AC(); var jid = await SUB(c); var oref = await SO(); await PIPELINE(jid, oref);
        var dl = await c.GetAsync($"/api/v1/jobs/{jid}/download"); Assert.Equal(HttpStatusCode.OK, dl.StatusCode);
        using var sc = _factory.Services.CreateScope();
        var db = sc.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var job = await db.SigningJobs.Include(j => j.Events).SingleAsync(j => j.Id == jid);
        var types = job.Events.OrderBy(e => e.OccurredAt).Select(e => e.EventType).ToList();
        Assert.Contains("Enqueued", types); Assert.Contains("ProcessingStarted", types);
        Assert.Contains("Signed", types); Assert.Contains("Timestamped", types);
        Assert.Contains("Verified", types); Assert.Contains("ReadyForDownload", types);
        Assert.Contains("Downloaded", types);
    }

    [Fact] public async Task Download_Queued_Forbidden() { var c = AC(); var r = await c.GetAsync($"/api/v1/jobs/{await SUB(c)}/download"); Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode); }

    [Fact] public async Task Download_ReadyForDownload_Ok()
    {
        var c = AC(); var jid = await SUB(c); var oref = await SO("my.exe"); await PIPELINE(jid, oref);
        var dl = await c.GetAsync($"/api/v1/jobs/{jid}/download");
        Assert.Equal(HttpStatusCode.OK, dl.StatusCode); Assert.Equal("test.exe", dl.Content.Headers.ContentDisposition?.FileName);
    }

    [Fact] public async Task Download_SetsDownloadedAt()
    {
        var c = AC(); var jid = await SUB(c); var oref = await SO(); await PIPELINE(jid, oref);
        await c.GetAsync($"/api/v1/jobs/{jid}/download");
        using var sc = _factory.Services.CreateScope(); var db = sc.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var job = await db.SigningJobs.SingleAsync(j => j.Id == jid);
        Assert.NotNull(job.DownloadedAt); Assert.NotNull(job.ArtifactExpiresAt);
        var audit = await db.AuditEvents.SingleAsync(e =>
            e.EventType == AuditEventTypes.ArtifactDownload && e.JobId == jid);
        Assert.Equal(AuditOutcomes.Success, audit.Outcome);
        Assert.Equal(AuditActorTypes.ApiClient, audit.ActorType);
        Assert.NotNull(audit.ActorApiClientId);
        Assert.Null(audit.ActorUserId);
        Assert.Contains("\"source\":\"api\"", audit.SanitizedData, StringComparison.Ordinal);
    }

    [Fact] public async Task Download_StillDownloadable() { var c = AC(); var jid = await SUB(c); var oref = await SO(); await PIPELINE(jid, oref); Assert.Equal(HttpStatusCode.OK, (await c.GetAsync($"/api/v1/jobs/{jid}/download")).StatusCode); Assert.Equal(HttpStatusCode.OK, (await c.GetAsync($"/api/v1/jobs/{jid}/download")).StatusCode); using var sc = _factory.Services.CreateScope(); var db = sc.ServiceProvider.GetRequiredService<SealForgeDbContext>(); Assert.Equal(2, await db.AuditEvents.CountAsync(e => e.EventType == AuditEventTypes.ArtifactDownload && e.JobId == jid)); }

    [Fact] public async Task Download_Unknown_NotFound() { Assert.Equal(HttpStatusCode.NotFound, (await AC().GetAsync($"/api/v1/jobs/{Guid.NewGuid()}/download")).StatusCode); }

    [Fact] public async Task Download_NoApiKey_Unauthorized() { var c = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false }); Assert.Equal(HttpStatusCode.Unauthorized, (await c.GetAsync($"/api/v1/jobs/{Guid.NewGuid()}/download")).StatusCode); }

    [Fact] public async Task Status_FailureReason()
    {
        var c = AC(); var jid = await SUB(c);
        using (var sc = _factory.Services.CreateScope()) { var db = sc.ServiceProvider.GetRequiredService<SealForgeDbContext>(); var j = await db.SigningJobs.SingleAsync(j => j.Id == jid); j.StartProcessing(); await db.SaveChangesAsync(); await db.Entry(j).ReloadAsync(); j.RecordSignFailure("Malware detected"); await db.SaveChangesAsync(); }
        var s = await c.GetAsync($"/api/v1/jobs/{jid}"); var b = await s.Content.ReadFromJsonAsync<SigningJobStatusResponse>();
        Assert.Equal("Failed", b!.Status); Assert.Contains("Malware detected", b.FailureReason);
    }

    [Fact] public async Task ClientPolling()
    {
        var c = AC(); var jid = await SUB(c);
        Assert.Equal("Queued", (await (await c.GetAsync($"/api/v1/jobs/{jid}")).Content.ReadFromJsonAsync<SigningJobStatusResponse>())!.Status);
        var oref = await SO(); await PIPELINE(jid, oref);
        Assert.Equal("ReadyForDownload", (await (await c.GetAsync($"/api/v1/jobs/{jid}")).Content.ReadFromJsonAsync<SigningJobStatusResponse>())!.Status);
        Assert.Equal(HttpStatusCode.OK, (await c.GetAsync($"/api/v1/jobs/{jid}/download")).StatusCode);
    }
}

internal class E2EArtifactStorage : IArtifactStorage
{
    private readonly string _bd; private readonly Dictionary<string, byte[]> _st = new(); private int _ctr;
    public E2EArtifactStorage(string bd) { _bd = bd; Directory.CreateDirectory(bd); }
    public Task<string> StoreInputAsync(Stream s, string fn, CancellationToken ct = default) { var r = $"input/e2e-{Interlocked.Increment(ref _ctr):000}_{fn}"; var tp = Path.Combine(_bd, r); Directory.CreateDirectory(Path.GetDirectoryName(tp)!); using var fs = File.Create(tp); s.CopyTo(fs); return Task.FromResult(r); }
    public Task<string> PrepareForProcessingAsync(string ar, CancellationToken ct = default) { var p = Path.Combine(_bd, ar); if (!File.Exists(p)) throw new FileNotFoundException(ar); return Task.FromResult(p); }
    public Task<string> StoreAsync(string sp, string cat, CancellationToken ct = default) { var r = $"{cat}/e2e-{Interlocked.Increment(ref _ctr):000}"; _st[r] = File.ReadAllBytes(sp); return Task.FromResult(r); }
    public async Task<string> StoreStreamAsync(Stream s, string cat, string fn) { var r = $"{cat}/e2e-{Interlocked.Increment(ref _ctr):000}_{fn}"; using var ms = new MemoryStream(); await s.CopyToAsync(ms); _st[r] = ms.ToArray(); return r; }
    public Task<Stream> RetrieveAsync(string ar, CancellationToken ct = default) { if (_st.TryGetValue(ar, out var b)) return Task.FromResult<Stream>(new MemoryStream(b)); var path = Path.Combine(_bd, ar); if (File.Exists(path)) return Task.FromResult<Stream>(File.OpenRead(path)); throw new InvalidOperationException($"Not found: {ar}"); }
    public Task DeleteAsync(string ar, CancellationToken ct = default) { _st.Remove(ar); return Task.CompletedTask; }
    public Task DeleteInputAsync(string ip, CancellationToken ct = default) { if (File.Exists(ip)) File.Delete(ip); return Task.CompletedTask; }
    public Task<long> GetAvailableFreeSpaceAsync(CancellationToken ct = default) => Task.FromResult(long.MaxValue);
}
