using System.Net;
using System.Net.Http.Json;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Dtos;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class TokenHealthProviderTests
{
    [Fact]
    public async Task GetTokenHealthAsync_ReachableWorkerModuleFailure_DoesNotBecomeTransportFailure()
    {
        var workerStatus = HardwareTokenStatusResponse.Unavailable(
            "Worker status endpoint returned an unexpected response.") with
        {
            ModuleConfigured = true,
            ConfigurationComplete = true,
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.PresentButNotLoadable,
                Pkcs11ModuleFailureCode.InitializationFailed,
                "PKCS#11 module initialization failed."),
            Token = new HardwareTokenDetails(
                HardwareTokenState.NotQueried,
                null,
                null,
                "PKCS#11 module initialization failed."),
            RegisteredTokenId = Guid.NewGuid(),
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "PKCS11_MODULE_MISSING_UNLOADABLE",
                "PKCS#11 module initialization failed.")
        };

        await using var db = CreateDbContext();
        await db.Database.EnsureCreatedAsync();
        using var client = new HttpClient(new StubHandler(workerStatus))
        {
            BaseAddress = new Uri("http://worker.test/")
        };
        var provider = new TokenHealthProvider(new WorkerTokenStatusService(client), db);

        var snapshots = await provider.GetTokenHealthAsync();
        var snapshot = snapshots[0];

        Assert.True(snapshot.EndpointReachable);
        Assert.Null(snapshot.UnreachableMessage);
        Assert.Equal(Pkcs11ModuleState.PresentButNotLoadable, snapshot.Pkcs11Module?.State);
        Assert.Equal(Pkcs11ModuleFailureCode.InitializationFailed, snapshot.Pkcs11Module?.FailureCode);
        Assert.Equal(HardwareTokenState.NotQueried, snapshot.Token?.State);
        // Token registration is the real DB identity — PIN warnings key off it.
        Assert.True(snapshot.TokenRegistered);
    }

    [Fact]
    public async Task GetTokenHealthAsync_OldWorkerPayload_KeepsStructuredFieldsUnknownAndUnregistered()
    {
        const string oldWorkerPayload = """
            {
              "status": "Detected",
              "moduleConfigured": true,
              "moduleAvailable": true,
              "configurationComplete": true,
              "tokenDetected": true,
              "tokenLabel": "Test token",
              "tokenSerialNumber": "1234",
              "tokenCertificateThumbprints": [],
              "tokenCertificateThumbprint": null,
              "configuredCertificateThumbprint": "AABB",
              "certificateThumbprintMatches": true,
              "pinSecretFileConfigured": true,
              "pinSecretFileExists": true,
              "pinSecretFileReadable": true,
              "pinSecretFileOwnerOnly": true,
              "pinSecretFileHasContent": true,
              "message": "ok",
              "checkedAtUtc": "2026-08-03T12:00:00+00:00",
              "pinConfigured": true,
              "toolsReady": true,
              "tools": {
                "jsignAvailable": true,
                "verificationAvailable": true
              },
              "timestampReachable": true,
              "timestampUrl": null,
              "signingCertificate": null,
              "lockedInstances": []
            }
            """;

        await using var db = CreateDbContext();
        await db.Database.EnsureCreatedAsync();
        using var client = new HttpClient(new RawPayloadHandler(oldWorkerPayload))
        {
            BaseAddress = new Uri("http://worker.test/")
        };
        var provider = new TokenHealthProvider(new WorkerTokenStatusService(client), db);

        var snapshots = await provider.GetTokenHealthAsync();
        var snapshot = snapshots[0];

        Assert.True(snapshot.EndpointReachable);
        Assert.Null(snapshot.Pkcs11Module);
        Assert.Null(snapshot.Token);
        Assert.Null(snapshot.SigningReadiness);
        // A payload without registered token identity is unregistered, never
        // treated as a configured (previously certificate-matched) token.
        Assert.False(snapshot.TokenRegistered);
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"token-health-provider-{Guid.NewGuid():N}")
            .Options;
        return new SealForgeDbContext(options);
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly HardwareTokenStatusResponse _response;

        public StubHandler(HardwareTokenStatusResponse response)
        {
            _response = response;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Assert.Equal("/api/v1/token-status", request.RequestUri?.AbsolutePath);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(_response)
            });
        }
    }

    private sealed class RawPayloadHandler : HttpMessageHandler
    {
        private readonly string _payload;

        public RawPayloadHandler(string payload)
        {
            _payload = payload;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Assert.Equal("/api/v1/token-status", request.RequestUri?.AbsolutePath);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(_payload, Encoding.UTF8, "application/json")
            });
        }
    }
}
