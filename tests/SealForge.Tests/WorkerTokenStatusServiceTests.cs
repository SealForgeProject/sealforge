using System.Net;
using System.Net.Http.Json;
using SealForge.Application.Dtos;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class WorkerTokenStatusServiceTests
{
    [Fact]
    public async Task GetStatusAsync_DeserializesCurrentWorkerResponse()
    {
        var registeredTokenId = Guid.NewGuid();
        var expected = new HardwareTokenStatusResponse(
            HardwareTokenStatus.Detected,
            ModuleConfigured: true,
            ModuleAvailable: true,
            ConfigurationComplete: true,
            TokenDetected: true,
            TokenLabel: "Test token",
            TokenSerialNumber: "1234",
            TokenCertificateThumbprints: new[] { "AABB", "CCDD" },
            PinSecretFileConfigured: true,
            PinSecretFileExists: true,
            PinSecretFileReadable: true,
            PinSecretFileOwnerOnly: true,
            PinSecretFileHasContent: true,
            Message: "ok",
            CheckedAtUtc: DateTimeOffset.UtcNow,
            Pkcs11Module: new Pkcs11ModuleStatus(Pkcs11ModuleState.Loaded, null, null),
            Token: new HardwareTokenDetails(
                HardwareTokenState.TokenPresent, "Test token", "1234", null),
            SigningReadiness: new SigningReadinessStatus(
                SigningReadinessState.Ready, null, null),
            RegisteredTokenId: registeredTokenId);
        using var client = CreateClient(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(expected)
        });
        var service = new WorkerTokenStatusService(client);

        var result = await service.GetStatusAsync();

        Assert.Equal(HardwareTokenStatus.Detected, result.Status);
        Assert.Equal("Test token", result.TokenLabel);
        // The full certificate inventory round-trips; no single certificate is
        // selected or matched.
        Assert.Equal(new[] { "AABB", "CCDD" }, result.TokenCertificateThumbprints);
        Assert.Equal(Pkcs11ModuleState.Loaded, result.Pkcs11Module?.State);
        Assert.Equal(HardwareTokenState.TokenPresent, result.Token?.State);
        Assert.Equal(SigningReadinessState.Ready, result.SigningReadiness?.State);
        Assert.Equal(registeredTokenId, result.RegisteredTokenId);
    }

    [Fact]
    public async Task GetStatusAsync_NonSuccessResponse_ReturnsUnavailableWithoutServerDetails()
    {
        using var client = CreateClient(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        var service = new WorkerTokenStatusService(client);

        var result = await service.GetStatusAsync();

        Assert.Equal(HardwareTokenStatus.Unavailable, result.Status);
        Assert.True(result.IsTransportFailure);
        Assert.Contains("HTTP 503", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    private static HttpClient CreateClient(
        Func<HttpRequestMessage, HttpResponseMessage> responseFactory)
    {
        return new HttpClient(new StubHandler(responseFactory))
        {
            BaseAddress = new Uri("http://worker.test/")
        };
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responseFactory;

        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responseFactory)
        {
            _responseFactory = responseFactory;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Assert.Equal("/api/v1/token-status", request.RequestUri?.AbsolutePath);
            return Task.FromResult(_responseFactory(request));
        }
    }
}
