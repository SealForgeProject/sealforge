using System.Net;
using System.Net.Http.Json;
using SealForge.Application.Dtos;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class Pkcs11ModuleCandidatesServiceTests
{
    [Fact]
    public async Task GetModuleCandidates_UsesWorkerDiscoveryRoute()
    {
        string? requestedPath = null;
        var service = new WorkerTokenSlotsService(new HttpClient(new StubHandler(request =>
        {
            requestedPath = request.RequestUri?.AbsolutePath;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new Pkcs11ModuleCandidatesResponse(
                    ["/usr/lib/pkcs11/vendor-a.so", "/usr/lib/pkcs11/vendor-b.so"],
                    DateTimeOffset.UtcNow,
                    ["/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"]))
            };
        }))
        {
            BaseAddress = new Uri("http://worker.test/")
        });

        var result = await service.GetModuleCandidatesAsync();

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal(
            ["/usr/lib/pkcs11/vendor-a.so", "/usr/lib/pkcs11/vendor-b.so"],
            result.Paths);
        Assert.Equal(
            ["/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"],
            result.BundledPaths);
        Assert.Equal("/api/v1/pkcs11-module-candidates", requestedPath);
    }

    [Fact]
    public async Task GetModuleCandidates_WorkerFailure_ReturnsFailure()
    {
        var service = new WorkerTokenSlotsService(new HttpClient(new StubHandler(
            _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)))
        {
            BaseAddress = new Uri("http://worker.test/")
        });

        var result = await service.GetModuleCandidatesAsync();

        Assert.False(result.Succeeded);
        Assert.Empty(result.Paths);
        Assert.Contains("HTTP 503", result.Error);
    }

    private sealed class StubHandler(
        Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }
}
