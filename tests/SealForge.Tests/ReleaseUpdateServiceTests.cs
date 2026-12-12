using System.Net;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class ReleaseUpdateServiceTests
{
    private const string ReleaseUrl = "https://github.com/SealForgeProject/sealforge/releases/tag/v99.0.0";

    [Fact]
    public async Task NewerStableRelease_IsReported()
    {
        var service = CreateService(_ => ReleaseResponse("v99.0.0", ReleaseUrl));

        await service.RefreshAsync(CancellationToken.None);

        Assert.True(service.Current.IsUpdateAvailable);
        Assert.Equal("v99.0.0", service.Current.LatestVersion);
        Assert.Equal(ReleaseUrl, service.Current.ReleaseUrl);
    }

    [Fact]
    public async Task SameVersion_IsNotReported()
    {
        var service = CreateService(_ => ReleaseResponse(ProductVersion.Value, ReleaseUrl));

        await service.RefreshAsync(CancellationToken.None);

        Assert.False(service.Current.IsUpdateAvailable);
    }

    [Fact]
    public async Task OlderVersion_IsNotReported()
    {
        var service = CreateService(_ => ReleaseResponse("v0.0.1", ReleaseUrl));

        await service.RefreshAsync(CancellationToken.None);

        Assert.False(service.Current.IsUpdateAvailable);
    }

    [Fact]
    public async Task PrereleaseTag_IsNotReported()
    {
        var service = CreateService(_ => ReleaseResponse("v99.0.0-rc.1", ReleaseUrl));

        await service.RefreshAsync(CancellationToken.None);

        Assert.False(service.Current.IsUpdateAvailable);
    }

    [Fact]
    public async Task NonGitHubReleaseUrl_IsNotReported()
    {
        var service = CreateService(_ =>
            ReleaseResponse("v99.0.0", "https://example.com/releases/tag/v99.0.0"));

        await service.RefreshAsync(CancellationToken.None);

        Assert.False(service.Current.IsUpdateAvailable);
    }

    [Fact]
    public async Task NetworkFailure_IsSilent()
    {
        var service = CreateService(_ => throw new HttpRequestException("offline"));

        await service.RefreshAsync(CancellationToken.None);

        Assert.False(service.Current.IsUpdateAvailable);
    }

    [Fact]
    public async Task NonSuccessStatus_IsSilent()
    {
        var service = CreateService(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));

        await service.RefreshAsync(CancellationToken.None);

        Assert.False(service.Current.IsUpdateAvailable);
    }

    private static ReleaseUpdateService CreateService(
        Func<HttpRequestMessage, HttpResponseMessage> response) =>
        new(new StubHttpClientFactory(new StubHandler(response)),
            NullLogger<ReleaseUpdateService>.Instance);

    private static HttpResponseMessage ReleaseResponse(string tag, string url) =>
        new(HttpStatusCode.OK)
        {
            Content = new StringContent(
                $$"""{"tag_name":"{{tag}}","html_url":"{{url}}"}""",
                Encoding.UTF8,
                "application/json")
        };

    private sealed class StubHandler(
        Func<HttpRequestMessage, HttpResponseMessage> response) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Task.FromResult(response(request));
    }

    private sealed class StubHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) =>
            new(handler, disposeHandler: false)
            {
                BaseAddress = new Uri("https://api.github.com/")
            };
    }
}
