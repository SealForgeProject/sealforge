using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Middleware;

namespace SealForge.Tests;

public class BootstrapRedirectMiddlewareTests
{
    [Theory]
    [InlineData("/health")]
    [InlineData("/_blazor")]
    public async Task InfrastructureRoutes_BypassBootstrapRedirect(string path)
    {
        var nextCalled = false;
        var middleware = new BootstrapRedirectMiddleware(_ =>
        {
            nextCalled = true;
            return Task.CompletedTask;
        });
        var context = new DefaultHttpContext();
        context.Request.Path = path;

        await using var db = CreateDatabase("allowed");

        await middleware.InvokeAsync(context, db);

        Assert.True(nextCalled);
        Assert.False(context.Response.Headers.ContainsKey("Location"));
    }

    [Theory]
    [InlineData("GET")]
    [InlineData("POST")]
    public async Task ArbitraryExtensionRoute_DoesNotBypassBootstrapRedirect(string method)
    {
        var nextCalled = false;
        var middleware = new BootstrapRedirectMiddleware(_ =>
        {
            nextCalled = true;
            return Task.CompletedTask;
        });
        var context = new DefaultHttpContext();
        context.Request.Method = method;
        context.Request.Path = "/actions/import.json";

        await using var db = CreateDatabase("extension-route");

        await middleware.InvokeAsync(context, db);

        Assert.False(nextCalled);
        Assert.Equal("/login", context.Response.Headers.Location);
    }

    [Theory]
    [InlineData("/SealForge.Web.styles.css", "text/css")]
    [InlineData("/Components/Layout/ReconnectModal.razor.js", "text/javascript")]
    public async Task RealStaticAssets_AreServedBeforeBootstrapRedirect(
        string path,
        string expectedMediaType)
    {
        using var factory = CreateFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });

        using var response = await client.GetAsync(path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(expectedMediaType, response.Content.Headers.ContentType?.MediaType);
        Assert.True(response.Content.Headers.ContentLength > 0);
    }

    [Fact]
    public async Task FingerprintedReconnectAssets_FromRenderedApp_AreServedDuringBootstrap()
    {
        using var factory = CreateFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });

        using var pageResponse = await client.GetAsync("/login");
        var html = await pageResponse.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, pageResponse.StatusCode);

        var cssPath = Regex.Match(
            html,
            "href=\"(?<path>[^\"]*SealForge\\.Web\\.[^\"]*\\.styles\\.css)\"")
            .Groups["path"].Value;
        var scriptPath = Regex.Match(
            html,
            "src=\"(?<path>[^\"]*Components/Layout/ReconnectModal\\.[^\"]*\\.razor\\.js)\"")
            .Groups["path"].Value;

        Assert.NotEmpty(cssPath);
        Assert.NotEmpty(scriptPath);

        using var cssResponse = await client.GetAsync(cssPath);
        using var scriptResponse = await client.GetAsync(scriptPath);

        Assert.Equal(HttpStatusCode.OK, cssResponse.StatusCode);
        Assert.Equal("text/css", cssResponse.Content.Headers.ContentType?.MediaType);
        Assert.Equal(HttpStatusCode.OK, scriptResponse.StatusCode);
        Assert.Equal("text/javascript", scriptResponse.Content.Headers.ContentType?.MediaType);
    }

    private static SealForgeDbContext CreateDatabase(string prefix)
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"setup-{prefix}-{Guid.NewGuid():N}")
            .Options;
        return new SealForgeDbContext(options);
    }

    private static WebApplicationFactory<Program> CreateFactory()
    {
        var dbName = $"setup-assets-{Guid.NewGuid():N}";
        return new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("environment", "IntegrationTest");
                builder.UseStaticWebAssets();
                builder.UseSetting(
                    "HealthChecks:DataProtectionKeysPath",
                    Path.Combine(Path.GetTempPath(), $"sealforge-asset-dp-{dbName}"));
                builder.UseSetting(
                    "HealthChecks:ArtifactStoragePath",
                    Path.Combine(Path.GetTempPath(), $"sealforge-asset-artifacts-{dbName}"));

                builder.ConfigureServices(services =>
                {
                    var efExtensions = services
                        .Where(descriptor => descriptor.ServiceType.FullName?.Contains("DbContextOptionsExtension") == true)
                        .ToList();
                    foreach (var extension in efExtensions)
                        services.Remove(extension);

                    services.RemoveAll<SealForgeDbContext>();
                    services.RemoveAll<DbContextOptions<SealForgeDbContext>>();
                    services.RemoveAll<DbContextOptions>();

                    var options = new DbContextOptionsBuilder<SealForgeDbContext>()
                        .UseSealForgeInMemoryDatabase(dbName)
                        .Options;
                    services.AddScoped(_ => new SealForgeDbContext(options));
                });
            });
    }
}
