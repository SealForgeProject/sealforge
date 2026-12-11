using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Tests;

public sealed class SetLanguageEndpointTests
{
    [Theory]
    [InlineData("https://evil.example/phish")]
    [InlineData("//evil.example/phish")]
    [InlineData("/\\evil.example/phish")]
    [InlineData("javascript:alert(1)")]
    public async Task ExternalReturnUrl_IsRejected(string returnUrl)
    {
        using var factory = CreateFactory();
        using var client = CreateClient(factory);

        using var response = await client.GetAsync(
            $"/set-language?culture=tr&returnUrl={Uri.EscapeDataString(returnUrl)}");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/", response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task LocalReturnUrl_IsPreservedAndLanguageCookieIsSet()
    {
        using var factory = CreateFactory();
        using var client = CreateClient(factory);

        using var response = await client.GetAsync(
            "/set-language?culture=tr&returnUrl=%2Flogin%3Freason%3Dsession-ended");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/login?reason=session-ended", response.Headers.Location?.OriginalString);

        var setCookie = Assert.Single(response.Headers.GetValues("Set-Cookie"));
        Assert.Contains("SealForge.Language=tr", setCookie, StringComparison.Ordinal);
        Assert.Contains("httponly", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("max-age=31536000", setCookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task InvalidCulture_FallsBackToEnglish()
    {
        using var factory = CreateFactory();
        using var client = CreateClient(factory);

        using var response = await client.GetAsync("/set-language?culture=bogus&returnUrl=/dashboard");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/dashboard", response.Headers.Location?.OriginalString);

        var setCookie = Assert.Single(response.Headers.GetValues("Set-Cookie"));
        Assert.Contains("SealForge.Language=en", setCookie, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoginPage_UsesLanguageCookieForStaticLabels()
    {
        using var factory = CreateFactory();
        using var client = CreateClient(factory);

        var englishRequest = new HttpRequestMessage(HttpMethod.Get, "/login");
        using var englishResponse = await client.SendAsync(englishRequest);
        var englishHtml = WebUtility.HtmlDecode(await englishResponse.Content.ReadAsStringAsync());
        Assert.Contains("First administrator required", englishHtml, StringComparison.Ordinal);

        var turkishRequest = new HttpRequestMessage(HttpMethod.Get, "/login");
        turkishRequest.Headers.Add("Cookie", "SealForge.Language=tr");
        using var turkishResponse = await client.SendAsync(turkishRequest);
        var turkishHtml = WebUtility.HtmlDecode(await turkishResponse.Content.ReadAsStringAsync());
        Assert.Contains("İlk yönetici gerekli", turkishHtml, StringComparison.Ordinal);
        Assert.Contains("lang=\"tr\"", turkishHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("First administrator required", turkishHtml, StringComparison.Ordinal);
        Assert.Contains("lang=\"en\"", englishHtml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HttpsLanguageCookie_IsSecure()
    {
        using var factory = CreateFactory();
        using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });
        client.BaseAddress = new Uri("https://localhost/");

        using var response = await client.GetAsync("/set-language?culture=tr&returnUrl=/login");

        var setCookie = Assert.Single(response.Headers.GetValues("Set-Cookie"));
        Assert.Contains("secure", setCookie, StringComparison.OrdinalIgnoreCase);
    }

    private static HttpClient CreateClient(WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });

    private static WebApplicationFactory<Program> CreateFactory()
    {
        var databaseName = $"set-language-{Guid.NewGuid():N}";
        var dataProtectionPath = Path.Combine(
            Path.GetTempPath(),
            $"sealforge-set-language-dp-{databaseName}");
        var artifactStoragePath = Path.Combine(
            Path.GetTempPath(),
            $"sealforge-set-language-artifacts-{databaseName}");
        Directory.CreateDirectory(dataProtectionPath);
        Directory.CreateDirectory(artifactStoragePath);

        return new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseSetting("environment", "IntegrationTest");
                builder.UseSetting("HealthChecks:DataProtectionKeysPath", dataProtectionPath);
                builder.UseSetting("HealthChecks:ArtifactStoragePath", artifactStoragePath);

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
                        .UseInMemoryDatabase(databaseName)
                        .Options;
                    services.AddScoped(_ => new SealForgeDbContext(options));
                });
            });
    }
}
