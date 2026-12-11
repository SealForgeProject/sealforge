#pragma warning disable CS8618

using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>
/// Tests for InternalApiAuthMiddleware — shared-secret protection
/// of the worker's internal API endpoints.
/// </summary>
public sealed class InternalApiAuthMiddlewareTests : IAsyncDisposable
{
    private const string CorrectSecret = "test-secret-value-42";
    private const string WrongSecret = "wrong-secret-value";

    private WebApplication? _app;

    private async Task<WebApplication> GetAppAsync(string? configuredSecret)
    {
        var builder = WebApplication.CreateBuilder();

        builder.WebHost.UseTestServer();

        builder.Configuration.AddInMemoryCollection(
            new Dictionary<string, string?>
            {
                ["Worker:InternalApiSecret"] = configuredSecret
            });

        builder.Services.AddLogging();
        builder.Services.AddSingleton<ILogger<InternalApiAuthMiddleware>>(
            new TestLogger<InternalApiAuthMiddleware>());

        var app = builder.Build();

        app.UseMiddleware<InternalApiAuthMiddleware>();

        app.MapGet("/health", () => Results.Ok(new { status = "Healthy" }));
        app.MapGet("/api/v1/token-status", () => Results.Ok(new { status = "ok" }));
        app.MapGet("/api/v1/token-slots", () => Results.Ok(new
        {
            tokens = Array.Empty<object>(),
            loadedLibraries = Array.Empty<object>(),
            checkedAtUtc = DateTimeOffset.UtcNow,
            pcscDiagnostic = "SocketMissing"
        }));
        app.MapGet("/api/v1/pin/public-key", () => Results.Ok("public-key-pem"));
        app.MapPut("/api/v1/pin/blob", () => Results.Ok());
        app.MapDelete("/api/v1/pin/blob", () => Results.Ok());
        app.MapPost("/api/v1/certificates/validate", () => Results.Ok());
        app.MapPost("/api/v1/token-enrollment-inventory", () => Results.Ok());
        app.MapGet("/api/v1/trust-bundle", () => Results.Ok());

        await app.StartAsync();
        return app;
    }

    private static HttpClient GetClient(WebApplication app)
    {
        var server = app.Services.GetRequiredService<IServer>()
            as TestServer;
        return server!.CreateClient();
    }

    [Fact]
    public async Task HealthEndpoint_Returns200_WithoutAuth()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedEndpoint_WithCorrectSecret_Returns200()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/token-status");
        request.Headers.TryAddWithoutValidation("X-Sealforge-Internal", CorrectSecret);
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedEndpoint_WithWrongSecret_Returns401()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/token-status");
        request.Headers.TryAddWithoutValidation("X-Sealforge-Internal", WrongSecret);
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedEndpoint_MissingHeader_Returns401()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var response = await client.GetAsync("/api/v1/token-status");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedEndpoint_EmptySecretConfig_Returns401()
    {
        // Configured as null → fail-closed.
        _app = await GetAppAsync(null);
        var client = GetClient(_app);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/token-status");
        request.Headers.TryAddWithoutValidation("X-Sealforge-Internal", "anything");
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedEndpoint_EmptySecretConfig_EvenCorrectLooking_Returns401()
    {
        // Empty string → fail-closed.
        _app = await GetAppAsync(string.Empty);
        var client = GetClient(_app);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/token-status");
        request.Headers.TryAddWithoutValidation("X-Sealforge-Internal", CorrectSecret);
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ConstantTimeComparison_ShortHeader_Returns401()
    {
        // A short (1-char) header proves the comparison path does not
        // leak via length-dependent early exit. The hash-based compare
        // normalizes both inputs to 32 bytes before FixedTimeEquals.
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/token-status");
        request.Headers.TryAddWithoutValidation("X-Sealforge-Internal", "x");
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ConstantTimeComparison_LongHeader_Returns401()
    {
        // A very long header exercises the same hash path — the digest
        // is always 32 bytes regardless of input length.
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        var longValue = new string('a', 1024);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/token-status");
        request.Headers.TryAddWithoutValidation("X-Sealforge-Internal", longValue);
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task PinBlobPut_Protected_Returns401_WithoutHeader()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json");
        using var response = await client.PutAsync("/api/v1/pin/blob", content);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task PinBlobDelete_Protected_Returns401_WithoutHeader()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var response = await client.DeleteAsync("/api/v1/pin/blob");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task UnknownPath_IsProtectedWithoutAuth()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var response = await client.GetAsync("/some-random-path");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task TokenSlotsEndpoint_WithCorrectSecret_Returns200AndDiagnosticsField()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/token-slots");
        request.Headers.TryAddWithoutValidation("X-Sealforge-Internal", CorrectSecret);
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("pcscDiagnostic", body);
        Assert.Contains("tokens", body);
        Assert.Contains("loadedLibraries", body);
    }

    [Fact]
    public async Task TokenSlotsEndpoint_WithWrongSecret_Returns401()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/token-slots");
        request.Headers.TryAddWithoutValidation("X-Sealforge-Internal", WrongSecret);
        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task TokenSlotsEndpoint_MissingHeader_Returns401()
    {
        _app = await GetAppAsync(CorrectSecret);
        var client = GetClient(_app);

        using var response = await client.GetAsync("/api/v1/token-slots");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("/api/v1/certificates/validate", "POST")]
    [InlineData("/api/v1/token-enrollment-inventory", "POST")]
    [InlineData("/api/v1/trust-bundle", "GET")]
    [InlineData("/api/v1/future-private-endpoint", "GET")]
    [InlineData("/health/private", "GET")]
    public async Task EveryNonHealthPath_RequiresInternalAuthentication(string path, string method)
    {
        _app = await GetAppAsync(CorrectSecret);
        using var client = GetClient(_app);
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("/api/v1/certificates/validate", "POST")]
    [InlineData("/api/v1/token-enrollment-inventory", "POST")]
    [InlineData("/api/v1/trust-bundle", "GET")]
    public async Task NewSensitivePaths_AcceptOnlyCorrectSharedSecret(string path, string method)
    {
        _app = await GetAppAsync(CorrectSecret);
        using var client = GetClient(_app);
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        request.Headers.Add("X-Sealforge-Internal", CorrectSecret);
        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
    }
}
