#pragma warning disable CS8618

using System.Net;
using Microsoft.Extensions.Configuration;
using SealForge.Web.Infrastructure;

namespace SealForge.Tests;

/// <summary>
/// Tests for WorkerInternalAuthHandler — verifies the shared-secret
/// header is added to outgoing Web→worker HTTP requests.
/// </summary>
public sealed class WorkerInternalAuthHandlerTests
{
    [Fact]
    public async Task AddsXSealforgeInternalHeader_WhenSecretIsConfigured()
    {
        const string secret = "test-shared-secret";

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:InternalApiSecret"] = secret
            })
            .Build();

        HttpRequestMessage? capturedRequest = null;
        var innerHandler = new TestHandler(message =>
        {
            capturedRequest = message;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        var handler = new WorkerInternalAuthHandler(config)
        {
            InnerHandler = innerHandler
        };
        var invoker = new HttpMessageInvoker(handler);

        using var request = new HttpRequestMessage(HttpMethod.Get, "http://test/api/v1/token-status");
        using var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.NotNull(capturedRequest);
        var header = capturedRequest!.Headers
            .GetValues("X-Sealforge-Internal")
            .FirstOrDefault();
        Assert.Equal(secret, header);
    }

    [Fact]
    public async Task DoesNotAddHeader_WhenSecretIsEmpty()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:InternalApiSecret"] = ""
            })
            .Build();

        HttpRequestMessage? capturedRequest = null;
        var innerHandler = new TestHandler(message =>
        {
            capturedRequest = message;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        var handler = new WorkerInternalAuthHandler(config)
        {
            InnerHandler = innerHandler
        };
        var invoker = new HttpMessageInvoker(handler);

        using var request = new HttpRequestMessage(HttpMethod.Get, "http://test/api/v1/token-status");
        using var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.NotNull(capturedRequest);
        Assert.False(capturedRequest!.Headers.Contains("X-Sealforge-Internal"));
    }

    [Fact]
    public async Task DoesNotAddHeader_WhenSecretIsNotConfigured()
    {
        var config = new ConfigurationBuilder().Build(); // No key at all

        HttpRequestMessage? capturedRequest = null;
        var innerHandler = new TestHandler(message =>
        {
            capturedRequest = message;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        var handler = new WorkerInternalAuthHandler(config)
        {
            InnerHandler = innerHandler
        };
        var invoker = new HttpMessageInvoker(handler);

        using var request = new HttpRequestMessage(HttpMethod.Get, "http://test/api/v1/token-status");
        using var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.NotNull(capturedRequest);
        Assert.False(capturedRequest!.Headers.Contains("X-Sealforge-Internal"));
    }

    [Fact]
    public async Task PreservesExistingHeaders()
    {
        const string secret = "test-shared-secret";

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:InternalApiSecret"] = secret
            })
            .Build();

        HttpRequestMessage? capturedRequest = null;
        var innerHandler = new TestHandler(message =>
        {
            capturedRequest = message;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        var handler = new WorkerInternalAuthHandler(config)
        {
            InnerHandler = innerHandler
        };
        var invoker = new HttpMessageInvoker(handler);

        using var request = new HttpRequestMessage(HttpMethod.Get, "http://test/api/v1/token-status");
        request.Headers.TryAddWithoutValidation("X-Custom", "custom-value");
        using var response = await invoker.SendAsync(request, CancellationToken.None);

        Assert.NotNull(capturedRequest);
        Assert.Equal("custom-value",
            capturedRequest!.Headers.GetValues("X-Custom").FirstOrDefault());
        Assert.Equal(secret,
            capturedRequest.Headers.GetValues("X-Sealforge-Internal").FirstOrDefault());
    }

    /// <summary>
    /// Simple delegating handler that invokes a callback with every request.
    /// </summary>
    private sealed class TestHandler : DelegatingHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _callback;

        public TestHandler(Func<HttpRequestMessage, HttpResponseMessage> callback)
        {
            _callback = callback;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(_callback(request));
        }
    }
}
