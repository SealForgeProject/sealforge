using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SealForge.Web.Security;

namespace SealForge.Tests;

public class TrustedProxyConfigurationTests
{
    [Fact]
    public void DefaultsToLoopbackOnlyAndDoesNotTrustPrivateNetworks()
    {
        var configuration = new ConfigurationBuilder().Build();

        var options = TrustedProxyConfiguration.Create(configuration);

        Assert.Equal(1, options.ForwardLimit);
        Assert.Contains(IPAddress.Loopback, options.KnownProxies);
        Assert.Contains(IPAddress.IPv6Loopback, options.KnownProxies);
        Assert.Empty(options.KnownIPNetworks);
        Assert.DoesNotContain(IPAddress.Parse("10.0.0.1"), options.KnownProxies);
        Assert.DoesNotContain(IPAddress.Parse("172.16.0.1"), options.KnownProxies);
        Assert.DoesNotContain(IPAddress.Parse("192.168.1.1"), options.KnownProxies);
    }

    [Fact]
    public void ConfiguresExplicitProxyAndNetworkBoundariesForProxyChains()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ForwardedHeaders:ForwardLimit"] = "2",
                ["ForwardedHeaders:KnownProxies:0"] = "172.30.0.2",
                ["ForwardedHeaders:KnownNetworks:0"] = "172.30.0.0/24"
            })
            .Build();

        var options = TrustedProxyConfiguration.Create(configuration);

        Assert.Equal(2, options.ForwardLimit);
        Assert.Contains(IPAddress.Parse("172.30.0.2"), options.KnownProxies);
        Assert.Single(options.KnownIPNetworks);
        Assert.True(options.ForwardedHeaders.HasFlag(ForwardedHeaders.XForwardedFor));
        Assert.True(options.ForwardedHeaders.HasFlag(ForwardedHeaders.XForwardedProto));
        Assert.True(options.ForwardedHeaders.HasFlag(ForwardedHeaders.XForwardedHost));
    }

    [Fact]
    public void RejectsInvalidProxyBoundaryConfiguration()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ForwardedHeaders:KnownProxies:0"] = "not-an-ip"
            })
            .Build();

        var exception = Assert.Throws<InvalidOperationException>(
            () => TrustedProxyConfiguration.Create(configuration));

        Assert.Contains("KnownProxies", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ForwardedHeadersMiddleware_UsesProcessedProxyChainValue()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ForwardedHeaders:KnownProxies:0"] = "192.0.2.10"
            })
            .Build();
        var options = TrustedProxyConfiguration.Create(configuration);

        var remoteIp = await RunForwardedHeadersPipelineAsync(
            options,
            IPAddress.Parse("192.0.2.10"),
            "198.51.100.10, 203.0.113.10");

        Assert.Equal("203.0.113.10", remoteIp);
    }

    [Fact]
    public async Task ForwardedHeadersMiddleware_IgnoresHeadersFromDirectWebExposure()
    {
        var options = TrustedProxyConfiguration.Create(new ConfigurationBuilder().Build());

        var remoteIp = await RunForwardedHeadersPipelineAsync(
            options,
            IPAddress.Parse("198.51.100.10"),
            "10.0.0.1");

        Assert.Equal("198.51.100.10", remoteIp);
    }

    [Fact]
    public void LogConfiguration_WithExternalProxy_LogsInfoWithoutWarning()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ForwardedHeaders:KnownProxies:0"] = "172.30.0.2"
            })
            .Build();
        var options = TrustedProxyConfiguration.Create(configuration);
        var logger = new ListLogger();

        TrustedProxyConfiguration.LogConfiguration(logger, options);

        // Should log the config details at Information level
        Assert.Contains(logger.Entries, e =>
            e.LogLevel == LogLevel.Information &&
            e.Message.Contains("ForwardLimit=1") &&
            e.Message.Contains("KnownProxies") &&
            e.Message.Contains("172.30.0.2"));
        // Should NOT emit the no-external-proxy warning
        Assert.DoesNotContain(logger.Entries, e =>
            e.LogLevel == LogLevel.Warning);
    }

    [Fact]
    public void LogConfiguration_WithoutExternalProxy_EmitsWarning()
    {
        var configuration = new ConfigurationBuilder().Build();
        var options = TrustedProxyConfiguration.Create(configuration);
        var logger = new ListLogger();

        TrustedProxyConfiguration.LogConfiguration(logger, options);

        // Should log warning when only loopback is trusted
        Assert.Contains(logger.Entries, e =>
            e.LogLevel == LogLevel.Warning &&
            e.Message.Contains("No external proxy"));
        // Should also log info about the configuration
        Assert.Contains(logger.Entries, e =>
            e.LogLevel == LogLevel.Information &&
            e.Message.Contains("ForwardedHeaders"));
    }

    [Fact]
    public void LogConfiguration_WithKnownNetwork_DoesNotEmitNoProxyWarning()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ForwardedHeaders:KnownNetworks:0"] = "172.30.0.0/24"
            })
            .Build();
        var options = TrustedProxyConfiguration.Create(configuration);
        var logger = new ListLogger();

        TrustedProxyConfiguration.LogConfiguration(logger, options);

        // Networks are also external trust boundaries
        Assert.DoesNotContain(logger.Entries, e =>
            e.LogLevel == LogLevel.Warning &&
            e.Message.Contains("No external proxy"));
    }

    /// <summary>
    /// In-memory logger that captures log entries for verification.
    /// </summary>
    private sealed class ListLogger : ILogger
    {
        public List<(LogLevel LogLevel, string Message)> Entries { get; } = [];

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Entries.Add((logLevel, formatter(state, exception)));
        }

        public bool IsEnabled(LogLevel logLevel) => true;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    }

    private static async Task<string> RunForwardedHeadersPipelineAsync(
        ForwardedHeadersOptions options,
        IPAddress initialRemoteIp,
        string forwardedFor)
    {
        using var host = await new HostBuilder()
            .ConfigureWebHost(webHost =>
            {
                webHost.UseTestServer();
                webHost.Configure(app =>
                {
                    app.Use(async (context, next) =>
                    {
                        context.Connection.RemoteIpAddress = initialRemoteIp;
                        await next();
                    });
                    app.UseForwardedHeaders(options);
                    app.Run(context => context.Response.WriteAsync(
                        context.Connection.RemoteIpAddress?.ToString() ?? "unknown"));
                });
            })
            .StartAsync();

        using var client = host.GetTestClient();
        client.DefaultRequestHeaders.TryAddWithoutValidation("X-Forwarded-For", forwardedFor);
        return await client.GetStringAsync("/");
    }
}
