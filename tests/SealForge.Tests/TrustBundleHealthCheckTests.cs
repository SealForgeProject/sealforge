using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using SealForge.Application.Dtos;
using SealForge.Web.HealthChecks;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class TrustBundleHealthCheckTests
{
    [Fact]
    public async Task CheckHealthAsync_AvailableBundle_ReportsHealthyWithData()
    {
        var summary = new TrustBundleSummary(
            Available: true,
            CaCount: 2,
            FingerprintSha256: "89ed7395317e7706b48dd7770a076d1392faafb2550a87a054c6316c1545b581",
            LastReloadUtc: DateTimeOffset.Parse("2026-08-05T10:00:00Z"),
            BundlePath: "/etc/ssl/certs/ca-certificates.crt",
            Reason: null);

        using var client = new HttpClient(new StubHandler(summary))
        {
            BaseAddress = new Uri("http://worker.test/")
        };
        var service = new TrustBundleStatusService(client);
        var check = new TrustBundleHealthCheck(service);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Healthy, result.Status);
        Assert.Equal(2, result.Data["caCount"]);
        Assert.Equal(summary.FingerprintSha256, result.Data["fingerprintSha256"]);
        Assert.Equal(
            DateTimeOffset.Parse("2026-08-05T10:00:00Z"),
            DateTimeOffset.Parse((string)result.Data["lastReloadUtc"]));
        Assert.Equal(summary.BundlePath, result.Data["bundlePath"]);
        Assert.Equal(string.Empty, result.Data["reason"]);
    }

    [Fact]
    public async Task CheckHealthAsync_UnavailableSummary_ReportsDegraded()
    {
        var summary = TrustBundleSummary.Unavailable("Trust bundle file was not found: /etc/ssl/certs/ca-certificates.crt");

        using var client = new HttpClient(new StubHandler(summary))
        {
            BaseAddress = new Uri("http://worker.test/")
        };
        var service = new TrustBundleStatusService(client);
        var check = new TrustBundleHealthCheck(service);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Equal(0, result.Data["caCount"]);
        Assert.Equal(summary.Reason, result.Data["reason"]);
        Assert.Equal(string.Empty, result.Data["fingerprintSha256"]);
    }

    [Fact]
    public async Task CheckHealthAsync_TransportFailure_ReportsDegraded()
    {
        using var client = new HttpClient(new ErrorHandler())
        {
            BaseAddress = new Uri("http://worker.test/")
        };
        var service = new TrustBundleStatusService(client);
        var check = new TrustBundleHealthCheck(service);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Equal(0, result.Data["caCount"]);
        Assert.Contains("worker unreachable", (string)result.Data["reason"], StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckHealthAsync_NonSuccessStatus_ReportsDegraded()
    {
        using var client = new HttpClient(new StatusHandler(HttpStatusCode.InternalServerError))
        {
            BaseAddress = new Uri("http://worker.test/")
        };
        var service = new TrustBundleStatusService(client);
        var check = new TrustBundleHealthCheck(service);

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Degraded, result.Status);
        Assert.Equal(0, result.Data["caCount"]);
    }

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly TrustBundleSummary _summary;

        public StubHandler(TrustBundleSummary summary)
        {
            _summary = summary;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Assert.Equal("/api/v1/trust-bundle", request.RequestUri?.AbsolutePath);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(_summary)
            });
        }
    }

    private sealed class ErrorHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            throw new HttpRequestException("worker unreachable");
        }
    }

    private sealed class StatusHandler : HttpMessageHandler
    {
        private readonly HttpStatusCode _statusCode;

        public StatusHandler(HttpStatusCode statusCode)
        {
            _statusCode = statusCode;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            return Task.FromResult(new HttpResponseMessage(_statusCode));
        }
    }
}
