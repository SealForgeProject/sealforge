using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Http;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class CircuitRequestContextTests
{
    [Fact]
    public void MissingClientIp_DoesNotShareRateLimitBucket()
    {
        var first = CreateContext(new HttpContextAccessor());
        var second = CreateContext(new HttpContextAccessor());

        Assert.Null(first.ClientIp);
        Assert.Null(second.ClientIp);
        Assert.NotEqual(first.RateLimitKey, second.RateLimitKey);
    }

    [Fact]
    public void CaptureFromHttpContext_KeepsRealIpAndStableBinding()
    {
        var accessor = new HttpContextAccessor
        {
            HttpContext = new DefaultHttpContext
            {
                Connection = { RemoteIpAddress = System.Net.IPAddress.Parse("203.0.113.7") }
            }
        };
        accessor.HttpContext.Request.Headers.UserAgent = "TestBrowser/1.0";
        var context = CreateContext(accessor);

        context.CaptureFromHttpContext();

        Assert.Equal("203.0.113.7", context.ClientIp);
        Assert.NotNull(context.ClientBinding);
        Assert.Equal(context.ClientBinding, CreateContext(accessor, capture: false).ClientBinding);
    }

    private static CircuitRequestContext CreateContext(
        IHttpContextAccessor accessor, bool capture = true)
    {
        var context = new CircuitRequestContext(accessor, new StaticAuthenticationStateProvider());
        if (capture)
            context.CaptureFromHttpContext();
        return context;
    }

    private sealed class StaticAuthenticationStateProvider : AuthenticationStateProvider
    {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
            Task.FromResult(new AuthenticationState(
                new ClaimsPrincipal(new ClaimsIdentity())));
    }
}
