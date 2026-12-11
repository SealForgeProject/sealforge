using SealForge.Web.Auth;

namespace SealForge.Tests;

public sealed class SafeLocalRedirectTests
{
    [Theory]
    [InlineData("/", "/")]
    [InlineData("/dashboard", "/dashboard")]
    [InlineData("/jobs/abc?tab=details", "/jobs/abc?tab=details")]
    public void Resolve_AllowsLocalPaths(string destination, string expected)
    {
        Assert.Equal(expected, SafeLocalRedirect.Resolve(destination));
    }

    [Theory]
    [InlineData("https://evil.example/steal")]
    [InlineData("http://evil.example")]
    [InlineData("//evil.example/steal")]
    [InlineData("/\\evil.example")]
    [InlineData("\\\\evil.example")]
    [InlineData("javascript:alert(1)")]
    [InlineData("/tab\tpath")]
    [InlineData("/line\npath")]
    [InlineData("/del\u007fpath")]
    [InlineData("evil.example")]
    public void Resolve_RejectsExternalDestinations(string destination)
    {
        Assert.Equal("/", SafeLocalRedirect.Resolve(destination));
    }

    [Fact]
    public void Resolve_UsesFallbackForMissingDestination()
    {
        Assert.Equal("/", SafeLocalRedirect.Resolve(null));
        Assert.Equal("/dashboard", SafeLocalRedirect.Resolve(null, "/dashboard"));
    }
}
