using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Ldap;

namespace SealForge.Tests;

/// <summary>
/// A blackholed directory must fail closed and within the bounded timeout.
/// Without the bound the operating system keeps retrying the TCP connect for
/// minutes, which would hold a login request open for the same time.
/// </summary>
public sealed class LdapTimeoutTests
{
    [Fact]
    public async Task AuthenticateAsync_BlackholedServer_ReturnsUnavailableWithinBound()
    {
        var realm = new AuthRealm("Blackhole LDAP", AuthRealmProviderType.Ldap);
        // 192.0.2.0/24 is TEST-NET-1: routable-looking but never answers.
        realm.ConfigureLdap(
            "192.0.2.1", 389, "dc=example,dc=test", "cn=svc,dc=example,dc=test", "secret", "(uid={0})");
        var identity = new UserIdentity(
            "someone", realm, "uid=someone,dc=example,dc=test", isLdap: true);
        var authenticator = new LdapAuthenticator(NullLogger<LdapAuthenticator>.Instance);

        var started = System.Diagnostics.Stopwatch.StartNew();
        var result = await authenticator.AuthenticateAsync(realm, identity, "secret");
        started.Stop();

        Assert.False(result.Succeeded);
        Assert.Equal("LDAP authentication is unavailable", result.FailureReason);
        Assert.True(
            started.Elapsed < TimeSpan.FromSeconds(60),
            $"LDAP call was not bounded: {started.Elapsed.TotalSeconds:F1}s");
    }
}
