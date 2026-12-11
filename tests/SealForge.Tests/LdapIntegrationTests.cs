using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Ldap;

namespace SealForge.Tests;

/// <summary>
/// Runs only when a real LDAP directory is provided through environment
/// variables; otherwise the test is reported as skipped.
/// </summary>
public sealed class LdapEnvironmentFactAttribute : FactAttribute
{
    public LdapEnvironmentFactAttribute()
    {
        var missing = LdapIntegrationTests.MissingEnvironmentVariables();
        if (missing is not null)
            Skip = missing;
    }
}

/// <summary>
/// End-to-end LDAP integration against a real directory. Requires
/// SF_LDAP_TEST_HOST, SF_LDAP_TEST_BASEDN, SF_LDAP_TEST_BIND_DN,
/// SF_LDAP_TEST_BIND_SECRET, SF_LDAP_TEST_USER and SF_LDAP_TEST_PASSWORD.
/// SF_LDAP_TEST_PORT is optional and defaults to 389.
/// </summary>
public sealed class LdapIntegrationTests
{
    internal static string? MissingEnvironmentVariables()
    {
        var required = new[]
        {
            "SF_LDAP_TEST_HOST",
            "SF_LDAP_TEST_BASEDN",
            "SF_LDAP_TEST_BIND_DN",
            "SF_LDAP_TEST_BIND_SECRET",
            "SF_LDAP_TEST_USER",
            "SF_LDAP_TEST_PASSWORD"
        };

        var missing = required
            .Where(name => string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(name)))
            .ToArray();

        return missing.Length == 0
            ? null
            : $"Set {string.Join(", ", missing)} to run LDAP integration tests.";
    }

    private static string RequiredEnvironment(string name) =>
        System.Environment.GetEnvironmentVariable(name)!;

    [LdapEnvironmentFact]
    public async Task DirectoryLookupAndAuthenticator_BindAgainstRealDirectory()
    {
        var realm = new AuthRealm("LDAP Integration", AuthRealmProviderType.Ldap);
        realm.ConfigureLdap(
            RequiredEnvironment("SF_LDAP_TEST_HOST"),
            int.TryParse(System.Environment.GetEnvironmentVariable("SF_LDAP_TEST_PORT"), out var port)
                ? port
                : 389,
            RequiredEnvironment("SF_LDAP_TEST_BASEDN"),
            RequiredEnvironment("SF_LDAP_TEST_BIND_DN"),
            RequiredEnvironment("SF_LDAP_TEST_BIND_SECRET"),
            null,
            transportMode: LdapTransportMode.Insecure);

        var directory = new LdapDirectoryService(NullLogger<LdapDirectoryService>.Instance);
        var resolved = await directory.ResolveDistinguishedNameAsync(
            realm, RequiredEnvironment("SF_LDAP_TEST_USER"));

        Assert.True(resolved.Succeeded, resolved.FailureReason);
        Assert.False(string.IsNullOrWhiteSpace(resolved.DistinguishedName));

        var identity = new UserIdentity(
            RequiredEnvironment("SF_LDAP_TEST_USER"),
            realm,
            resolved.DistinguishedName!,
            isLdap: true);
        var authenticator = new LdapAuthenticator(NullLogger<LdapAuthenticator>.Instance);

        var authenticated = await authenticator.AuthenticateAsync(
            realm, identity, RequiredEnvironment("SF_LDAP_TEST_PASSWORD"));

        Assert.True(authenticated.Succeeded, authenticated.FailureReason);
        Assert.Equal(
            resolved.DistinguishedName,
            authenticated.DistinguishedName,
            ignoreCase: true);
    }
}
