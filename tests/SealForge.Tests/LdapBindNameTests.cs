using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Ldap;

namespace SealForge.Tests;

/// <summary>
/// Administrators type the service account the way they know it; the bind name
/// is finished here so a bare account name never reaches the directory.
/// </summary>
public sealed class LdapBindNameTests
{
    private static AuthRealm Realm(string baseDn)
    {
        var realm = new AuthRealm("Corp", AuthRealmProviderType.Ldap);
        realm.ConfigureLdap("dc1.corp.local", 389, baseDn, "svc-sealforge", "secret", null);
        return realm;
    }

    [Fact]
    public void BareAccountName_BecomesUpnFromTheBaseDn()
    {
        var realm = Realm("OU=Example,DC=example,DC=local");

        Assert.Equal(
            "svc-sealforge@example.local",
            LdapConnectionFactory.ResolveBindName(realm, "svc-sealforge"));
    }

    [Fact]
    public void DistinguishedName_IsUsedVerbatim()
    {
        var realm = Realm("DC=example,DC=local");
        const string dn = "CN=Seal Forge,OU=Users,DC=example,DC=local";

        Assert.Equal(dn, LdapConnectionFactory.ResolveBindName(realm, dn));
    }

    [Fact]
    public void ExplicitUpn_IsNotRewritten()
    {
        var realm = Realm("DC=example,DC=local");

        Assert.Equal(
            "svc-sealforge@other.example",
            LdapConnectionFactory.ResolveBindName(realm, "svc-sealforge@other.example"));
    }

    [Fact]
    public void WindowsLogonName_IsNotRewritten()
    {
        var realm = Realm("DC=example,DC=local");

        Assert.Equal(
            @"EXAMPLE\svc-sealforge",
            LdapConnectionFactory.ResolveBindName(realm, @"EXAMPLE\svc-sealforge"));
    }

    [Fact]
    public void BaseDnWithoutDcComponents_LeavesTheNameAlone()
    {
        var realm = Realm("ou=people");

        Assert.Equal("svc-sealforge", LdapConnectionFactory.ResolveBindName(realm, "svc-sealforge"));
    }

    [Fact]
    public void ServiceCredential_CarriesTheResolvedNameAndSecret()
    {
        var credential = LdapConnectionFactory.CreateServiceCredential(
            Realm("DC=example,DC=local"));

        Assert.NotNull(credential);
        Assert.Equal("svc-sealforge@example.local", credential!.UserName);
        Assert.Equal("secret", credential.Password);
    }

    [Fact]
    public void NewRealm_DefaultsToStartTlsOnPort389()
    {
        Assert.Equal(
            LdapTransportMode.StartTls,
            Realm("DC=example,DC=local").LdapTransportMode);
    }

    [Fact]
    public void InsecureTransport_IsExplicitlyAllowed()
    {
        var realm = new AuthRealm("Corp", AuthRealmProviderType.Ldap);
        realm.ConfigureLdap(
            "127.0.0.1", 389, "DC=example,DC=com", null, null, null,
            transportMode: LdapTransportMode.Insecure);

        using var connection = LdapConnectionFactory.Create(realm);
        Assert.NotEqual(LdapTransportMode.Ldaps, realm.LdapTransportMode);
    }

    [Fact]
    public void RealmWithoutBind_ProducesNoCredential()
    {
        var realm = new AuthRealm("Corp", AuthRealmProviderType.Ldap);
        realm.ConfigureLdap("dc1.corp.local", 389, "DC=example,DC=local", null, null, null);

        Assert.Null(LdapConnectionFactory.CreateServiceCredential(realm));
    }
}
