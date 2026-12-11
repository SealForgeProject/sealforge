using SealForge.Domain.Entities;

namespace SealForge.Application.Interfaces;

/// <summary>
/// Result of an LDAP bind attempt.
/// </summary>
public sealed record LdapAuthenticationResult(
    bool Succeeded,
    string? FailureReason,
    string? DistinguishedName)
{
    public static LdapAuthenticationResult Success(string? distinguishedName = null)
        => new(true, null, distinguishedName);

    public static LdapAuthenticationResult Failure(string reason)
        => new(false, reason, null);

    public static LdapAuthenticationResult Unavailable()
        => new(false, "LDAP authentication is unavailable", null);
}

/// <summary>
/// Performs the external LDAP authentication step for an existing SealForge
/// LDAP identity. Implementations must fail closed when the LDAP service is
/// unavailable and must not create users or merge identities.
/// </summary>
public interface ILdapAuthenticator
{
    Task<LdapAuthenticationResult> AuthenticateAsync(
        AuthRealm realm,
        UserIdentity identity,
        string password,
        CancellationToken cancellationToken = default);
}
