using SealForge.Domain.Entities;

namespace SealForge.Application.Interfaces;

/// <summary>Result of LDAP login policy check.</summary>
public record LdapLoginResult(bool Allowed, string Reason)
{
    public static LdapLoginResult AllowedResult() => new(true, string.Empty);
    public static LdapLoginResult DeniedResult(string reason) => new(false, reason);
}

/// <summary>
/// Policy for LDAP login validation.
/// LDAP users are not auto-provisioned.
/// LDAP authentication alone is not authorization.
/// User must already exist and be enabled before LDAP login can succeed.
/// Local and LDAP users are not automatically merged by username.
/// LDAP user passwords must never be stored.
/// </summary>
public interface ILdapLoginPolicy
{
    /// <summary>Validates whether the given user and identity can proceed with LDAP login.</summary>
    LdapLoginResult CanLogin(User? user, UserIdentity? identity);
}
