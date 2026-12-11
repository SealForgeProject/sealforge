using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;

namespace SealForge.Web.Auth;

/// <summary>
/// Fail-closed default LDAP provider.
///
/// A deployment that enables LDAP must register a concrete
/// <see cref="ILdapAuthenticator"/> implementation. Until then, LDAP-backed
/// identities cannot log in; no local-password fallback is attempted.
/// </summary>
public sealed class UnavailableLdapAuthenticator : ILdapAuthenticator
{
    public Task<LdapAuthenticationResult> AuthenticateAsync(
        AuthRealm realm,
        UserIdentity identity,
        string password,
        CancellationToken cancellationToken = default)
        => Task.FromResult(LdapAuthenticationResult.Unavailable());
}
