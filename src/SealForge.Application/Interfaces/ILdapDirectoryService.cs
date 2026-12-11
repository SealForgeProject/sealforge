using SealForge.Domain.Entities;

namespace SealForge.Application.Interfaces;

/// <summary>
/// Result of an LDAP connectivity test. The message never contains credentials.
/// </summary>
public sealed record LdapConnectionTestResult(bool Reachable, string? Message);

/// <summary>
/// Result of resolving a directory account to its distinguished name.
/// </summary>
public sealed record LdapDirectoryResult(
    bool Succeeded,
    string? FailureReason,
    string? DistinguishedName,
    string? DisplayName = null,
    string? DirectoryObjectId = null,
    string? Username = null);

/// <summary>
/// One directory account returned for bulk synchronization.
/// </summary>
public sealed record LdapDirectoryAccount(
    string Username,
    string DistinguishedName,
    string? DisplayName,
    string? DirectoryObjectId);

public sealed record LdapDirectoryListResult(
    bool Succeeded,
    string? FailureReason,
    IReadOnlyList<LdapDirectoryAccount> Accounts);

/// <summary>
/// Admin-only directory operations used to configure and provision LDAP
/// identities. The interactive login path depends only on
/// <see cref="ILdapAuthenticator"/> and never calls this service.
/// </summary>
public interface ILdapDirectoryService
{
    Task<LdapConnectionTestResult> TestConnectionAsync(
        AuthRealm realm,
        CancellationToken cancellationToken = default);

    Task<LdapDirectoryResult> ResolveDistinguishedNameAsync(
        AuthRealm realm,
        string username,
        CancellationToken cancellationToken = default);

    Task<LdapDirectoryListResult> ListAccountsAsync(
        AuthRealm realm,
        CancellationToken cancellationToken = default);
}
