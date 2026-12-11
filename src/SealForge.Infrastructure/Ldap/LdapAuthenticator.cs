using System.DirectoryServices.Protocols;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Logging;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;

namespace SealForge.Infrastructure.Ldap;

/// <summary>
/// Authenticates LDAP identities against the realm's directory. When the realm
/// has service-bind credentials the username is first resolved to a
/// distinguished name and that name must match the one linked to the identity.
/// The user password is only ever passed to the bind and is never logged.
/// </summary>
public sealed class LdapAuthenticator : ILdapAuthenticator
{
    private readonly ILogger<LdapAuthenticator> _logger;

    public LdapAuthenticator(ILogger<LdapAuthenticator> logger) => _logger = logger;

    /// <summary>
    /// Escapes an LDAP filter assertion value per RFC 4515. The characters
    /// backslash, <c>*</c>, <c>(</c>, <c>)</c> and NUL become <c>\hh</c>.
    /// </summary>
    public static string EscapeFilterValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        StringBuilder? escaped = null;
        for (var i = 0; i < value.Length; i++)
        {
            var character = value[i];
            if (character is not ('\\' or '*' or '(' or ')' or '\0'))
            {
                escaped?.Append(character);
                continue;
            }

            escaped ??= new StringBuilder(value, 0, i, value.Length + 8);
            escaped.Append('\\').Append(((int)character).ToString("x2"));
        }

        return escaped?.ToString() ?? value;
    }

    public async Task<LdapAuthenticationResult> AuthenticateAsync(
        AuthRealm realm,
        UserIdentity identity,
        string password,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(realm);
        ArgumentNullException.ThrowIfNull(identity);

        if (!realm.IsLdap || !realm.Enabled)
            return Unavailable(realm, identity.Username);

        try
        {
            // The directory client is synchronous; the connection timeout bounds
            // the native call while the token bounds how long the caller waits.
            using var timeout = LdapConnectionFactory.CreateTimeoutSource(cancellationToken);
            var result = await Task.Run(
                    () => AuthenticateCore(realm, identity, password),
                    timeout.Token)
                .WaitAsync(timeout.Token);

            if (!result.Succeeded)
            {
                LogFailure(realm, identity.Username, result.FailureReason);
                // Lookup/mismatch reasons are for operators, not for the
                // unauthenticated caller. Keep the login response generic.
                return string.Equals(
                    result.FailureReason, "Invalid username or password", StringComparison.Ordinal)
                    ? result
                    : LdapAuthenticationResult.Failure("LDAP authentication failed");
            }

            return result;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Unavailable(realm, identity.Username);
        }
        catch (Exception exception) when (IsExpected(exception))
        {
            if (LdapError.IsUnavailable(exception))
                return Unavailable(realm, identity.Username, LdapError.Describe(exception));

            var reason = LdapError.IsInvalidCredentials(exception)
                ? "Invalid username or password"
                : "LDAP authentication failed";
            LogFailure(realm, identity.Username, reason, LdapError.Describe(exception));
            return LdapAuthenticationResult.Failure(reason);
        }
    }

    private static LdapAuthenticationResult AuthenticateCore(
        AuthRealm realm,
        UserIdentity identity,
        string password)
    {
        var storedDistinguishedName = identity.DistinguishedName?.Trim() ?? string.Empty;
        var resolvedDistinguishedName = storedDistinguishedName;

        if (HasServiceBind(realm))
        {
            using var serviceConnection = LdapConnectionFactory.Create(
                realm, LdapConnectionFactory.CreateServiceCredential(realm));
            serviceConnection.Bind();

            var entry = FindSingleEntry(
                serviceConnection,
                realm,
                identity.Username,
                ["objectGUID", "entryUUID", "ibm-entryUUID"]);
            if (entry is null)
                return LdapAuthenticationResult.Failure(
                    "LDAP directory lookup did not return exactly one account");

            resolvedDistinguishedName = entry.DistinguishedName;
            if (!string.Equals(
                    resolvedDistinguishedName,
                    storedDistinguishedName,
                    StringComparison.OrdinalIgnoreCase) ||
                !DirectoryIdentityMatches(
                    identity.DirectoryObjectId,
                    LdapDirectoryService.DirectoryObjectId(entry)))
            {
                return LdapAuthenticationResult.Failure(
                    "LDAP account does not match the linked SealForge identity");
            }
        }

        if (string.IsNullOrWhiteSpace(resolvedDistinguishedName))
            return LdapAuthenticationResult.Failure(
                "No LDAP distinguished name is linked to this identity");

        using var userConnection = LdapConnectionFactory.Create(
            realm,
            new NetworkCredential(resolvedDistinguishedName, password));
        userConnection.Bind();

        // Service-bind realms were checked above. Direct-bind realms must still
        // prove the authenticated entry carries the immutable id linked to the
        // SealForge identity, or a recreated account at the same DN could
        // inherit it. A stored id that cannot be verified fails closed.
        if (!HasServiceBind(realm) &&
            !string.IsNullOrWhiteSpace(identity.DirectoryObjectId) &&
            !DirectoryIdentityMatches(
                identity.DirectoryObjectId,
                ReadDirectoryObjectId(userConnection, resolvedDistinguishedName)))
        {
            return LdapAuthenticationResult.Failure(
                "LDAP account does not match the linked SealForge identity");
        }

        return LdapAuthenticationResult.Success(resolvedDistinguishedName);
    }

    private static string? ReadDirectoryObjectId(
        LdapConnection connection,
        string distinguishedName)
    {
        try
        {
            var request = new SearchRequest(
                distinguishedName,
                "(objectClass=*)",
                SearchScope.Base,
                ["objectGUID", "entryUUID", "ibm-entryUUID"]);
            var response = (SearchResponse)connection.SendRequest(request);
            return response.Entries.Count == 1
                ? LdapDirectoryService.DirectoryObjectId(response.Entries[0])
                : null;
        }
        catch (Exception error) when (IsExpected(error))
        {
            return null;
        }
    }

    /// <summary>
    /// A linked identity is bound to the directory object, not only its name.
    /// An empty stored id keeps legacy identities working until sync backfills
    /// it; once present, a recreated account with a new immutable id is rejected.
    /// </summary>
    internal static bool DirectoryIdentityMatches(
        string? storedDirectoryObjectId,
        string? resolvedDirectoryObjectId) =>
        string.IsNullOrWhiteSpace(storedDirectoryObjectId) ||
        (!string.IsNullOrWhiteSpace(resolvedDirectoryObjectId) &&
         string.Equals(
             storedDirectoryObjectId.Trim(),
             resolvedDirectoryObjectId.Trim(),
             StringComparison.OrdinalIgnoreCase));

    internal static bool HasServiceBind(AuthRealm realm) =>
        !string.IsNullOrWhiteSpace(realm.LdapBindIdentity) &&
        !string.IsNullOrEmpty(realm.LdapBindSecret);

    internal static string BuildFilter(AuthRealm realm, string username)
    {
        var filter = string.IsNullOrWhiteSpace(realm.LdapFilter)
            ? AuthRealm.DefaultLdapFilter
            : realm.LdapFilter;

        if (!filter.Contains("{0}", StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "The LDAP search filter must contain the {0} username placeholder.",
                nameof(realm));
        }

        return filter.Replace("{0}", EscapeFilterValue(username), StringComparison.Ordinal);
    }

    internal static SearchResultEntry? FindSingleEntry(
        LdapConnection connection,
        AuthRealm realm,
        string username,
        string[]? attributeNames = null)
    {
        var request = new SearchRequest(
            realm.LdapBaseDn,
            BuildFilter(realm, username),
            SearchScope.Subtree,
            attributeNames is { Length: > 0 } ? attributeNames : ["1.1"])
        {
            // One extra entry proves a duplicate mapping without reading them all.
            SizeLimit = 2
        };

        var response = (SearchResponse)connection.SendRequest(request);
        return response.Entries.Count == 1 ? response.Entries[0] : null;
    }

    private static bool IsExpected(Exception exception) =>
        exception is LdapException or SocketException or TimeoutException or IOException
            or DirectoryOperationException or TlsOperationException or ArgumentException
            or InvalidOperationException;

    private void LogFailure(
        AuthRealm realm,
        string username,
        string? reason,
        string? detail = null) =>
        _logger.LogWarning(
            "LDAP authentication failed for {Username} in realm {Realm}: {Reason} {Detail}",
            username, realm.Name, reason, detail);

    private LdapAuthenticationResult Unavailable(
        AuthRealm realm,
        string username,
        string? detail = null)
    {
        _logger.LogWarning(
            "LDAP authentication unavailable for {Username} in realm {Realm}: {Detail}",
            username, realm.Name, detail);
        return LdapAuthenticationResult.Unavailable();
    }
}
