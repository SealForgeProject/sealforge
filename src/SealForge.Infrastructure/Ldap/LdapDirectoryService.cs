using System.DirectoryServices.Protocols;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;

namespace SealForge.Infrastructure.Ldap;

/// <summary>
/// Admin-only LDAP operations: connectivity tests and username-to-DN lookups.
/// Lookups always use the realm's service bind; an anonymous search would not
/// reliably see the directory.
/// </summary>
public sealed class LdapDirectoryService : ILdapDirectoryService
{
    private readonly ILogger<LdapDirectoryService> _logger;

    public LdapDirectoryService(ILogger<LdapDirectoryService> logger) => _logger = logger;

    public async Task<LdapConnectionTestResult> TestConnectionAsync(
        AuthRealm realm,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(realm);

        _logger.LogInformation(
            "LDAP connection test for realm {Realm}: server={Server} port={Port} transport={Transport}",
            realm.Name, realm.LdapServer, realm.LdapPort, realm.LdapTransportMode);

        try
        {
            using var timeout = LdapConnectionFactory.CreateTimeoutSource(cancellationToken);
            return await Task.Run(() => TestConnectionCore(realm), timeout.Token)
                .WaitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Unreachable(realm, "The LDAP server did not respond in time.");
        }
        catch (Exception exception) when (IsExpected(exception))
        {
            // Administrators get the directory's own diagnosis; that is the whole
            // point of the test button.
            var message = LdapError.Describe(exception);
            if (LdapAuthenticator.HasServiceBind(realm) &&
                LdapConnectionFactory.ResolveBindName(realm, realm.LdapBindIdentity!) !=
                realm.LdapBindIdentity!.Trim())
            {
                message +=
                    $" The bind account was sent as {LdapConnectionFactory.ResolveBindName(realm, realm.LdapBindIdentity)}, " +
                    "expanded from the base DN; enter the full distinguished name if it is not a UPN.";
            }

            _logger.LogWarning(
                "LDAP connection test failed for realm {Realm}: {Message}", realm.Name, message);
            return new LdapConnectionTestResult(false, message);
        }
    }

    public async Task<LdapDirectoryResult> ResolveDistinguishedNameAsync(
        AuthRealm realm,
        string username,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(realm);

        if (string.IsNullOrWhiteSpace(username))
            return new LdapDirectoryResult(false, "Username is required.", null);

        if (!LdapAuthenticator.HasServiceBind(realm))
        {
            return new LdapDirectoryResult(
                false,
                "A bind identity and bind secret are required to look up directory users.",
                null);
        }

        _logger.LogInformation(
            "LDAP lookup for realm {Realm}: server={Server} port={Port} transport={Transport}",
            realm.Name, realm.LdapServer, realm.LdapPort, realm.LdapTransportMode);

        try
        {
            using var timeout = LdapConnectionFactory.CreateTimeoutSource(cancellationToken);
            return await Task.Run(
                    () => ResolveCore(realm, username.Trim()),
                    timeout.Token)
                .WaitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return UnreachableLookup(realm, "The LDAP server did not respond in time.");
        }
        catch (Exception exception) when (IsExpected(exception))
        {
            var reason = LdapError.Describe(exception);
            _logger.LogWarning(
                "LDAP directory lookup failed for {Username} in realm {Realm}: {Reason}",
                username, realm.Name, reason);
            return new LdapDirectoryResult(false, reason, null);
        }
    }

    public async Task<LdapDirectoryListResult> ListAccountsAsync(
        AuthRealm realm,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(realm);

        if (!LdapAuthenticator.HasServiceBind(realm))
        {
            return new LdapDirectoryListResult(
                false,
                "A bind identity and bind secret are required to list directory users.",
                []);
        }

        try
        {
            using var timeout = LdapConnectionFactory.CreateTimeoutSource(
                cancellationToken, TimeSpan.FromSeconds(60));
            return await Task.Run(
                    () => ListCore(realm),
                    timeout.Token)
                .WaitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new LdapDirectoryListResult(
                false,
                "The LDAP server did not respond in time.",
                []);
        }
        catch (Exception exception) when (IsExpected(exception))
        {
            var reason = LdapError.Describe(exception);
            _logger.LogWarning(
                exception,
                "LDAP directory listing failed for realm {Realm}: {Reason}",
                realm.Name, reason);
            return new LdapDirectoryListResult(false, reason, []);
        }
    }

    private static LdapConnectionTestResult TestConnectionCore(AuthRealm realm)
    {
        using var connection = LdapConnectionFactory.Create(
            realm, LdapConnectionFactory.CreateServiceCredential(realm));
        connection.Bind();

        var request = new SearchRequest(
            realm.LdapBaseDn,
            "(objectClass=*)",
            SearchScope.Base,
            "1.1")
        {
            SizeLimit = 1
        };
        var response = (SearchResponse)connection.SendRequest(request);

        return new LdapConnectionTestResult(
            true,
            $"Connection succeeded; the base DN returned {response.Entries.Count} entries.");
    }

    private static LdapDirectoryResult ResolveCore(AuthRealm realm, string username)
    {
        using var connection = LdapConnectionFactory.Create(
            realm, LdapConnectionFactory.CreateServiceCredential(realm));
        connection.Bind();

        var entry = LdapAuthenticator.FindSingleEntry(
            connection, realm, username, AccountAttributes);
        if (entry is null)
        {
            return new LdapDirectoryResult(
                false,
                "The LDAP search did not return exactly one matching directory account.",
                null);
        }

        var account = ReadAccount(entry, realm);
        return account is null
            ? new LdapDirectoryResult(
                false,
                "The LDAP account does not expose a usable username.",
                null)
            : new LdapDirectoryResult(
                true,
                null,
                account.DistinguishedName,
                account.DisplayName,
                account.DirectoryObjectId,
                account.Username);
    }

    private LdapDirectoryListResult ListCore(AuthRealm realm)
    {
        var attempt = 1;
        while (true)
        {
            try
            {
                return new LdapDirectoryListResult(true, null, ListPageSet(realm));
            }
            catch (Exception exception) when (attempt < 3 && LdapError.IsTransient(exception))
            {
                _logger.LogWarning(
                    exception,
                    "LDAP listing attempt {Attempt} failed for realm {Realm}: {Reason}",
                    attempt, realm.Name, LdapError.Describe(exception));
                Thread.Sleep(TimeSpan.FromMilliseconds(400 * attempt));
                attempt++;
            }
        }
    }

    private List<LdapDirectoryAccount> ListPageSet(AuthRealm realm)
    {
        const int pageSize = 250;

        var filter = string.IsNullOrWhiteSpace(realm.LdapFilter)
            ? AuthRealm.DefaultLdapFilter
            : realm.LdapFilter;
        filter = filter.Replace("{0}", "*", StringComparison.Ordinal);
        _logger.LogInformation(
            "LDAP listing for realm {Realm}: server={Server} effective={EffectiveServer} port={Port} transport={Transport} base={BaseDn} filter={Filter}",
            realm.Name, realm.LdapServer, LdapConnectionFactory.SelectReachableHost(realm),
            realm.LdapPort, realm.LdapTransportMode, realm.LdapBaseDn, filter);

        var stage = "creating the LDAP connection";
        try
        {
            using var connection = LdapConnectionFactory.Create(
                realm, LdapConnectionFactory.CreateServiceCredential(realm));

            // A bulk page can take longer than a login bind.
            stage = "binding the service account over TLS";
            connection.Timeout = TimeSpan.FromSeconds(30);
            connection.Bind();
            _logger.LogInformation("LDAP listing bind succeeded for realm {Realm}", realm.Name);

            stage = "searching the directory";
            var accounts = new List<LdapDirectoryAccount>();
            byte[]? cookie = null;
            var pages = 0;
            while (true)
            {
                var request = new SearchRequest(
                    realm.LdapBaseDn,
                    filter,
                    SearchScope.Subtree,
                    AccountAttributes);
                var pageRequest = new PageResultRequestControl(pageSize);
                if (cookie is { Length: > 0 })
                    pageRequest.Cookie = cookie;
                request.Controls.Add(pageRequest);

                var response = (SearchResponse)connection.SendRequest(request);
                _logger.LogInformation(
                    "LDAP listing page {Page} returned {Count} entries for realm {Realm}",
                    pages + 1, response.Entries.Count, realm.Name);
                foreach (SearchResultEntry entry in response.Entries)
                {
                    var account = ReadAccount(entry, realm);
                    if (account is not null)
                        accounts.Add(account);
                }

                cookie = response.Controls
                    .OfType<PageResultResponseControl>()
                    .FirstOrDefault()?
                    .Cookie;
                if (cookie is not { Length: > 0 })
                    return accounts;

                if (++pages >= 1000)
                {
                    throw new InvalidOperationException(
                        "The LDAP server did not finish paging the directory listing.");
                }
            }
        }
        catch (Exception exception) when (exception is not LdapListingException)
        {
            throw new LdapListingException(stage, exception);
        }
    }

    private static readonly string[] AccountAttributes =
    [
        "displayName", "cn", "uid", "sAMAccountName", "userPrincipalName",
        "objectGUID", "entryUUID", "ibm-entryUUID"
    ];

    private static LdapDirectoryAccount? ReadAccount(SearchResultEntry entry, AuthRealm realm)
    {
        var usernameAttribute = UsernameAttribute(realm);
        var username = FirstAttribute(entry, usernameAttribute);
        if (string.IsNullOrWhiteSpace(username))
        {
            foreach (var fallback in new[] { "sAMAccountName", "uid", "userPrincipalName", "cn" })
            {
                username = FirstAttribute(entry, fallback);
                if (!string.IsNullOrWhiteSpace(username))
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(username) ||
            string.IsNullOrWhiteSpace(entry.DistinguishedName))
        {
            return null;
        }

        return new LdapDirectoryAccount(
            username,
            entry.DistinguishedName,
            FirstAttribute(entry, "displayName") ?? FirstAttribute(entry, "cn"),
            DirectoryObjectId(entry));
    }

    private static string UsernameAttribute(AuthRealm realm)
    {
        var filter = string.IsNullOrWhiteSpace(realm.LdapFilter)
            ? AuthRealm.DefaultLdapFilter
            : realm.LdapFilter;
        var match = Regex.Match(filter, @"\(\s*([^()=]+)\s*=\s*\{0\}\s*\)");
        return match.Success ? match.Groups[1].Value.Trim() : "uid";
    }

    internal static string? DirectoryObjectId(SearchResultEntry entry)
    {
        if (entry.Attributes.Contains("objectGUID") &&
            entry.Attributes["objectGUID"] is DirectoryAttribute { Count: > 0 } objectGuid &&
            objectGuid[0] is byte[] bytes && bytes.Length == 16)
        {
            return new Guid(bytes).ToString("D");
        }

        return FirstAttribute(entry, "entryUUID")
            ?? FirstAttribute(entry, "ibm-entryUUID");
    }

    private static string? FirstAttribute(SearchResultEntry entry, string name)
    {
        if (!entry.Attributes.Contains(name))
            return null;

        return entry.Attributes[name] is DirectoryAttribute { Count: > 0 } attribute
            ? attribute[0]?.ToString()?.Trim()
            : null;
    }

    private static bool IsExpected(Exception exception) =>
        exception is LdapException or SocketException or TimeoutException or IOException
            or DirectoryOperationException or ArgumentException or AuthenticationException
            or InvalidOperationException or LdapListingException;

    private LdapConnectionTestResult Unreachable(AuthRealm realm, string message)
    {
        _logger.LogWarning(
            "LDAP connection test failed for realm {Realm}: {Message}", realm.Name, message);
        return new LdapConnectionTestResult(false, message);
    }

    private LdapDirectoryResult UnreachableLookup(AuthRealm realm, string reason)
    {
        _logger.LogWarning(
            "LDAP directory lookup unavailable for realm {Realm}: {Reason}", realm.Name, reason);
        return new LdapDirectoryResult(false, reason, null);
    }
}

/// <summary>
/// Carries the LDAP operation stage together with the underlying client or
/// directory failure so the administrator sees what failed, not only code 81.
/// </summary>
internal sealed class LdapListingException(string stage, Exception innerException)
    : Exception(stage, innerException)
{
    public string Stage { get; } = stage;
}

