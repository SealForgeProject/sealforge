using System.Collections.Concurrent;
using System.DirectoryServices.Protocols;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Infrastructure.Ldap;

/// <summary>
/// Builds unbound connections for a configured LDAP realm.
/// </summary>
internal static class LdapConnectionFactory
{
    private static readonly TimeSpan ConnectionTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan HostProbeTimeout = TimeSpan.FromMilliseconds(600);
    private static readonly TimeSpan HostCacheLifetime = TimeSpan.FromMinutes(2);
    private static readonly ConcurrentDictionary<(string Host, int Port), (string Host, DateTimeOffset Expires)>
        SelectedHosts = new();

    /// <summary>
    /// Bounds a directory call. The connection timeout alone does not cover a
    /// blackholed server: the OS keeps retrying the TCP connect for minutes.
    /// </summary>
    public static CancellationTokenSource CreateTimeoutSource(
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
    {
        var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        source.CancelAfter(timeout ?? ConnectionTimeout);
        return source;
    }

    /// <summary>
    /// Creates a connection with a bounded network timeout. A credential selects
    /// a basic bind; without one the connection is anonymous.
    /// </summary>
    public static LdapConnection Create(AuthRealm realm, NetworkCredential? credential = null)
    {
        ArgumentNullException.ThrowIfNull(realm);

        LdapLinuxInterop.EnableRestartOnInterrupt();

        if (!realm.IsLdap ||
            string.IsNullOrWhiteSpace(realm.LdapServer) ||
            realm.LdapPort is null ||
            string.IsNullOrWhiteSpace(realm.LdapBaseDn))
        {
            throw new ArgumentException(
                "A configured LDAP realm with server, port and base DN is required.",
                nameof(realm));
        }

        var connection = new LdapConnection(
            new LdapDirectoryIdentifier(SelectReachableHost(realm), realm.LdapPort.Value))
        {
            AuthType = credential is null ? AuthType.Anonymous : AuthType.Basic,
            AutoBind = false,
            Timeout = ConnectionTimeout
        };

        connection.SessionOptions.ProtocolVersion = 3;

        switch (realm.LdapTransportMode)
        {
            case LdapTransportMode.Ldaps:
                connection.SessionOptions.SecureSocketLayer = true;
                break;
            case LdapTransportMode.StartTls:
                connection.SessionOptions.StartTransportLayerSecurity(
                    new DirectoryControlCollection());
                break;
            case LdapTransportMode.Insecure:
                // Explicit operator opt-in. The realm form warns that bind
                // credentials travel in clear on this mode.
                break;
            default:
                throw new InvalidOperationException("Unknown LDAP transport mode.");
        }

        if (credential is not null)
            connection.Credential = credential;

        return connection;
    }

    /// <summary>
    /// A realm may name a DNS alias with several domain-controller addresses.
    /// libldap uses the first address and does not fail over, so an unreachable
    /// DC hidden behind the alias makes every bind and search time out. Probe
    /// the addresses and prefer a reachable controller's own DNS name; keeping
    /// a DNS name (rather than an IP) preserves TLS certificate validation.
    /// </summary>
    internal static string SelectReachableHost(AuthRealm realm)
    {
        var configured = realm.LdapServer!.Trim();
        var port = realm.LdapPort!.Value;
        var key = (configured.ToLowerInvariant(), port);
        if (SelectedHosts.TryGetValue(key, out var cached) &&
            cached.Expires > DateTimeOffset.UtcNow)
        {
            return cached.Host;
        }

        var selected = configured;
        if (IPAddress.TryParse(configured, out var configuredAddress))
        {
            // An IP literal cannot match a certificate's DNS SAN. Use the
            // address's verified reverse name so TLS validates the DC name.
            selected = PreferredHostNameForAddress(configured, configuredAddress);
        }
        else
        {
            try
            {
                var addresses = Dns.GetHostAddresses(configured);
                if (addresses.Length > 1)
                {
                    foreach (var address in addresses)
                    {
                        if (!CanConnect(address, port))
                            continue;

                        selected = PreferredHostName(configured, address);
                        break;
                    }
                }
            }
            catch (Exception exception) when (exception is SocketException or ArgumentException)
            {
                // Let libldap surface its normal connection error.
            }
        }

        SelectedHosts[key] = (selected, DateTimeOffset.UtcNow.Add(HostCacheLifetime));
        return selected;
    }

    private static string PreferredHostName(string configured, IPAddress address)
    {
        try
        {
            var candidate = Dns.GetHostEntry(address).HostName.TrimEnd('.');
            if (SameDnsZone(configured.TrimEnd('.'), candidate))
                return candidate;
        }
        catch (SocketException)
        {
            // Reverse DNS is optional.
        }

        return configured;
    }

    private static string PreferredHostNameForAddress(string configured, IPAddress address)
    {
        try
        {
            var candidate = Dns.GetHostEntry(address).HostName.TrimEnd('.');
            if (string.IsNullOrWhiteSpace(candidate))
                return configured;

            // Trust a reverse name only when it resolves back to the same IP.
            var forward = Dns.GetHostAddresses(candidate);
            if (forward.Any(candidateAddress => candidateAddress.Equals(address)))
                return candidate;
        }
        catch (SocketException)
        {
            // No verified reverse name; keep the configured IP.
        }

        return configured;
    }

    private static bool SameDnsZone(string first, string second)
    {
        var firstLabels = first.Split('.');
        var secondLabels = second.Split('.');
        var common = 0;
        for (int i = firstLabels.Length - 1, j = secondLabels.Length - 1;
             i >= 0 && j >= 0 &&
             string.Equals(firstLabels[i], secondLabels[j], StringComparison.OrdinalIgnoreCase);
             i--, j--)
        {
            common++;
        }

        return common >= 2;
    }

    private static bool CanConnect(IPAddress address, int port)
    {
        try
        {
            using var client = new TcpClient(address.AddressFamily);
            using var timeout = new CancellationTokenSource(HostProbeTimeout);
            client.ConnectAsync(address, port, timeout.Token)
                .AsTask()
                .GetAwaiter()
                .GetResult();
            return true;
        }
        catch (Exception exception) when (exception is SocketException or OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>
    /// Builds the service-bind credential, or null when the realm has none.
    /// </summary>
    public static NetworkCredential? CreateServiceCredential(AuthRealm realm)
    {
        ArgumentNullException.ThrowIfNull(realm);

        return LdapAuthenticator.HasServiceBind(realm)
            ? new NetworkCredential(ResolveBindName(realm, realm.LdapBindIdentity!), realm.LdapBindSecret)
            : null;
    }

    /// <summary>
    /// Directories accept a bind name as a distinguished name, a user principal
    /// name or a Windows logon name. A bare account name is turned into a UPN
    /// using the DNS domain spelled by the base DN's <c>DC=</c> components, so an
    /// administrator does not have to look up the account's DN first.
    /// </summary>
    public static string ResolveBindName(AuthRealm realm, string bindName)
    {
        ArgumentNullException.ThrowIfNull(realm);

        var name = bindName.Trim();
        if (name.Contains('=') || name.Contains('@') || name.Contains('\\'))
            return name;

        var domain = DomainFromBaseDn(realm.LdapBaseDn);
        return domain.Length == 0 ? name : $"{name}@{domain}";
    }

    private static string DomainFromBaseDn(string? baseDn)
    {
        if (string.IsNullOrWhiteSpace(baseDn))
            return string.Empty;

        var parts = baseDn
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(part => part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            .Select(part => part[3..].Trim())
            .Where(part => part.Length > 0)
            .ToArray();

        return string.Join('.', parts);
    }
}

/// <summary>
/// Classifies directory errors without leaking credentials or server detail.
/// </summary>
internal static class LdapError
{
    public static bool IsUnavailable(Exception exception) =>
        exception is SocketException or TimeoutException or IOException ||
        exception is LdapException { ErrorCode: 51 or 52 or 81 or 85 or 91 };

    /// <summary>
    /// Directory failures that a retry can clear without changing the request.
    /// </summary>
    public static bool IsTransient(Exception exception)
    {
        if (exception is LdapListingException { InnerException: { } inner })
            return IsTransient(inner);

        return exception is SocketException or TimeoutException or IOException ||
            exception is LdapException { ErrorCode: 51 or 52 or 81 or 85 or 91 } ||
            exception is DirectoryOperationException
            {
                Response.ResultCode: ResultCode.Busy or ResultCode.Unavailable
            };
    }

    public static bool IsInvalidCredentials(Exception exception) =>
        exception is LdapException { ErrorCode: 49 };

    /// <summary>
    /// Administrator-facing explanation of a failed directory call: the result
    /// code, what it means for this deployment, and the directory's own
    /// diagnostic line. The bind secret never appears in either.
    /// </summary>
    public static string Describe(Exception exception) => exception switch
    {
        LdapListingException listing => $"LDAP {listing.Stage} failed: " +
                                        Describe(listing.InnerException!),
        // StartTLS surfaces certificate and hostname failures here before a bind.
        TlsOperationException tls => "TLS negotiation failed: " +
                                     OneLine(tls.Message) + InnerDetail(tls),
        LdapException ldap => DescribeResult(ldap.ErrorCode, ldap.ServerErrorMessage) +
                              InnerDetail(ldap),
        // Searches surface the directory reply as a DirectoryOperationException
        // whose message already carries the server diagnostic.
        DirectoryOperationException operation => DescribeResult(
            operation.Response is null ? 0 : (int)operation.Response.ResultCode,
            OneLine(operation.Message).Replace(
                "An operation error occurred. ", string.Empty, StringComparison.Ordinal)) +
            InnerDetail(operation),
        AuthenticationException tls => "TLS negotiation failed: " +
                                       OneLine(tls.Message) + InnerDetail(tls),
        SocketException socket => $"The TCP connection failed: {OneLine(socket.Message)}" +
                                  InnerDetail(socket),
        TimeoutException => "The LDAP server did not respond in time.",
        _ => $"{exception.GetType().Name}: {OneLine(exception.Message)}" + InnerDetail(exception)
    };

    private static string InnerDetail(Exception exception)
    {
        var causes = new List<string>();
        for (var inner = exception.InnerException;
             inner is not null && causes.Count < 3;
             inner = inner.InnerException)
        {
            var message = OneLine(inner.Message);
            if (message.Length > 0)
                causes.Add($"{inner.GetType().Name}: {message}");
        }

        return causes.Count == 0 ? string.Empty : $" Cause: {string.Join(" -> ", causes)}";
    }

    /// <summary>
    /// Result codes an administrator can act on. Anything else falls back to the
    /// raw code plus the server diagnostic text.
    /// </summary>
    private static string? Explain(int errorCode) => errorCode switch
    {
        1 => "the server rejected the request (operationsError)",
        2 => "the request was malformed (protocolError)",
        8 => "the server requires a secure connection; simple bind over port 389 is refused " +
             "(strongAuthRequired)",
        12 => "the server requires a critical extension that was not supplied",
        32 => "the base DN does not exist (noSuchObject)",
        34 => "the base DN is not valid LDAP syntax (invalidDNSyntax)",
        48 => "this account cannot bind with the requested method, for example an expired or " +
              "blank password (inappropriateAuthentication)",
        49 => "the bind credentials were rejected (invalidCredentials)",
        50 => "the bound account is not allowed to perform this search; anonymous search is " +
              "usually disabled (insufficientAccessRights)",
        51 => "the server is busy",
        52 => "the server is unavailable",
        53 => "the server refused to perform the operation (unwillingToPerform)",
        81 => "the client lost the directory connection (serverDown); TCP, TLS, or the server may have closed it",
        85 => "the server timed out",
        89 => "the server rejected a request parameter",
        91 => "the server could not be reached (connectError)",
        _ => null
    };

    /// <summary>
    /// Active Directory reports the real cause in the "data XXX" token of the
    /// server diagnostic text, not in the result code.
    /// </summary>
    private static readonly Dictionary<string, string> ActiveDirectorySubCodes =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["525"] = "the account does not exist",
            ["52e"] = "the password is wrong",
            ["530"] = "this account is not permitted to sign in at this time",
            ["531"] = "this account is not permitted to sign in from this workstation",
            ["532"] = "the password has expired",
            ["533"] = "the account is disabled",
            ["701"] = "the account has expired",
            ["773"] = "the user must change the password before signing in",
            ["775"] = "the account is locked out"
        };

    /// <summary>
    /// Causes that directories state in prose rather than in the result code.
    /// Only consulted when no Active Directory sub-code matched.
    /// </summary>
    private static readonly (string Phrase, string Meaning)[] DiagnosticHints =
    [
        ("successful bind must be completed",
            "The directory refuses anonymous requests; set a bind identity and bind secret."),
        ("AcceptSecurityContext error",
            "The bind reached the directory but the credentials were rejected.")
    ];

    private static string DescribeResult(int errorCode, string? serverMessage)
    {
        var diagnostic = OneLine(serverMessage);
        var explanation = Explain(errorCode);

        var message = explanation is null
            ? $"LDAP result {errorCode}"
            : $"LDAP result {errorCode}: {explanation}.";

        var subCodeMatched = false;
        foreach (var (code, meaning) in ActiveDirectorySubCodes)
        {
            if (diagnostic.Contains($"data {code}", StringComparison.OrdinalIgnoreCase))
            {
                message += $" Active Directory reports {meaning} (data {code}).";
                subCodeMatched = true;
                break;
            }
        }

        if (!subCodeMatched)
        {
            foreach (var (phrase, meaning) in DiagnosticHints)
            {
                if (diagnostic.Contains(phrase, StringComparison.OrdinalIgnoreCase))
                {
                    message += $" {meaning}";
                    break;
                }
            }
        }

        if (diagnostic.Length > 0)
            message += $" Server said: {diagnostic}";

        return message;
    }

    private static string OneLine(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return string.Empty;

        var single = string.Join(
            ' ',
            text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

        return single.Length <= 300 ? single : string.Concat(single.AsSpan(0, 300), "…");
    }
}
