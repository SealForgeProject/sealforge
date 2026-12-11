using System.Net;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Logging;

namespace SealForge.Web.Security;

/// <summary>
/// Builds the forwarded-header trust boundary for the Web service.
/// Only explicitly configured proxy addresses or networks may supply forwarded headers.
/// </summary>
public static class TrustedProxyConfiguration
{
    private static readonly string[] DefaultKnownProxies =
    [
        IPAddress.Loopback.ToString(),
        IPAddress.IPv6Loopback.ToString()
    ];

    public static ForwardedHeadersOptions Create(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var options = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor |
                               ForwardedHeaders.XForwardedProto |
                               ForwardedHeaders.XForwardedHost,
            ForwardLimit = ParseForwardLimit(configuration["ForwardedHeaders:ForwardLimit"])
        };

        options.KnownProxies.Clear();
        options.KnownIPNetworks.Clear();

        foreach (var proxy in DefaultKnownProxies.Concat(ReadValues(configuration, "ForwardedHeaders:KnownProxies")))
        {
            if (!IPAddress.TryParse(proxy, out var address))
                throw new InvalidOperationException($"ForwardedHeaders:KnownProxies contains an invalid IP address: '{proxy}'.");

            options.KnownProxies.Add(address);
        }

        foreach (var network in ReadValues(configuration, "ForwardedHeaders:KnownNetworks"))
        {
            options.KnownIPNetworks.Add(ParseNetwork(network));
        }

        return options;
    }

    /// <summary>
    /// Logs the effective forwarded-headers configuration for operational visibility.
    /// Emits a warning if only loopback addresses are trusted (no external proxy configured).
    /// </summary>
    public static void LogConfiguration(ILogger logger, ForwardedHeadersOptions options)
    {
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(options);

        var knownProxies = options.KnownProxies.Count > 0
            ? string.Join(", ", options.KnownProxies.Select(ip => ip.ToString()))
            : "(none)";
        var knownNetworks = options.KnownIPNetworks.Count > 0
            ? string.Join(", ", options.KnownIPNetworks.Select(n => n.ToString()))
            : "(none)";

        logger.LogInformation(
            "ForwardedHeaders configuration: ForwardLimit={ForwardLimit}, " +
            "KnownProxies=[{KnownProxies}], KnownNetworks=[{KnownNetworks}], Flags={Flags}",
            options.ForwardLimit,
            knownProxies,
            knownNetworks,
            options.ForwardedHeaders);

        // Warn if no external proxies are configured — the app may be accessed
        // directly without a reverse proxy, making forwarded headers untrusted.
        var hasExternalProxy = options.KnownProxies.Any(ip =>
            !IPAddress.IsLoopback(ip));
        var hasExternalNetwork = options.KnownIPNetworks.Count > 0;

        if (!hasExternalProxy && !hasExternalNetwork)
        {
            logger.LogWarning(
                "No external proxy addresses or networks are configured in ForwardedHeaders. " +
                "Forwarded headers (X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host) from " +
                "any peer outside loopback will be silently ignored. If this application should " +
                "accept headers from a reverse proxy, configure ForwardedHeaders:KnownProxies " +
                "or ForwardedHeaders:KnownNetworks.");
        }
    }

    private static int ParseForwardLimit(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return 1;

        if (!int.TryParse(value, out var limit) || limit < 1)
            throw new InvalidOperationException(
                "ForwardedHeaders:ForwardLimit must be a positive integer.");

        return limit;
    }

    private static IEnumerable<string> ReadValues(IConfiguration configuration, string key)
    {
        var section = configuration.GetSection(key);
        var childValues = section.GetChildren()
            .Select(child => child.Value)
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .SelectMany(SplitValues)
            .ToArray();

        if (childValues.Length > 0)
            return childValues;

        return SplitValues(section.Value).ToArray();
    }

    private static IEnumerable<string> SplitValues(string? value)
    {
        return (value ?? string.Empty)
            .Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    private static System.Net.IPNetwork ParseNetwork(string value)
    {
        var separator = value.LastIndexOf('/');
        if (separator <= 0 || separator == value.Length - 1)
            throw new InvalidOperationException(
                $"ForwardedHeaders:KnownNetworks contains an invalid CIDR network: '{value}'.");

        var addressText = value[..separator];
        var prefixText = value[(separator + 1)..];
        if (!IPAddress.TryParse(addressText, out var address))
            throw new InvalidOperationException(
                $"ForwardedHeaders:KnownNetworks contains an invalid network address: '{value}'.");

        var maxPrefix = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        if (!int.TryParse(prefixText, out var prefixLength) || prefixLength < 0 || prefixLength > maxPrefix)
            throw new InvalidOperationException(
                $"ForwardedHeaders:KnownNetworks contains an invalid prefix length: '{value}'.");

        return new System.Net.IPNetwork(address, prefixLength);
    }
}
