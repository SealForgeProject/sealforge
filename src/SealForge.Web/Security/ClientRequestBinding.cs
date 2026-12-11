using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace SealForge.Web.Security;

/// <summary>
/// Builds the server-side binding between a login nonce and the browser that
/// initiated it. The binding is derived from the forwarded-header-aware client
/// IP and User-Agent; it is never sent to the client.
/// </summary>
public static class ClientRequestBinding
{
    public static string? Create(string? clientIp, string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(clientIp))
            return null;

        var material = $"{clientIp.Trim().ToLowerInvariant()}\n{userAgent?.Trim() ?? string.Empty}";
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(material)));
    }

    public static string? FromHttpContext(HttpContext context)
    {
        var address = context.Connection.RemoteIpAddress;
        if (address is not null && address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        return Create(address?.ToString(), context.Request.Headers.UserAgent.ToString());
    }

    public static string? NormalizeIp(IPAddress? address)
    {
        if (address is null)
            return null;
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        return address.ToString();
    }
}
