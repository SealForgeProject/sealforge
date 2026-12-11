using SealForge.Application.Interfaces;

namespace SealForge.Web.Security;

/// <summary>
/// Reads the client IP from the current HTTP request. Forwarded headers have
/// already been applied by the pipeline, so Connection.RemoteIpAddress is the
/// real client whenever the request came through a trusted proxy.
/// </summary>
public sealed class HttpContextClientIpAccessor : IClientIpAccessor
{
    private readonly IHttpContextAccessor _httpContextAccessor;

    public HttpContextClientIpAccessor(IHttpContextAccessor httpContextAccessor)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    public string? ClientIp
    {
        get
        {
            var address = _httpContextAccessor.HttpContext?.Connection.RemoteIpAddress;
            if (address is null)
                return null;

            // nginx may hand over IPv4-mapped IPv6 (::ffff:203.0.113.5); keep the
            // canonical IPv4 form so rate limits and audit rows group correctly.
            if (address.IsIPv4MappedToIPv6)
                address = address.MapToIPv4();

            return address.ToString();
        }
    }
}
