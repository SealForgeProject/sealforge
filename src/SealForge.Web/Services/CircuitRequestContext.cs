using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using SealForge.Web.Security;

namespace SealForge.Web.Services;

/// <summary>
/// Circuit-scoped replacement for reading the ambient HttpContext inside
/// interactive Blazor components. The real HTTP request IP is captured once at
/// circuit start; authentication state comes from the circuit's provider.
/// </summary>
public sealed class CircuitRequestContext
{
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly AuthenticationStateProvider _authenticationStateProvider;
    private readonly string _fallbackRateLimitKey = $"circuit:{Guid.NewGuid():N}";
    private string? _clientIp;
    private string? _binding;
    private string? _userAgent;
    private bool _captured;

    public CircuitRequestContext(
        IHttpContextAccessor httpContextAccessor,
        AuthenticationStateProvider authenticationStateProvider)
    {
        _httpContextAccessor = httpContextAccessor;
        _authenticationStateProvider = authenticationStateProvider;
    }

    /// <summary>
    /// Called by the circuit handler at open/reconnect, while the HTTP request
    /// that established the circuit is still ambient.
    /// </summary>
    public void CaptureFromHttpContext()
    {
        var context = _httpContextAccessor.HttpContext;
        if (context is null)
            return;

        _clientIp = ClientRequestBinding.NormalizeIp(context.Connection.RemoteIpAddress);
        _userAgent = context.Request.Headers.UserAgent.ToString();
        _binding = ClientRequestBinding.Create(_clientIp, _userAgent);
        _captured = true;
    }

    public string? ClientIp
    {
        get
        {
            EnsureCaptured();
            return _clientIp;
        }
    }

    public string? ClientBinding
    {
        get
        {
            EnsureCaptured();
            return _binding;
        }
    }

    /// <summary>
    /// A per-circuit fallback key when the real IP is unavailable. It is never
    /// shared between clients, so it cannot create a cross-client "unknown" bucket.
    /// </summary>
    public string RateLimitKey => ClientIp ?? _fallbackRateLimitKey;

    public async Task<ClaimsPrincipal> GetUserAsync()
    {
        try
        {
            var state = await _authenticationStateProvider.GetAuthenticationStateAsync();
            if (state.User.Identity?.IsAuthenticated == true)
                return state.User;
        }
        catch
        {
            // Fall through to the ambient request principal below.
        }

        // During the initial HTTP render the circuit provider is not populated
        // yet; the request principal is still authoritative. Interactive
        // circuits use the provider above.
        var requestUser = _httpContextAccessor.HttpContext?.User;
        return requestUser ?? new ClaimsPrincipal(new ClaimsIdentity());
    }

    private void EnsureCaptured()
    {
        if (!_captured)
            CaptureFromHttpContext();
    }
}
