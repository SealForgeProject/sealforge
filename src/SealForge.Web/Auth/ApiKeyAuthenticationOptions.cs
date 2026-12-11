using Microsoft.AspNetCore.Authentication;

namespace SealForge.Web.Auth;

/// <summary>
/// Options for the API key authentication handler.
/// The handler only accepts API keys via the <c>Authorization: Bearer &lt;api-key&gt;</c> header.
/// </summary>
public class ApiKeyAuthenticationOptions : AuthenticationSchemeOptions
{
}
