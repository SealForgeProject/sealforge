using Microsoft.EntityFrameworkCore;
using Npgsql;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Web.Middleware;

/// <summary>
/// Before the first administrator exists, every page except the sign-in notice
/// and static assets is redirected to <c>/login</c>. Account creation is a host
/// TUI operation, so there is no browser bootstrap form.
/// </summary>
public sealed class BootstrapRedirectMiddleware
{
    private static readonly PathString LoginPath = "/login";

    private static readonly PathString[] AllowList =
    [
        "/login",
        "/set-language",  // Anonymous UI language selection
        "/_blazor",       // Blazor Server SignalR hub
        "/_framework",    // Blazor JS resources
        "/_content",      // Static assets (MudBlazor, etc.)
        "/app.js",
        "/app.css",
        "/css",
        "/js",
        "/favicon",
        "/swagger",
        "/health",        // Health check endpoint
        "/auth",          // Auth endpoints (signin, signout)
        "/Error",
        "/access-denied",
        "/database-unavailable",
    ];

    private readonly RequestDelegate _next;

    public BootstrapRedirectMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, SealForgeDbContext db)
    {
        var path = context.Request.Path;

        if (IsAllowed(path))
        {
            await _next(context);
            return;
        }

        // API clients cannot complete bootstrap.
        if (path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
        {
            await _next(context);
            return;
        }

        // Fail-open when the database is unreachable; DatabaseUnavailableMiddleware
        // already handles that state for interactive requests.
        bool requiresSetup;
        try
        {
            requiresSetup = await FirstAdminService.IsSetupRequiredAsync(db);
        }
        catch (Exception ex) when (ex is NpgsqlException or System.Data.Common.DbException
            or InvalidOperationException)
        {
            requiresSetup = false;
        }

        if (requiresSetup)
        {
            context.Response.Redirect(LoginPath);
            return;
        }

        await _next(context);
    }

    private static bool IsAllowed(PathString path)
    {
        foreach (var prefix in AllowList)
        {
            if (path.StartsWithSegments(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}
