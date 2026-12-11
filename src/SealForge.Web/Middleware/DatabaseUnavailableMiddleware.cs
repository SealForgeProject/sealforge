using Microsoft.Extensions.Diagnostics.HealthChecks;
using SealForge.Web.Services;

namespace SealForge.Web.Middleware;

/// <summary>
/// Redirects requests to /database-unavailable when the PostgreSQL health
/// check reports Unhealthy. Reads from the in-memory snapshot so the check
/// itself never touches the database on the hot path.
///
/// Exempted paths (pass through unconditionally):
///   /health /login /database-unavailable
///   static assets (/css /js /lib /favicon etc.)
///   any path with a file extension
///
/// Fail-open: a null snapshot (service just started) does NOT block.
/// Degraded status passes; only Unhealthy triggers the redirect.
/// </summary>
public sealed class DatabaseUnavailableMiddleware
{
    private readonly RequestDelegate _next;

    private static readonly string[] ExemptPrefixes =
    [
        "/health",
        "/login",
        "/set-language",
        "/database-unavailable",
        // API clients get structured error responses (e.g. 503 + error code)
        // from the endpoints themselves; a 302 would break their semantics.
        "/api",
        // Sign-out must report a durable 503 instead of a 302 when the
        // revocation write cannot be persisted.
        "/auth/signout",
        "/auth/session-ended",
        "/css",
        "/js",
        "/lib",
        "/_content",
        "/_framework",
        "/favicon"
    ];

    public DatabaseUnavailableMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, HealthSnapshotService healthSnapshot)
    {
        var snapshot = healthSnapshot.GetCurrent();

        // Fail-open: no snapshot yet → pass through
        if (snapshot is null)
        {
            await _next(context);
            return;
        }

        // Only Unhealthy triggers the redirect; Degraded passes
        if (snapshot.Report.Entries.TryGetValue("postgres", out var entry) &&
            entry.Status == HealthStatus.Unhealthy)
        {
            if (!IsExempt(context.Request.Path.Value))
            {
                context.Response.Redirect("/database-unavailable");
                return;
            }
        }

        await _next(context);
    }

    private static bool IsExempt(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return true;

        // Any file extension → static asset, pass through
        if (Path.HasExtension(path))
            return true;

        // Prefix-based exemptions
        foreach (var prefix in ExemptPrefixes)
        {
            if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }
}
