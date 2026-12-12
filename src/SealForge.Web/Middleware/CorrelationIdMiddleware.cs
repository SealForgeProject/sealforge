using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace SealForge.Web.Middleware;

/// <summary>
/// Assigns a fresh correlation ID to every HTTP request, exposes it in the
/// response, and keeps all logs emitted during the request in the same scope.
///
/// Requests to diagnostic-noise paths (static assets, health, framework) are
/// logged at Debug level so they don't clutter operator-facing docker logs.
/// Application routes remain at Information for operational visibility.
/// </summary>
public sealed class CorrelationIdMiddleware
{
    public const string HeaderName = "X-Correlation-ID";
    public const string ItemKey = "SealForge.CorrelationId";

    /// <summary>
    /// Path prefixes that produce no useful diagnostic signal at Information level.
    /// Logged at Debug instead — visible when needed, silent by default.
    /// </summary>
    private static readonly PathString[] NoisePaths =
    [
        "/health",
        "/_blazor",
        "/_framework",
        "/_content",
        "/app.js",
        "/app.css",
        "/favicon"
    ];

    private readonly RequestDelegate _next;
    private readonly ILogger<CorrelationIdMiddleware> _logger;

    public CorrelationIdMiddleware(
        RequestDelegate next,
        ILogger<CorrelationIdMiddleware> logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var correlationId = Guid.NewGuid().ToString("N");
        context.Items[ItemKey] = correlationId;
        context.Response.Headers[HeaderName] = correlationId;

        using var loggingScope = _logger.BeginScope(new Dictionary<string, object?>
        {
            ["correlationId"] = correlationId
        });

        var stopwatch = Stopwatch.StartNew();
        try
        {
            await _next(context);
        }
        finally
        {
            stopwatch.Stop();
            var level = IsNoisePath(context.Request.Path)
                ? LogLevel.Debug
                : LogLevel.Information;

            _logger.Log(level,
                "HTTP {Method} {Path} completed with status code {StatusCode} in {ElapsedMs} ms",
                SanitizeLogValue(context.Request.Method),
                SanitizeLogValue(context.Request.Path.Value),
                context.Response.StatusCode,
                stopwatch.Elapsed.TotalMilliseconds);
        }
    }

    /// <summary>
    /// Logs are line-oriented. Remove line breaks from request-controlled values
    /// so a crafted request target cannot forge an additional log entry.
    /// </summary>
    private static string SanitizeLogValue(string? value) =>
        value is null ? string.Empty : value.Replace("\r", " ").Replace("\n", " ");

    private static bool IsNoisePath(PathString path)
    {
        foreach (var noise in NoisePaths)
        {
            if (path.StartsWithSegments(noise, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }
}
