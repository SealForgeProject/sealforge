using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Protects internal worker API endpoints with a shared-secret header.
/// Endpoints under /api/v1/ require X-Sealforge-Internal to match the
/// configured secret; /health is always allowed. The worker's status API
/// is bridge-only in production — port 8081 is not published to the host.
/// </summary>
internal sealed class InternalApiAuthMiddleware
{
    private readonly RequestDelegate _next;
    private readonly byte[] _expectedHash;
    private readonly bool _secretConfigured;
    private readonly ILogger<InternalApiAuthMiddleware> _logger;

    private static readonly PathString HealthPath = new("/health");

    public InternalApiAuthMiddleware(
        RequestDelegate next,
        IConfiguration configuration,
        ILogger<InternalApiAuthMiddleware> logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        var secret = configuration["Worker:InternalApiSecret"];
        if (string.IsNullOrEmpty(secret))
        {
            _secretConfigured = false;
            _expectedHash = [];
            _logger.LogWarning(
                "Worker:InternalApiSecret is empty — all protected endpoints will return 401.");
        }
        else
        {
            _secretConfigured = true;
            _expectedHash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(secret));
        }
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // /health is always allowed without authentication.
        if (context.Request.Path.Equals(HealthPath, StringComparison.OrdinalIgnoreCase))
        {
            await _next(context);
            return;
        }

        // Every non-health path is protected, including future endpoints.
        // Fail-closed: secret not configured → 401.
        if (!_secretConfigured)
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        var headerValue = context.Request.Headers["X-Sealforge-Internal"].FirstOrDefault();
        if (string.IsNullOrEmpty(headerValue))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        // Constant-time comparison via hashes: both digests are always
        // exactly 32 bytes, so CryptographicOperations.FixedTimeEquals
        // can compare them without leaking length or position.
        var receivedHash = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(headerValue));
        if (!CryptographicOperations.FixedTimeEquals(_expectedHash, receivedHash))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }

        await _next(context);
    }

}
