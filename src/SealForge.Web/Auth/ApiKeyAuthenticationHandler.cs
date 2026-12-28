using System.Diagnostics;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Auth;

/// <summary>
/// Custom authentication handler that validates API keys via
/// <c>Authorization: Bearer &lt;api-key&gt;</c>.
/// Uses the existing <see cref="IApiKeyHasher"/>, <see cref="IApiClientAccessPolicy"/>,
/// and <see cref="IApiClientRateLimiter"/> to validate credentials.
/// API clients NEVER receive admin claims — they are only authenticated for non-admin use.
/// </summary>
public class ApiKeyAuthenticationHandler : AuthenticationHandler<ApiKeyAuthenticationOptions>
{
    public const string RateLimitExceededMessage = "Rate limit exceeded";
    public const string RateLimitRetryAfterSecondsItemKey = "SealForge.ApiRateLimit.RetryAfterSeconds";

    private readonly SealForgeDbContext _db;
    private readonly IApiKeyHasher _hasher;
    private readonly IApiClientAccessPolicy _accessPolicy;
    private readonly IApiClientRateLimiter _rateLimiter;
    private readonly IAuditService _auditService;
    private readonly IRuntimeConfigurationService? _runtimeConfiguration;

    public ApiKeyAuthenticationHandler(
        IOptionsMonitor<ApiKeyAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        SealForgeDbContext db,
        IApiKeyHasher hasher,
        IApiClientAccessPolicy accessPolicy,
        IApiClientRateLimiter rateLimiter,
        IAuditService auditService,
        IRuntimeConfigurationService? runtimeConfiguration = null)
        : base(options, logger, encoder)
    {
        _db = db;
        _hasher = hasher;
        _accessPolicy = accessPolicy;
        _rateLimiter = rateLimiter;
        _auditService = auditService;
        _runtimeConfiguration = runtimeConfiguration;
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (Response.HasStarted)
            return;

        if (Context.Items.TryGetValue(RateLimitRetryAfterSecondsItemKey, out var retryValue) &&
            retryValue is int retryAfterSeconds)
        {
            Response.StatusCode = StatusCodes.Status429TooManyRequests;
            Response.Headers.RetryAfter = retryAfterSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
            await Response.WriteAsJsonAsync(new
            {
                error = "Rate limit exceeded.",
                errorCode = "API_RATE_LIMITED"
            });
            return;
        }

        Response.StatusCode = StatusCodes.Status401Unauthorized;
        await Response.WriteAsJsonAsync(new { error = "Authentication is required." });
    }

    protected override async Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        if (Response.HasStarted)
            return;

        Response.StatusCode = StatusCodes.Status403Forbidden;
        await Response.WriteAsJsonAsync(new { error = "Access is denied." });
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string? apiKey = null;

        // Try Authorization: Bearer ***
        var authHeader = Request.Headers.Authorization.ToString();
        if (!string.IsNullOrEmpty(authHeader) && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            apiKey = authHeader["Bearer ".Length..].Trim();
        }

        if (string.IsNullOrEmpty(apiKey))
        {
            await RecordAuthenticationAccessAsync(
                AuditOutcomes.Failure,
                401,
                null,
                string.IsNullOrEmpty(authHeader) ? "Missing Authorization Bearer header" : "Malformed Authorization Bearer header");
            return AuthenticateResult.NoResult();
        }

        // The key format is "sf_<hex>" — extract the prefix for lookup
        if (!apiKey.StartsWith("sf_", StringComparison.OrdinalIgnoreCase) || apiKey.Length < 10)
        {
            await RecordAuthenticationAccessAsync(AuditOutcomes.Failure, 401, null, "Invalid API key format");
            return AuthenticateResult.Fail("Invalid API key format");
        }

        var keyPrefix = apiKey[..10];

        // Find candidate API clients by prefix
        var candidates = await _db.ApiClients
            .Where(c => c.KeyPrefix == keyPrefix && c.DeletedAt == null)
            .ToListAsync();

        // Find the matching client by validating the hash
        ApiClient? matchedClient = null;
        foreach (var candidate in candidates)
        {
            if (_hasher.Validate(apiKey, candidate.KeyHash))
            {
                matchedClient = candidate;
                break;
            }
        }

        if (matchedClient == null)
        {
            await RecordAuthenticationAccessAsync(AuditOutcomes.Failure, 401, null, "Invalid API key");
            return AuthenticateResult.Fail("Invalid API key");
        }

        // Resolve remote IP for policy check
        var remoteIp = ResolveRemoteIp();
        var requiredScope = Context.GetEndpoint()?.Metadata.GetMetadata<ApiScopeMetadata>()?.Scope;
        if (string.IsNullOrWhiteSpace(requiredScope))
        {
            const string reason = "API endpoint is missing a required scope";
            await RecordAuthenticationAccessAsync(AuditOutcomes.Denied, 401, matchedClient.Id, reason);
            return AuthenticateResult.Fail(reason);
        }

        // Validate access policy — note: isAdminEndpoint is always false for API key auth
        // because the policy layer prevents API client access to admin endpoints.
        var accessResult = _accessPolicy.ValidateAccess(matchedClient, requiredScope, remoteIp, isAdminEndpoint: false);
        if (!accessResult.IsAllowed && !accessResult.IsScopeDenied)
        {
            await RecordAuthenticationAccessAsync(AuditOutcomes.Denied, 401, matchedClient.Id, accessResult.Reason);
            return AuthenticateResult.Fail(accessResult.Reason);
        }

        // Apply the client's effective API traffic limit only after identity
        // and endpoint authorization pass, so 401/403 responses neither consume
        // quota nor turn into 429s. History is keyed by client ID, so key
        // rotation and limit changes do not reset it.
        if (accessResult.IsAllowed)
        {
            var systemLimit = _runtimeConfiguration?.Current.ApiRateLimitRequestsPerMinute
                ?? RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteDefault;
            var effectiveLimit = matchedClient.ResolveRequestsPerMinute(systemLimit, out _);
            var rateLimitDecision = await _rateLimiter.AcquireAsync(
                matchedClient.Id,
                effectiveLimit,
                TimeSpan.FromSeconds(RuntimeConfigurationDefaults.ApiRateLimitWindowSeconds),
                Context.RequestAborted);
            if (!rateLimitDecision.IsAllowed)
            {
                var retryAfterSeconds = Math.Max(
                    1,
                    (int)Math.Ceiling(rateLimitDecision.RetryAfter.TotalSeconds));
                Context.Items[RateLimitRetryAfterSecondsItemKey] = retryAfterSeconds;
                await RecordAuthenticationAccessAsync(
                    AuditOutcomes.RateLimited,
                    429,
                    matchedClient.Id,
                    RateLimitExceededMessage,
                    httpMethod: Request.Method);
                return AuthenticateResult.Fail(RateLimitExceededMessage);
            }
        }

        // Build claims — API key auth NEVER gets admin claims
        // Claim types used: name, auth method, client ID
        var claims = new List<Claim>
        {
            new Claim(ClaimTypes.Name, matchedClient.Name),
            new Claim(ClaimTypes.NameIdentifier, matchedClient.Id.ToString()),
            new Claim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodApiKey),
        };

        // Add scopes as role claims if present
        if (!string.IsNullOrEmpty(matchedClient.Scopes))
        {
            var scopes = matchedClient.Scopes.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (var scope in scopes)
            {
                claims.Add(new Claim(ClaimTypes.Role, scope));
            }
        }

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, Scheme.Name);

        // A missing endpoint scope is an authorization decision, not a credential
        // failure. Returning an authenticated principal lets ApiClientPolicy issue
        // the correct 403 response after checking the endpoint's required scope.
        await RecordAuthenticationAccessAsync(
            accessResult.IsScopeDenied ? AuditOutcomes.Denied : AuditOutcomes.Success,
            accessResult.IsScopeDenied ? 403 : 200,
            matchedClient.Id,
            accessResult.IsScopeDenied ? accessResult.Reason : "API key authenticated");

        return AuthenticateResult.Success(ticket);
    }

    private async Task RecordAuthenticationAccessAsync(
        string outcome,
        int httpStatus,
        Guid? apiClientId,
        string reason,
        string? httpMethod = null)
    {
        var sourceIp = ResolveRemoteIp();
        await _auditService.RecordAccessAsync(new AccessRecord(
            AuditEventTypes.ApiAuthentication,
            outcome,
            apiClientId.HasValue ? AuditActorTypes.ApiClient : AuditActorTypes.Anonymous,
            ActorApiClientId: apiClientId,
            SourceIp: sourceIp,
            Endpoint: Request.Path.Value,
            HttpMethod: httpMethod ?? Request.Method,
            HttpStatus: httpStatus,
            RequestId: Activity.Current?.Id ?? Context.TraceIdentifier,
            Metadata: new Dictionary<string, object?>
            {
                ["reason"] = reason
            }));
    }

    private string ResolveRemoteIp()
    {
        // ForwardedHeadersMiddleware has already validated and applied trusted proxy headers.
        // Never parse the raw forwarding header here: direct clients can provide it themselves.
        return Request.HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }
}
