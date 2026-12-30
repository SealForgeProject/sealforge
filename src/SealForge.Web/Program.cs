using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http.Features;
using MudBlazor.Services;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Primitives;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Policies;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Infrastructure.Logging;
using SealForge.Infrastructure.Ldap;
using SealForge.Infrastructure.Services;
using SealForge.Infrastructure.Storage;
using SealForge.Web.Auth;
using SealForge.Web.Components;
using SealForge.Web.HealthChecks;
using SealForge.Web.Infrastructure;
using SealForge.Web.Localization;
using SealForge.Web.Middleware;
using SealForge.Web.Security;
using SealForge.Web.Services;
using SealForge.Web.Ui;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);

// Provisioned secrets (INTERNAL_API_SECRET, SecretProtector key) are written
// by the one-shot sealforge-secret-init service into the shared app-secrets
// volume. AddKeyPerFile maps file names to config keys
// (Worker__InternalApiSecret -> Worker:InternalApiSecret); env vars still win
// when both are present, which keeps local dev overrides working.
builder.Configuration.AddKeyPerFile(
    directoryPath: "/run/sealforge-secrets",
    optional: true,
    reloadOnChange: false);

var artifactStoragePath = builder.Configuration["HealthChecks:ArtifactStoragePath"]
    ?? "/var/lib/sealforge/artifacts";
var dataProtectionKeysPath = builder.Configuration["HealthChecks:DataProtectionKeysPath"]
    ?? "/var/lib/sealforge/dataprotection-keys";

// Emit one structured JSON object per log entry for container/SIEM ingestion.
builder.Logging.AddSealForgeJsonConsole();

// ── Upload Size Configuration ────────────────────────────────
// Parse SEALFORGE_MAX_UPLOAD_SIZE; fail startup if invalid or over-cap.
var maxUploadSizeValue = builder.Configuration.GetValue<string>("SEALFORGE_MAX_UPLOAD_SIZE") ?? "1024m";
var maxUploadSizeBytes = UploadSizeParser.ParseToBytes(maxUploadSizeValue);

builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = maxUploadSizeBytes;
});

builder.Services.Configure<FormOptions>(options =>
{
    options.MultipartBodyLengthLimit = maxUploadSizeBytes;
});


// Add services to the container.
var sealForgeConnectionString = builder.Configuration.GetConnectionString("SealForgeDb") ??
    "Host=localhost;Database=sealforge;Username=postgres;Password=postgres";

// AddSealForgeDbContext registers SealForgeDbContext as Scoped (Blazor-compatible).
// Simplest approach — avoids EF Core 10's IDbContextFactory singleton→scoped DI conflict.
builder.Services.AddDbContext<SealForgeDbContext>((serviceProvider, options) =>
    options.UseNpgsql(sealForgeConnectionString)
        .UseApplicationServiceProvider(serviceProvider));
builder.Services.AddSingleton<IDatabaseLockService, PostgresDatabaseLockService>();
builder.Services.AddSingleton<IRuntimeConfigurationService, RuntimeConfigurationService>();
builder.Services.AddSingleton<DisplayTimeZoneFormatter>();

// Advertise optional job idempotency on the permissions endpoint unless the
// operator sets SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE=off during a mixed rollout.
var jobIdempotencyAdvertiseValue =
    builder.Configuration["SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE"] ?? "on";
var advertiseJobIdempotency =
    !string.Equals(jobIdempotencyAdvertiseValue, "off", StringComparison.OrdinalIgnoreCase) &&
    !string.Equals(jobIdempotencyAdvertiseValue, "false", StringComparison.OrdinalIgnoreCase) &&
    jobIdempotencyAdvertiseValue != "0";

// Advisory release check; enabled unless the operator sets
// SEALFORGE_UPDATE_CHECK=off. Network failures leave the previous snapshot.
var updateCheckValue = builder.Configuration["SEALFORGE_UPDATE_CHECK"] ?? "on";
var updateCheckEnabled =
    !string.Equals(updateCheckValue, "off", StringComparison.OrdinalIgnoreCase) &&
    !string.Equals(updateCheckValue, "false", StringComparison.OrdinalIgnoreCase) &&
    updateCheckValue != "0";
builder.Services.AddSingleton(new ReleaseUpdateOptions { Enabled = updateCheckEnabled });
builder.Services.AddHttpClient(ReleaseUpdateService.HttpClientName, client =>
{
    client.BaseAddress = new Uri("https://api.github.com/", UriKind.Absolute);
    client.Timeout = TimeSpan.FromSeconds(5);
    client.DefaultRequestHeaders.UserAgent.ParseAdd($"SealForge/{ProductVersion.Value}");
    client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
});
builder.Services.AddSingleton<IReleaseUpdateService, ReleaseUpdateService>();
builder.Services.AddHostedService<ReleaseUpdateMonitor>();

builder.Services.Configure<DiskSpaceHealthCheckOptions>(options =>
{
    options.ArtifactStoragePath = artifactStoragePath;
    options.PgDataPath = builder.Configuration["HealthChecks:PgDataPath"];
    options.DegradedUsageThreshold = builder.Configuration.GetValue(
        "HealthChecks:DiskDegradedUsageThreshold", 0.90d);
});
builder.Services.AddSingleton<IDiskSpaceProbe, DriveInfoDiskSpaceProbe>();
builder.Services.AddHealthChecks()
    .AddCheck<NpgsqlHealthCheck>("postgres", failureStatus: HealthStatus.Unhealthy)
    .AddCheck<WorkerLivenessHealthCheck>("worker", failureStatus: HealthStatus.Degraded)
    .AddCheck<DiskSpaceHealthCheck>("disk-space", failureStatus: HealthStatus.Degraded)
    .AddCheck<WorkerTokenHealthCheck>("token-health", failureStatus: HealthStatus.Degraded)
    .AddCheck<TrustBundleHealthCheck>("trust-bundle", failureStatus: HealthStatus.Degraded)
    .AddCheck<RateLimitPersistenceHealthCheck>("rate-limit-persistence", failureStatus: HealthStatus.Unhealthy);

builder.Services.AddScoped<IAuditService, DefaultAuditService>();
// Audit rows inherit the request's client IP when a writer omits SourceIp.
// Singleton: IHttpContextAccessor is itself singleton and reads the ambient
// request, so this is safe from either a scoped or the root provider.
builder.Services.AddSingleton<IClientIpAccessor, HttpContextClientIpAccessor>();
builder.Services.AddScoped<ILoginRateLimitAuditPublisher, LoginRateLimitAuditPublisher>();
builder.Services.AddScoped<DownloadGate>();
builder.Services.AddScoped<ISigningPermissionAuthorizationService, SigningPermissionAuthorizationService>();
builder.Services.AddScoped<SigningJobQueueService>();
builder.Services.AddScoped<SigningJobActions>();
builder.Services.AddSingleton<NupkgInnerSigningPreflight>();
builder.Services.AddSingleton<NupkgInnerLimitPolicyEvaluator>();
builder.Services.AddScoped<IHealthWarningService, HealthWarningService>();
builder.Services.AddScoped<IHealthWarningDataProvider, HealthWarningDataProvider>();
builder.Services.AddScoped<ITokenHealthProvider, TokenHealthProvider>();
builder.Services.AddScoped<INotificationService, NotificationService>();
builder.Services.AddScoped<NotificationMessageFormatter>();
builder.Services.AddScoped<LanguageSwitchGuard>();
builder.Services.AddScoped<SigningJobStatusText>();

// Retention: periodic cleanup of expired artifacts
builder.Services.AddSingleton<IArtifactRetentionService, ArtifactRetentionService>();
builder.Services.AddHostedService(sp => (ArtifactRetentionService)sp.GetRequiredService<IArtifactRetentionService>());

// Page-scoped polling uses real timers in production and manual timers in bUnit.
builder.Services.AddSingleton<IPagePollingTimerFactory, PeriodicPagePollingTimerFactory>();

// Health snapshot: periodic background collection + cache for /health and Health page
builder.Services.AddSingleton<HealthSnapshotService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<HealthSnapshotService>());
builder.Services.AddHostedService<HealthAlertMonitor>();

// ── Security Services ────────────────────────────────────────────
builder.Services.AddScoped<IApiKeyHasher, ApiKeyHasher>();
builder.Services.AddScoped<IApiKeyCredentialService, ApiKeyCredentialService>();
builder.Services.AddScoped<IApiClientAccessPolicy, ApiClientAccessPolicy>();
builder.Services.AddSingleton<TimeProvider>(TimeProvider.System);
builder.Services.AddMemoryCache();
builder.Services.AddSingleton<MfaReVerificationTicketStore>();
builder.Services.AddSingleton<JobDownloadTicketStore>();
builder.Services.AddSingleton<ISessionActivityStore, SessionActivityStore>();
builder.Services.AddSingleton<PostgresApiClientRateLimiter>();
builder.Services.AddSingleton<IApiClientRateLimiter>(sp =>
    sp.GetRequiredService<PostgresApiClientRateLimiter>());
builder.Services.AddSingleton<IApiClientRateLimitAdministration>(sp =>
    sp.GetRequiredService<PostgresApiClientRateLimiter>());
// Active login/password-reset blocks and API request entries share
// rate_limit_entries; blocks hydrate IActiveRateLimitBlockStore and API
// request history is enforced by IApiClientRateLimiter.
builder.Services.AddSingleton<IActiveRateLimitBlockStore, EfActiveRateLimitBlockStore>();
builder.Services.AddSingleton<InMemoryInteractiveLoginRateLimiter>(_ =>
    new InMemoryInteractiveLoginRateLimiter(
        maxFailures: 5,
        failureWindowSeconds: 300,
        blockDurationSeconds: 900));
builder.Services.AddSingleton<IInteractiveLoginRateLimiter>(sp =>
    sp.GetRequiredService<InMemoryInteractiveLoginRateLimiter>());
builder.Services.AddSingleton<IAdminMfaStepUpRateLimiter>(_ =>
    new InMemoryAdminMfaStepUpRateLimiter(
        maxFailures: 3,
        failureWindowSeconds: 300,
        blockDurationSeconds: 900));
builder.Services.AddSingleton<InMemoryPasswordResetRateLimiter>(_ =>
    new InMemoryPasswordResetRateLimiter(
        consumeMaxFailures: 10,
        generateMaxRequests: 20,
        windowSeconds: 900,
        blockDurationSeconds: 900));
builder.Services.AddSingleton<IPasswordResetRateLimiter>(sp =>
    sp.GetRequiredService<InMemoryPasswordResetRateLimiter>());
builder.Services.AddSingleton<RateLimitPersistenceHealthState>();
builder.Services.AddSingleton<RateLimitBlockPersistenceService>();
builder.Services.AddSingleton<IRateLimitBlockPersistence>(sp =>
    sp.GetRequiredService<RateLimitBlockPersistenceService>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<RateLimitBlockPersistenceService>());
builder.Services.AddScoped<IInteractiveMfaPolicy, InteractiveMfaPolicy>();
builder.Services.AddScoped<ILdapLoginPolicy, LdapLoginPolicy>();
// LDAP runs through System.DirectoryServices.Protocols. Login depends only on
// ILdapAuthenticator; admin directory lookups use ILdapDirectoryService.
builder.Services.AddScoped<ILdapAuthenticator, LdapAuthenticator>();
builder.Services.AddScoped<ILdapDirectoryService, LdapDirectoryService>();
builder.Services.AddScoped<ITotpVerificationService, TotpVerificationService>();
builder.Services.AddScoped<InteractiveLoginService>();
builder.Services.AddScoped<AdminPasswordResetService>();
builder.Services.AddScoped<AccountService>();
builder.Services.AddScoped<InteractiveMfaFreshnessService>();
builder.Services.AddScoped<MfaReVerificationService>();
builder.Services.AddSingleton<LoginResultCache>();

builder.Services.AddScoped<SecurityStampValidator>();
builder.Services.AddScoped<SessionManagementService>();

// Register secret protector for encrypted storage (TOTP secrets, LDAP bind secrets, etc.)
var secretProtectorKeyPath = builder.Configuration.GetValue<string>("SecretProtector:KeyFilePath")
    ?? "/run/secrets/sealforge_protector_key";
var fallbackEnvironmentAllowed = builder.Environment.IsDevelopment()
    || builder.Environment.IsEnvironment("Testing")
    || builder.Environment.IsEnvironment("IntegrationTest");
var secretProtectorAllowDevelopmentFallback = fallbackEnvironmentAllowed
    && builder.Configuration.GetValue("SecretProtector:AllowDevelopmentFallback", true);
var configuredFailOnMissingKey = builder.Configuration.GetValue<bool?>("SecretProtector:FailOnMissingKey");
var secretProtectorFailOnMissingKey = configuredFailOnMissingKey ?? !secretProtectorAllowDevelopmentFallback;

// Construct eagerly so invalid production key material fails before the host can
// read or write protected secrets. The fallback is never allowed in production.
var secretProtector = new FileBasedSecretProtector(
    secretProtectorKeyPath,
    failOnMissingKey: secretProtectorFailOnMissingKey,
    allowDevelopmentFallback: secretProtectorAllowDevelopmentFallback);
builder.Services.AddSingleton<ISecretProtector>(secretProtector);

// Register the admin action auth service BEFORE auth middleware so it's available
builder.Services.AddScoped<IAdminActionAuthorizationService, DefaultAdminActionAuthorizationService>();

// ── Session C-layer: circuit-aware session validation ────────────
// Revalidating provider — checks session store + security stamp every 30 s
// and flips stale circuits to anonymous.
builder.Services.AddScoped<SealForgeRevalidatingAuthenticationStateProvider>();
builder.Services.AddScoped<AuthenticationStateProvider>(sp =>
    sp.GetRequiredService<SealForgeRevalidatingAuthenticationStateProvider>());

// Per-action guard — closes the ≤30 s revalidation window for mutating ops.
builder.Services.AddScoped<ISessionAuthorizationGuard, SessionAuthorizationGuard>();
builder.Services.AddScoped<ISessionRevocationStore, EfSessionRevocationStore>();
builder.Services.AddScoped<SecurityStampRevocationFallback>();

// Circuit handler — defense-in-depth reconnect validation + observability.
builder.Services.AddScoped<CircuitHandler, SessionCircuitHandler>();
// Circuit-scoped IP/authentication snapshot; components must not read HttpContext.
builder.Services.AddScoped<CircuitRequestContext>();

// Admin management services for user enable/disable/role and signing assignment CRUD
builder.Services.AddScoped<IUserManagementService, AdminUserManagementService>();
builder.Services.AddScoped<ILdapUserSyncService, LdapUserSyncService>();
builder.Services.AddScoped<AdminAuthRealmService>();
builder.Services.AddScoped<ISigningAssignmentManagementService, AdminSigningAssignmentManagementService>();
builder.Services.AddScoped<AdminApiClientService>();
builder.Services.AddScoped<RateLimitAdminService>();
builder.Services.AddScoped<AdminRuntimeConfigurationService>();
builder.Services.AddScoped<ITokenConfigurationService, AdminTokenConfigurationService>();
builder.Services.AddScoped<ITokenMigrationService, AdminTokenMigrationService>();

// ── Worker internal API auth handler ───────────────────────────
// Every Web→worker HTTP call must carry the shared secret. The handler
// is transient so the HttpClientFactory creates a fresh instance per
// request, and the secret is read once at resolution time.
builder.Services.AddTransient<WorkerInternalAuthHandler>();

var workerStatusApiUrl = builder.Configuration["Worker:StatusApiUrl"]
    ?? "http://sealforge-worker-jsign:8081/";
var workerStatusApiTimeoutSeconds = builder.Configuration.GetValue(
    "Worker:StatusApiTimeoutSeconds", 15);
builder.Services.AddHttpClient<WorkerTokenStatusService>(client =>
{
    client.BaseAddress = new Uri(workerStatusApiUrl, UriKind.Absolute);
    client.Timeout = TimeSpan.FromSeconds(Math.Clamp(workerStatusApiTimeoutSeconds, 1, 30));
})
    .AddHttpMessageHandler<WorkerInternalAuthHandler>();

builder.Services.AddHttpClient<TrustBundleStatusService>(client =>
{
    client.BaseAddress = new Uri(workerStatusApiUrl, UriKind.Absolute);
    client.Timeout = TimeSpan.FromSeconds(Math.Clamp(workerStatusApiTimeoutSeconds, 1, 30));
})
    .AddHttpMessageHandler<WorkerInternalAuthHandler>();

builder.Services.AddHttpClient<ICertificateKeyVerifier, WorkerCertificateKeyVerifier>(client =>
{
    client.BaseAddress = new Uri(workerStatusApiUrl, UriKind.Absolute);
    client.Timeout = TimeSpan.FromSeconds(Math.Clamp(workerStatusApiTimeoutSeconds, 1, 30));
}).AddHttpMessageHandler<WorkerInternalAuthHandler>();

builder.Services.AddHttpClient<ICertificateKeyVerifierWithPin, WorkerCertificateKeyVerifier>(client =>
{
    client.BaseAddress = new Uri(workerStatusApiUrl, UriKind.Absolute);
    client.Timeout = TimeSpan.FromSeconds(Math.Clamp(workerStatusApiTimeoutSeconds, 1, 30));
}).AddHttpMessageHandler<WorkerInternalAuthHandler>();

builder.Services.AddHttpClient<WorkerTokenSlotsService>(client =>
{
    client.BaseAddress = new Uri(workerStatusApiUrl, UriKind.Absolute);
    client.Timeout = TimeSpan.FromSeconds(Math.Clamp(workerStatusApiTimeoutSeconds, 1, 30));
})
    .AddHttpMessageHandler<WorkerInternalAuthHandler>();

builder.Services.AddHttpClient<WorkerPinSecretService>(client =>
{
    client.BaseAddress = new Uri(workerStatusApiUrl, UriKind.Absolute);
    client.Timeout = TimeSpan.FromSeconds(Math.Clamp(workerStatusApiTimeoutSeconds, 1, 30));
})
    .AddHttpMessageHandler<WorkerInternalAuthHandler>();

builder.Services.AddHttpClient("WorkerTokenHealth", client =>
{
    client.BaseAddress = new Uri(workerStatusApiUrl, UriKind.Absolute);
    client.Timeout = TimeSpan.FromSeconds(Math.Clamp(workerStatusApiTimeoutSeconds, 1, 30));
})
    .AddHttpMessageHandler<WorkerInternalAuthHandler>();

// ── Authentication ───────────────────────────────────────────────
builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultAuthenticateScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    })
    .AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options =>
    {
        options.Cookie.Name = ".SealForge.Auth";
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.ExpireTimeSpan = TimeSpan.FromMinutes(RuntimeConfigurationDefaults.SessionAbsoluteLifetimeMaximumMinutes);
        options.SlidingExpiration = false;
        options.LoginPath = "/login";
        options.LogoutPath = "/logout";
        options.AccessDeniedPath = "/access-denied";

        // Enforce idle timeout and absolute lifetime via cookie claims
        // and server-authoritative activity store, then validate user
        // security stamp for session revocation.
        options.Events = new CookieAuthenticationEvents
        {
            OnValidatePrincipal = async context =>
            {
                var now = DateTimeOffset.UtcNow;
                var principal = context.Principal;

                var sessionManagement = context.HttpContext.RequestServices
                    .GetRequiredService<SessionManagementService>();
                var sessionResult = await sessionManagement.ValidateAsync(
                    principal,
                    now,
                    context.HttpContext.RequestAborted);
                if (!sessionResult.IsValid)
                {
                    if (sessionResult.ValidationUnavailable)
                    {
                        context.HttpContext.Items[AuthConstants.SessionValidationUnavailableItem] = true;
                    }

                    context.RejectPrincipal();
                    return;
                }

                if (principal is null)
                {
                    context.RejectPrincipal();
                    return;
                }

                // Validate user security stamp against DB — reject if user missing,
                // disabled, or stamp has been rotated (session revoked).
                // Fail-closed: when the DB is unreachable the stamp cannot be
                // verified — reject the principal instead of letting the
                // request surface a 500 (the DB-down middleware redirects
                // interactive requests to /database-unavailable shortly after).
                var validator = context.HttpContext.RequestServices
                    .GetRequiredService<SecurityStampValidator>();
                try
                {
                    var stampResult = await validator.ValidateAsync(principal);
                    if (!stampResult.IsValid)
                    {
                        // Proactively revoke in the store so sibling circuits
                        // see the revocation immediately.
                        var store = context.HttpContext.RequestServices
                            .GetRequiredService<ISessionActivityStore>();
                        var sid = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
                        if (!string.IsNullOrWhiteSpace(sid))
                        {
                            store.Revoke(sid, "security-stamp-invalid");
                        }
                        context.RejectPrincipal();
                        return;
                    }
                }
                catch (Exception ex) when (ex is NpgsqlException or System.Data.Common.DbException
                    || ex.InnerException is NpgsqlException or System.Data.Common.DbException)
                {
                    context.HttpContext.Items[AuthConstants.SessionValidationUnavailableItem] = true;
                    context.RejectPrincipal();
                    return;
                }

                // Update last activity timestamp and renew the cookie
                // (claims mutation requires re-issuing the ticket)
                if (SessionManagementService.RefreshLastActivityClaim(principal, now))
                {
                    context.ShouldRenew = true;
                }
            }
        };
    })
    .AddScheme<ApiKeyAuthenticationOptions, ApiKeyAuthenticationHandler>(
        AuthConstants.ApiKeyScheme, null);

// ── Authorization Policies ──────────────────────────────────────
builder.Services.AddAuthorization(options =>
{
    // API client policy: requires API key authentication
    options.AddPolicy(AuthConstants.ApiClientPolicy, policy =>
    {
        policy.AuthenticationSchemes.Add(AuthConstants.ApiKeyScheme);
        policy.RequireAuthenticatedUser();
        policy.RequireClaim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodApiKey);
        policy.RequireAssertion(context =>
        {
            var requiredScope = (context.Resource as HttpContext)?
                .GetEndpoint()?
                .Metadata
                .GetMetadata<ApiScopeMetadata>()?
                .Scope;

            return !string.IsNullOrWhiteSpace(requiredScope) &&
                context.User.HasClaim(claim =>
                    claim.Type == ClaimTypes.Role &&
                    string.Equals(claim.Value, requiredScope, StringComparison.OrdinalIgnoreCase));
        });
    });

    // Interactive user policy: requires interactive cookie with MFA (admin not required)
    options.AddPolicy(AuthConstants.InteractiveUserPolicy, policy =>
    {
        policy.AuthenticationSchemes.Add(CookieAuthenticationDefaults.AuthenticationScheme);
        policy.RequireAuthenticatedUser();
        policy.RequireClaim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive);
        policy.RequireClaim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue);
    });

    // Interactive admin policy: requires interactive cookie with MFA and admin role
    options.AddPolicy(AuthConstants.InteractiveAdminPolicy, policy =>
    {
        policy.AuthenticationSchemes.Add(CookieAuthenticationDefaults.AuthenticationScheme);
        policy.RequireAuthenticatedUser();
        policy.RequireClaim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive);
        policy.RequireClaim(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue);
        policy.RequireClaim(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue);
        policy.RequireRole("InteractiveUser");
    });
});

// Razor components and Blazor Server
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

// UI resources live under Resources/ and are resolved through
// IStringLocalizer<SealForge.Web.SharedResource>.
builder.Services.AddLocalization(options => options.ResourcesPath = "Resources");
builder.Services.AddScoped<SealForge.Web.Localization.UiCultureState>();
builder.Services.AddScoped<Microsoft.Extensions.Localization.IStringLocalizer<SealForge.Web.SharedResource>,
    SealForge.Web.Localization.CultureAwareSharedResourceLocalizer>();

// MudBlazor — Material Design component library
builder.Services.AddMudServices();

builder.Services.AddCascadingAuthenticationState();

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

builder.Services.AddScoped<IArtifactTypeDetector, ArtifactTypeDetector>();
builder.Services.AddScoped<IArtifactStorage>(sp =>
    new LocalArtifactStorage(artifactStoragePath));

// HttpContext accessor for login pages
builder.Services.AddHttpContextAccessor();

// DataProtection key persistence (avoid ephemeral key warning on every restart)
builder.Services.AddDataProtection()
    .SetApplicationName("SealForge")
    .PersistKeysToFileSystem(new DirectoryInfo(dataProtectionKeysPath));

var app = builder.Build();

// Establish the correlation scope before any request-processing middleware.
app.UseMiddleware<CorrelationIdMiddleware>();

// ── Forwarded Headers (HTTPS termination behind Nginx) ──────────
// Trust forwarded headers only from explicitly configured proxy
// addresses/networks. Broad RFC1918 trust would let a direct Web
// exposure accept attacker-controlled forwarding headers.
// The configured flags include ForwardedHeaders.XForwardedFor,
// ForwardedHeaders.XForwardedProto, and ForwardedHeaders.XForwardedHost.
var forwardedHeadersOptions = TrustedProxyConfiguration.Create(builder.Configuration);

// Log the active proxy trust configuration for operational visibility.
// A warning is emitted if no external proxies are configured — the app
// would silently ignore all forwarded headers from non-loopback peers,
// meaning direct access (without Nginx) safely uses the raw peer IP
// but loses the real client IP behind a proxy.
TrustedProxyConfiguration.LogConfiguration(app.Logger, forwardedHeadersOptions);

app.UseForwardedHeaders(forwardedHeadersOptions);

// Resolve the UI language before authentication so login and layout text use
// the cookie or Accept-Language selection on the first response.
app.UseMiddleware<UiCultureMiddleware>();

// ── Auto-migrate database on startup ────────────────────────────
// Skip DB operations in IntegrationTest environment (WebApplicationFactory tests).
if (!app.Environment.IsEnvironment("IntegrationTest"))
{
    using (var scope = app.Services.CreateScope())
    {
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        try
        {
            var workerDbPassword = builder.Configuration["WorkerDbPassword"]
                ?? "sealforge_worker_pw";
            await DatabaseStartupInitializer.InitializeAsync(db, workerDbPassword);
            // Load persisted runtime limits before the first API request; the
            // in-process snapshot starts with compiled defaults until refreshed.
            await app.Services.GetRequiredService<IRuntimeConfigurationService>().RefreshAsync();
            app.Logger.LogInformation("Database migrations applied, local authentication realm verified, worker role ensured");
        }
        catch (Exception ex)
        {
            app.Logger.LogCritical(ex, "Database startup initialization failed; refusing to serve a partial schema");
            throw;
        }
    }

    // ── Initial rate-limit block hydration ───────────────────────────
    // Must finish before the host serves requests: a principal that was
    // blocked before the restart must not get a clean limiter. A failed
    // read aborts startup instead of continuing with empty limiters.
    {
        var persistence = app.Services.GetRequiredService<IRateLimitBlockPersistence>();
        await RateLimitStartupHydration.RunAsync(persistence, app.Logger, CancellationToken.None);
    }
}

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();
// DB-down gate runs BEFORE authentication: the cookie security-stamp
// validator hits the DB without a try/catch (SecurityStampValidator.cs),
// so a down DB would throw 500 inside OnValidatePrincipal before any
// post-auth middleware could redirect. Snapshot-based check is DB-free.
app.UseMiddleware<DatabaseUnavailableMiddleware>();
// Serve real static/component assets before the bootstrap gate so fingerprinted
// paths don't need brittle entries in BootstrapRedirectMiddleware.AllowList.
app.UseStaticFiles();
app.MapStaticAssets().ShortCircuit();
app.UseMiddleware<BootstrapRedirectMiddleware>();

app.UseAntiforgery();

// ── Authentication & Authorization Middleware ────────────────────
app.UseAuthentication();
app.UseAuthorization();
app.UseMiddleware<DatabaseUnavailableMiddleware>();

// ── Public health endpoint (dual-mode) ──────────────────────────
// Unauthenticated: minimal {"status":"Healthy"} for Docker/orchestrator
// probes. With a Bearer API key bearing the health:read scope the
// endpoint returns a full component breakdown (status, duration,
// components[]).  Never returns 401/403 — unauthenticated callers
// always receive the minimal response.
static string ToPublicHealthStatus(HealthStatus status) => status switch
{
    HealthStatus.Degraded => "Warning",
    _ => status.ToString()
};

static string ToPublicHealthComponentStatus(string name, HealthReportEntry entry)
{
    if (name == "token-health" &&
        entry.Status == HealthStatus.Healthy &&
        entry.Data.TryGetValue("tokenRegistered", out var registered) &&
        registered is false)
    {
        return "NotConfigured";
    }

    return ToPublicHealthStatus(entry.Status);
}

app.MapGet("/health", async (
    HttpContext context,
    HealthSnapshotService snapshotService) =>
{
    context.Response.ContentType = "application/json; charset=utf-8";
    context.Response.Headers.CacheControl = "no-store";

    // Serve only the background snapshot. Anonymous polling must never start
    // hardware, database or timestamp probes, even during a slow cold start.
    var snapshot = snapshotService.GetCurrent();
    if (snapshot is null)
    {
        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        await context.Response.WriteAsJsonAsync(new
        {
            status = "Starting",
            checkedAt = DateTimeOffset.UtcNow.ToString("O")
        });
        return;
    }

    var effectiveReport = snapshot.Report;
    var checkedAt = snapshot.CheckedAtUtc;
    context.Response.StatusCode = effectiveReport.Status == HealthStatus.Unhealthy
        ? StatusCodes.Status503ServiceUnavailable
        : StatusCodes.Status200OK;

    // Try optional API key authentication for detailed response
    var authHeader = context.Request.Headers.Authorization.ToString();
    if (!string.IsNullOrEmpty(authHeader) && authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
    {
        var authService = context.RequestServices.GetRequiredService<IAuthenticationService>();
        var authResult = await authService.AuthenticateAsync(context, AuthConstants.ApiKeyScheme);

        if (authResult.Succeeded &&
            authResult.Principal.HasClaim(ClaimTypes.Role, ApiScope.HealthRead.GetName()))
        {
            // Detailed component breakdown (same shape as former /admin/api/health)
            var components = effectiveReport.Entries
                .OrderBy(entry => entry.Key, StringComparer.Ordinal)
                .Select(entry => new
                {
                    name = entry.Key,
                    status = ToPublicHealthComponentStatus(entry.Key, entry.Value),
                    duration = Math.Round(entry.Value.Duration.TotalMilliseconds, 3),
                    description = entry.Value.Description,
                    data = entry.Value.Data.ToDictionary(item => item.Key, item => item.Value)
                })
                .ToArray();

            await context.Response.WriteAsJsonAsync(new
            {
                status = ToPublicHealthStatus(effectiveReport.Status),
                duration = Math.Round(effectiveReport.TotalDuration.TotalMilliseconds, 3),
                components,
                checkedAt = checkedAt.ToString("O")
            });
            return;
        }

        // Rate-limited API key → 429 with the handler's retry decision
        if (authResult.Failure?.Message == ApiKeyAuthenticationHandler.RateLimitExceededMessage)
        {
            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            if (context.Items.TryGetValue(
                    ApiKeyAuthenticationHandler.RateLimitRetryAfterSecondsItemKey,
                    out var retryValue) &&
                retryValue is int retryAfterSeconds)
            {
                context.Response.Headers.RetryAfter =
                    retryAfterSeconds.ToString(CultureInfo.InvariantCulture);
            }

            await context.Response.WriteAsJsonAsync(new
            {
                error = "Rate limit exceeded.",
                errorCode = "API_RATE_LIMITED"
            });
            return;
        }
    }

    // Minimal response — never 401/403
    await context.Response.WriteAsJsonAsync(new
    {
        status = ToPublicHealthStatus(effectiveReport.Status),
        checkedAt = checkedAt.ToString("O")
    });
}).RequireApiScope(ApiScope.HealthRead);

// ─────────────────────────────────────────────────────────────────
// UI language selection. The cookie is the explicit preference and
// UiCultureMiddleware applies it on the next request.
// ─────────────────────────────────────────────────────────────────
app.MapGet("/set-language", (HttpContext httpContext, string? culture, string? returnUrl) =>
{
    var selectedCulture = UiCultureMiddleware.NormalizeOrDefault(culture);
    httpContext.Response.Cookies.Append(
        UiCultureMiddleware.CookieName,
        selectedCulture,
        new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Secure = httpContext.Request.IsHttps,
            MaxAge = TimeSpan.FromDays(365),
            Path = "/",
            IsEssential = true
        });

    // Never forward the browser to an external URL. Keep the application
    // path base when one is configured.
    var destination = SafeLocalRedirect.Resolve(returnUrl);
    var target = httpContext.Request.PathBase.HasValue
        ? httpContext.Request.PathBase.Value + destination
        : destination;
    return Results.Redirect(target);
});

// ─────────────────────────────────────────────────────────────────
// V1 Blazor Admin UI — component routing with per-page auth
// MapRazorComponents without global RequireAuthorization so login
// is reachable; individual admin pages use [Authorize] attributes.
// ─────────────────────────────────────────────────────────────────
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

// ─────────────────────────────────────────────────────────────────
// V1 Async Job API — no synchronous convenience route
// Requires API key authentication
// ─────────────────────────────────────────────────────────────────

static Guid? GetApiClientId(ClaimsPrincipal principal)
{
    var value = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
    return Guid.TryParse(value, out var id) ? id : null;
}

/// <summary>
/// Parses the repeated innerExtensions multipart field into the artifact types
/// that must be signed inside a .nupkg. An absent field means package-only.
/// </summary>
static (ArtifactType Types, string? Error) ParseInnerExtensions(StringValues values)
{
    var types = (ArtifactType)0;

    foreach (var raw in values)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return (types, "innerExtensions must list .exe or .dll.");

        foreach (var part in raw.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            switch (part.ToLowerInvariant())
            {
                case ".exe":
                    types |= ArtifactType.Exe;
                    break;
                case ".dll":
                    types |= ArtifactType.Dll;
                    break;
                default:
                    return (types, $"Unsupported inner extension '{part}'. Allowed values: .exe, .dll.");
            }
        }
    }

    return (types, null);
}

/// <summary>
/// Parses repeated exact package-entry selectors. Entries are ZIP names, not
/// host paths, and are matched case-sensitively by the worker.
/// </summary>
static (IReadOnlyList<string> Entries, string? Error) ParseInnerEntries(StringValues values)
{
    const int maxEntries = RuntimeConfigurationDefaults.NupkgInnerMaxTargetsMaximum;
    var entries = new List<string>();

    foreach (var entry in values)
    {
        if (string.IsNullOrWhiteSpace(entry) || entry.Length > 512)
            return ([], "innerEntries must list non-empty package paths up to 512 characters.");
        if (entry.Contains('\\') || entry.Any(char.IsControl))
            return ([], "innerEntries must use forward-slash package paths without control characters.");
        if (entry.StartsWith('/') || (entry.Length > 1 && entry[1] == ':'))
            return ([], "innerEntries must be package-relative paths.");

        var segments = entry.Split('/');
        if (segments.Any(segment => segment.Length == 0 || segment is "." or ".."))
            return ([], "innerEntries must not contain empty, '.' or '..' path segments.");

        var extension = Path.GetExtension(entry).ToLowerInvariant();
        if (extension is not (".exe" or ".dll"))
            return ([], "innerEntries must end in .exe or .dll.");
        if (!entries.Contains(entry, StringComparer.Ordinal))
            entries.Add(entry);
        else
            return ([], $"The package entry '{entry}' is selected more than once.");

        if (entries.Count > maxEntries)
            return ([], $"innerEntries accepts at most {maxEntries} package paths.");
    }

    return (entries, null);
}

static bool TryParseIdempotencyKey(HttpRequest request, out Guid? key, out string? error)
{
    key = null;
    error = null;
    if (!request.Headers.TryGetValue("Idempotency-Key", out var values))
        return true;
    if (values.Count != 1)
    {
        error = "Idempotency-Key must be supplied exactly once.";
        return false;
    }

    var raw = values[0];
    if (string.IsNullOrEmpty(raw) || raw.Length != 38 || raw[0] != '"' || raw[^1] != '"' ||
        !Guid.TryParseExact(raw[1..^1], "D", out var parsed) ||
        parsed == Guid.Empty ||
        !string.Equals(raw[1..^1], parsed.ToString("D"), StringComparison.Ordinal))
    {
        error = "Idempotency-Key must be a single canonical quoted lowercase UUID, for example \"ea33b744-f128-4a99-bdab-53ac302610b6\".";
        return false;
    }

    key = parsed;
    return true;
}

static PostgresException? FindPostgresException(Exception exception)
{
    var current = exception;
    while (current is not null)
    {
        if (current is PostgresException postgres)
            return postgres;
        current = current.InnerException;
    }
    return null;
}

static bool IsIdempotencyUniqueViolation(DbUpdateException exception) =>
    FindPostgresException(exception) is
    {
        SqlState: PostgresErrorCodes.UniqueViolation,
        ConstraintName: "IX_signing_jobs_ApiClientId_IdempotencyKey"
    };

static async Task<SigningJob?> LoadJobByKeyFreshAsync(
    IServiceScopeFactory scopeFactory,
    Guid clientId,
    Guid key,
    CancellationToken cancellationToken)
{
    using var scope = scopeFactory.CreateScope();
    var freshDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
    return await freshDb.SigningJobs.AsNoTracking()
        .SingleOrDefaultAsync(
            job => job.ApiClientId == clientId && job.IdempotencyKey == key,
            cancellationToken);
}

static async Task<SigningJob?> TryLoadJobByKeyFreshAsync(
    IServiceScopeFactory scopeFactory,
    Guid clientId,
    Guid key)
{
    try
    {
        return await LoadJobByKeyFreshAsync(scopeFactory, clientId, key, CancellationToken.None);
    }
    catch
    {
        return null;
    }
}

static async Task<SigningJob?> TryLoadJobByInputFreshAsync(
    IServiceScopeFactory scopeFactory,
    string inputArtifactReference)
{
    try
    {
        using var scope = scopeFactory.CreateScope();
        var freshDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        return await freshDb.SigningJobs.AsNoTracking()
            .SingleOrDefaultAsync(
                job => job.InputArtifactReference == inputArtifactReference,
                CancellationToken.None);
    }
    catch
    {
        return null;
    }
}

static async Task<bool> IsInputUnreferencedInFreshContextAsync(
    IServiceScopeFactory scopeFactory,
    string inputArtifactReference)
{
    try
    {
        using var scope = scopeFactory.CreateScope();
        var freshDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        return !await freshDb.SigningJobs.AsNoTracking()
            .AnyAsync(
                job => job.InputArtifactReference == inputArtifactReference,
                CancellationToken.None);
    }
    catch
    {
        // Ambiguous persistence must preserve the artifact for the orphan sweep.
        return false;
    }
}

static async Task<IResult?> BuildIdempotentReplayResultAsync(
    HttpContext httpContext,
    SigningJob existing,
    string requestDigest,
    Guid clientId,
    ISigningPermissionAuthorizationService permissions,
    IAuditService auditService,
    CancellationToken cancellationToken)
{
    if (!string.Equals(existing.IdempotencyRequestDigest, requestDigest, StringComparison.Ordinal))
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Conflict, 422,
            jobId: existing.Id,
            clientCorrelationId: existing.ClientCorrelationId,
            metadata: new Dictionary<string, object?>
            {
                ["reason"] = "Idempotency key reused with a different request",
                ["errorCode"] = "IDEMPOTENCY_KEY_REUSED"
            }, cancellationToken: cancellationToken);
        return Results.Json(
            new
            {
                error = "Idempotency-Key was already used for a different signing request.",
                errorCode = "IDEMPOTENCY_KEY_REUSED"
            },
            statusCode: StatusCodes.Status422UnprocessableEntity);
    }

    var existingAssignmentId = existing.SigningAssignmentId;
    var replayAuthorized = existingAssignmentId.HasValue &&
        existing.ApiClientId == clientId &&
        existing.UserId is null;
    if (replayAuthorized)
    {
        var decision = await permissions.AuthorizeAsync(
            existingAssignmentId!.Value, null, clientId, cancellationToken);
        replayAuthorized = decision.IsAuthorized && decision.MatchesJob(existing);
    }

    if (!replayAuthorized)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Denied, 403,
            jobId: existing.Id,
            clientCorrelationId: existing.ClientCorrelationId,
            metadata: new Dictionary<string, object?>
            {
                ["reason"] = "Existing idempotent job permission is no longer valid"
            }, cancellationToken: cancellationToken);
        return Results.Json(
            new { error = "Signing permission denied." },
            statusCode: StatusCodes.Status403Forbidden);
    }

    await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Replayed, 200,
        jobId: existing.Id,
        clientCorrelationId: existing.ClientCorrelationId,
        metadata: new Dictionary<string, object?>
        {
            ["reason"] = "Idempotent replay",
            ["idempotencyReplayed"] = true
        }, cancellationToken: cancellationToken);
    httpContext.Response.Headers["Idempotency-Replayed"] = "true";
    httpContext.Response.Headers.Location = $"/api/v1/jobs/{existing.Id}";
    return Results.Ok(SigningJobStatusResponse.FromSubmission(existing));
}

static Guid? GetInteractiveAdminUserId(ClaimsPrincipal principal)
{
    var value = principal.FindFirst(AuthConstants.AdminUserIdClaim)?.Value;
    return Guid.TryParse(value, out var id) ? id : null;
}

static string ResolveSourceIp(HttpContext context)
{
    // ForwardedHeadersMiddleware has already validated and applied trusted proxy headers.
    // Never parse the raw forwarding header in an endpoint or audit helper.
    return context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
}

static async Task RecordApiAccessAsync(
    IAuditService auditService,
    HttpContext httpContext,
    string eventType,
    string outcome,
    int httpStatus,
    Guid? jobId = null,
    string? clientCorrelationId = null,
    IReadOnlyDictionary<string, object?>? metadata = null,
    CancellationToken cancellationToken = default)
{
    var apiClientId = GetApiClientId(httpContext.User);
    await auditService.RecordAccessAsync(new AccessRecord(
        eventType,
        outcome,
        apiClientId.HasValue ? AuditActorTypes.ApiClient : AuditActorTypes.Anonymous,
        ActorApiClientId: apiClientId,
        SourceIp: ResolveSourceIp(httpContext),
        Endpoint: httpContext.Request.Path.Value,
        HttpMethod: httpContext.Request.Method,
        HttpStatus: httpStatus,
        JobId: jobId,
        ClientCorrelationId: clientCorrelationId,
        RequestId: Activity.Current?.Id ?? httpContext.TraceIdentifier,
        Metadata: metadata), cancellationToken);
}

static async Task RecordAuditExportAccessAsync(
    IAuditService auditService,
    HttpContext httpContext,
    string outcome,
    int httpStatus,
    IReadOnlyDictionary<string, object?>? metadata = null,
    CancellationToken cancellationToken = default)
{
    var adminUserId = GetInteractiveAdminUserId(httpContext.User);
    await auditService.RecordAccessAsync(new AccessRecord(
        AuditEventTypes.AuditLogExported,
        outcome,
        adminUserId.HasValue ? AuditActorTypes.AdminUser : AuditActorTypes.Anonymous,
        ActorUserId: adminUserId,
        SourceIp: ResolveSourceIp(httpContext),
        Endpoint: httpContext.Request.Path.Value,
        HttpMethod: httpContext.Request.Method,
        HttpStatus: httpStatus,
        RequestId: Activity.Current?.Id ?? httpContext.TraceIdentifier,
        Metadata: metadata), cancellationToken);
}

static async Task RecordInteractiveAccessAsync(
    IAuditService auditService,
    HttpContext httpContext,
    string eventType,
    string outcome,
    int httpStatus,
    Guid userId,
    Guid? jobId = null,
    string? clientCorrelationId = null,
    IReadOnlyDictionary<string, object?>? metadata = null,
    CancellationToken cancellationToken = default)
{
    await auditService.RecordAccessAsync(new AccessRecord(
        eventType,
        outcome,
        AuditActorTypes.User,
        ActorUserId: userId,
        SourceIp: ResolveSourceIp(httpContext),
        Endpoint: httpContext.Request.Path.Value,
        HttpMethod: httpContext.Request.Method,
        HttpStatus: httpStatus,
        JobId: jobId,
        ClientCorrelationId: clientCorrelationId,
        RequestId: Activity.Current?.Id ?? httpContext.TraceIdentifier,
        Metadata: metadata), cancellationToken);
}

static AuditEvent CreateArtifactDownloadAuditEvent(
    HttpContext httpContext,
    SigningJob job,
    Guid? actorUserId,
    Guid? actorApiClientId,
    string source)
{
    var actorType = actorApiClientId.HasValue
        ? AuditActorTypes.ApiClient
        : AuditActorTypes.User;
    return new AuditEvent(
        "Artifact",
        AuditEventTypes.ArtifactDownload,
        AuditOutcomes.Success,
        actorType,
        actorUserId: actorUserId,
        actorApiClientId: actorApiClientId,
        sourceIp: ResolveSourceIp(httpContext),
        jobId: job.Id,
        clientCorrelationId: job.ClientCorrelationId,
        requestId: Activity.Current?.Id ?? httpContext.TraceIdentifier,
        data: JsonSerializer.Serialize(new { fileName = job.FileName, source }));
}

// Admin audit export. The endpoint is separate from the interactive page so the
// browser can download the response directly without sending a 10,000-row
// payload through the Blazor circuit.
app.MapGet("/admin/audit/export", async (
    HttpRequest request,
    HttpResponse response,
    HttpContext httpContext,
    IAuditService auditService,
    SealForgeDbContext db,
    IRuntimeConfigurationService runtimeConfiguration,
    InteractiveMfaFreshnessService mfaFreshness,
    CancellationToken ct) =>
{
    if (!mfaFreshness.CheckFreshness(httpContext.User).IsFresh)
    {
        await RecordAuditExportAccessAsync(auditService, httpContext, AuditOutcomes.Denied, 403,
            metadata: new Dictionary<string, object?> { ["reason"] = "Fresh MFA is required" }, cancellationToken: ct);
        return Results.Problem(
            "Fresh MFA verification is required to export the audit log.",
            statusCode: StatusCodes.Status403Forbidden);
    }

    var startDate = request.Query["startDate"].ToString();
    var endDate = request.Query["endDate"].ToString();

    // Keep legacy from/to callers compatible while exposing the documented
    // startDate/endDate REST contract.
    if (string.IsNullOrWhiteSpace(startDate))
        startDate = request.Query["from"].ToString();
    if (string.IsNullOrWhiteSpace(endDate))
        endDate = request.Query["to"].ToString();

    var displayTimeZone = TimeZoneConversion.TryFind(
        runtimeConfiguration.Current.DisplayTimeZone,
        out var configuredTimeZone)
            ? configuredTimeZone
            : TimeZoneInfo.Utc;

    if (!AuditLogExportQuery.TryParse(
            request.Query["format"].ToString(),
            startDate,
            endDate,
            request.Query["eventType"].ToString(),
            request.Query["outcome"].ToString(),
            request.Query["actor"].ToString(),
            request.Query["limit"].ToString(),
            request.Query["offset"].ToString(),
            displayTimeZone,
            out var exportQuery,
            out var validationError))
    {
        await RecordAuditExportAccessAsync(auditService, httpContext, AuditOutcomes.Failure, 400,
            metadata: new Dictionary<string, object?> { ["reason"] = "Invalid export query" }, cancellationToken: ct);
        return Results.BadRequest(new { error = validationError });
    }

    var validatedQuery = exportQuery!;
    IReadOnlyCollection<Guid> actorUserIds = Array.Empty<Guid>();
    IReadOnlyCollection<Guid> actorApiClientIds = Array.Empty<Guid>();
    if (validatedQuery.Actor is { } actor)
    {
        var actorNeedle = actor.ToLower();
        var actorUserIdsByDisplayName = await db.Users.AsNoTracking()
            .Where(user => user.DisplayName.ToLower().Contains(actorNeedle))
            .Select(user => user.Id)
            .ToListAsync(ct);
        var actorUserIdsByUsername = await db.UserIdentities.AsNoTracking()
            .Where(identity => identity.Username.ToLower().Contains(actorNeedle))
            .Select(identity => identity.UserId)
            .Distinct()
            .ToListAsync(ct);
        actorUserIds = actorUserIdsByDisplayName.Concat(actorUserIdsByUsername).Distinct().ToList();
        actorApiClientIds = await db.ApiClients.AsNoTracking()
            .Where(client => client.Name.ToLower().Contains(actorNeedle))
            .Select(client => client.Id)
            .ToListAsync(ct);
    }

    var auditEvents = await validatedQuery
        .ApplyTo(db.AuditEvents.AsNoTracking(), actorUserIds, actorApiClientIds)
        // Defense in depth: no future query change may exceed the hard export cap.
        .Take(AuditLogExportFormatter.MaxExportRecords)
        .ToListAsync(ct);

    var content = validatedQuery.Format == "csv"
        ? AuditLogExportFormatter.ToCsv(auditEvents, displayTimeZone: displayTimeZone)
        : AuditLogExportFormatter.ToJson(auditEvents, displayTimeZone: displayTimeZone);
    var contentType = validatedQuery.Format == "csv"
        ? "text/csv; charset=utf-8"
        : "application/json; charset=utf-8";
    var timestamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);

    response.Headers.CacheControl = "no-store";
    response.Headers["X-Content-Type-Options"] = "nosniff";
    response.Headers["X-Audit-Export-Limit"] = validatedQuery.Limit.ToString(CultureInfo.InvariantCulture);
    response.Headers["X-Audit-Export-Offset"] = validatedQuery.Offset.ToString(CultureInfo.InvariantCulture);
    response.Headers["X-Audit-Export-Returned"] = auditEvents.Count.ToString(CultureInfo.InvariantCulture);
    await RecordAuditExportAccessAsync(auditService, httpContext, AuditOutcomes.Success, 200,
        metadata: new Dictionary<string, object?>
        {
            ["format"] = validatedQuery.Format,
            ["returned"] = auditEvents.Count,
            ["limit"] = validatedQuery.Limit,
            ["offset"] = validatedQuery.Offset
        }, cancellationToken: ct);
    return Results.File(
        Encoding.UTF8.GetBytes(content),
        contentType,
        $"audit-log-{timestamp}.{validatedQuery.Format}");
}).RequireAuthorization(AuthConstants.InteractiveAdminPolicy);

// Admin-only read-only trust bundle summary. The worker serves the data from
// its internal status API (shared-secret protected); this endpoint restricts
// it to interactive admins. Never exposed through public API scopes.
app.MapGet("/admin/trust-bundle", async (
    HttpResponse response,
    TrustBundleStatusService trustBundleService,
    CancellationToken ct) =>
{
    response.Headers.CacheControl = "no-store";
    var summary = await trustBundleService.GetSummaryAsync(ct);
    return Results.Ok(summary);
}).RequireAuthorization(AuthConstants.InteractiveAdminPolicy);

var v1Api = app.MapGroup("/api/v1")
    .RequireAuthorization(AuthConstants.ApiClientPolicy);

// API clients enumerate only their own usable permissions; IDs are never inferred during submission.
v1Api.MapGet("/signing-permissions", async (HttpContext context, SealForgeDbContext db,
    ISigningPermissionAuthorizationService permissions, CancellationToken ct) =>
{
    if (!Guid.TryParse(context.User.FindFirstValue(ClaimTypes.NameIdentifier), out var clientId))
        return Results.Json(new { error = "API client identity is required." }, statusCode: StatusCodes.Status403Forbidden);
    if (advertiseJobIdempotency)
        context.Response.Headers["SealForge-Job-Idempotency"] = "v1";
    var ids = await db.SigningAssignments.AsNoTracking().Where(p => p.ApiClientId == clientId && p.Enabled)
        .Select(p => p.Id).ToListAsync(ct);
    var allowed = new List<object>();
    foreach (var id in ids)
    {
        var decision = await permissions.AuthorizeAsync(id, null, clientId, ct);
        if (decision.IsAuthorized) allowed.Add(new { assignmentId = id, name = decision.Assignment!.Name, decision.Assignment.RequiresAdminApproval,
            certificateLabel = decision.Certificate!.Label, certificateThumbprint = decision.Certificate.Thumbprint });
    }
    return Results.Ok(allowed);
}).RequireApiScope(ApiScope.Submit).WithName("ListSigningPermissions");

// POST /api/v1/jobs — submit a new signing job via multipart form
v1Api.MapPost("/jobs", async (
    HttpRequest request,
    HttpContext httpContext,
    IAuditService auditService,
    SealForgeDbContext db,
    IServiceScopeFactory scopeFactory,
    IArtifactStorage storage,
    IArtifactTypeDetector detector,
    ISigningPermissionAuthorizationService permissions,
    NupkgInnerLimitPolicyEvaluator nupkgLimitPolicy,
    CancellationToken ct) =>
{
    if (!request.HasFormContentType)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
            metadata: new Dictionary<string, object?> { ["reason"] = "Expected multipart/form-data" }, cancellationToken: ct);
        return Results.BadRequest(new { error = "Expected multipart/form-data." });
    }

    if (!TryParseIdempotencyKey(request, out var idempotencyKey, out var idempotencyError))
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
            metadata: new Dictionary<string, object?> { ["reason"] = "Invalid Idempotency-Key header" }, cancellationToken: ct);
        return Results.BadRequest(new { error = idempotencyError });
    }

    var form = await request.ReadFormAsync(ct);
    if (idempotencyKey.HasValue)
    {
        if (form.Files.Count != 1 || form.Files.GetFile("artifact") is null)
        {
            await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
                metadata: new Dictionary<string, object?> { ["reason"] = "Keyed request must contain exactly one artifact" }, cancellationToken: ct);
            return Results.BadRequest(new { error = "Exactly one artifact is required when Idempotency-Key is used." });
        }
        if (form["clientCorrelationId"].Count > 1)
        {
            await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
                metadata: new Dictionary<string, object?> { ["reason"] = "Repeated clientCorrelationId in keyed request" }, cancellationToken: ct);
            return Results.BadRequest(new { error = "clientCorrelationId must be provided at most once when Idempotency-Key is used." });
        }
    }

    var file = form.Files["artifact"];
    var clientCorrelationId = form["clientCorrelationId"].FirstOrDefault();
    if (clientCorrelationId is { Length: > 255 })
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
            metadata: new Dictionary<string, object?> { ["reason"] = "clientCorrelationId exceeds 255 characters" }, cancellationToken: ct);
        return Results.BadRequest(new { error = "clientCorrelationId must not exceed 255 characters." });
    }
    var innerExtensions = ParseInnerExtensions(form["innerExtensions"]);
    if (innerExtensions.Error is not null)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Invalid innerExtensions value" }, cancellationToken: ct);
        return Results.BadRequest(new { error = innerExtensions.Error });
    }
    var innerEntries = ParseInnerEntries(form["innerEntries"]);
    if (innerEntries.Error is not null)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Invalid innerEntries value" }, cancellationToken: ct);
        return Results.BadRequest(new { error = innerEntries.Error });
    }
    if (form["innerExtensions"].Count != 0 && form["innerEntries"].Count != 0)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Both inner selectors were provided" }, cancellationToken: ct);
        return Results.BadRequest(new { error = "Use either innerExtensions or innerEntries, not both." });
    }
    if (form["assignmentId"].Count != 1 || !Guid.TryParse(form["assignmentId"][0], out var assignmentId) || assignmentId == Guid.Empty)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Denied, 400,
            metadata: new Dictionary<string, object?> { ["reason"] = "An explicit assignmentId is required" }, cancellationToken: ct);
        return Results.BadRequest(new { error = "An explicit assignmentId is required." });
    }
    Guid? apiClientId = Guid.TryParse(httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier), out var clientId) ? clientId : null;
    var permission = await permissions.AuthorizeAsync(assignmentId, null, apiClientId, ct);
    if (!permission.IsAuthorized)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Denied, 403,
            metadata: new Dictionary<string, object?> { ["reason"] = "Signing permission denied", ["assignmentId"] = assignmentId }, cancellationToken: ct);
        return Results.Json(new { error = "Signing permission denied." }, statusCode: StatusCodes.Status403Forbidden);
    }

    if (file == null || file.Length == 0)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Artifact file is required" }, cancellationToken: ct);
        return Results.BadRequest(new { error = "Artifact file is required." });
    }

    // ── Upload Size Enforcement ─────────────────────────────
    if (file.Length > maxUploadSizeBytes)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 413,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Artifact exceeds maximum upload size", ["artifactLength"] = file.Length }, cancellationToken: ct);
        return Results.Json(new { error = $"Artifact size ({file.Length:N0} bytes) exceeds the configured maximum upload size ({maxUploadSizeBytes:N0} bytes)." }, statusCode: 413);
    }

    string? requestDigest = null;
    if (idempotencyKey is Guid key && apiClientId is Guid ownerClientId)
    {
        await using var hashStream = file.OpenReadStream();
        requestDigest = await JobRequestDigest.ComputeAsync(
            hashStream,
            file.FileName,
            assignmentId,
            innerExtensions.Types,
            innerEntries.Entries,
            ct);

        // Resolve an existing key before storing the input or inspecting the
        // package a second time. The query is scoped to this client.
        var existing = await db.SigningJobs.AsNoTracking()
            .SingleOrDefaultAsync(
                job => job.ApiClientId == ownerClientId && job.IdempotencyKey == key,
                ct);
        if (existing is not null)
        {
            var earlyResult = await BuildIdempotentReplayResultAsync(
                httpContext, existing, requestDigest, ownerClientId, permissions,
                auditService, ct);
            if (earlyResult is not null)
                return earlyResult;
        }
    }

    // ── Storage Capacity Check ──────────────────────────────
    // v1 rule: require at least 2 * uploaded artifact size + 64 MiB available
    const long overheadBytes = 64L * 1024 * 1024; // 64 MiB
    var requiredCapacity = (file.Length * 2) + overheadBytes;
    var availableSpace = await storage.GetAvailableFreeSpaceAsync(ct);
    if (availableSpace < requiredCapacity)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 507,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Insufficient storage capacity", ["artifactLength"] = file.Length }, cancellationToken: ct);
        return Results.Json(new { error = "Insufficient storage capacity to process this artifact." }, statusCode: 507);
    }

    // Store the uploaded input artifact first
    await using var uploadStream = file.OpenReadStream();
    var inputArtifactReference = await storage.StoreInputAsync(uploadStream, file.FileName, ct);
    var inputCommitted = false;
    var commitAmbiguityPossible = false;

    try
    {
    // Detect and validate artifact type from stored file content
    ArtifactType artifactType;
    try
    {
        await using var storedStream = await storage.RetrieveAsync(inputArtifactReference, ct);
        var detection = await detector.DetectAsync(file.FileName, storedStream, ct);

        if (!detection.IsSuccess)
        {
            // Detection failed — clean up stored file and return appropriate error
            await storage.DeleteAsync(inputArtifactReference, ct);
            var statusCode = detection.ErrorKind == DetectionErrorKind.UnsupportedType ? 415 : 400;
            await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, statusCode,
                clientCorrelationId: clientCorrelationId,
                metadata: new Dictionary<string, object?> { ["reason"] = detection.ErrorKind.ToString(), ["fileName"] = file.FileName }, cancellationToken: ct);
            return detection.ErrorKind switch
            {
                DetectionErrorKind.UnsupportedType => Results.Json(new { error = detection.ErrorDetail }, statusCode: 415),
                DetectionErrorKind.ContentMismatch => Results.BadRequest(new { error = detection.ErrorDetail }),
                _ => Results.BadRequest(new { error = detection.ErrorDetail })
            };
        }

        artifactType = detection.DetectedType!.Value;
    }
    catch (OperationCanceledException)
    {
        // Clean up before propagating cancellation — do not swallow
        await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
        throw;
    }
    catch (FileNotFoundException)
    {
        await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 500,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Stored artifact not found" }, cancellationToken: CancellationToken.None);
        return Results.Problem("Stored artifact could not be found for type detection.");
    }
    catch (DirectoryNotFoundException)
    {
        await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 500,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Stored artifact directory not found" }, cancellationToken: CancellationToken.None);
        return Results.Problem("Stored artifact could not be found for type detection.");
    }
    catch (Exception)
    {
        await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 500,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Unexpected artifact processing error" }, cancellationToken: CancellationToken.None);
        return Results.Problem("An unexpected error occurred while processing the artifact.");
    }

    if ((innerExtensions.Types != 0 || innerEntries.Entries.Count != 0) && artifactType != ArtifactType.Nupkg)
    {
        await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?>
            {
                ["reason"] = "Inner selectors require a NuGet package",
                ["artifactType"] = artifactType.ToString()
            }, cancellationToken: ct);
        return Results.BadRequest(new { error = "innerExtensions and innerEntries are only valid for .nupkg artifacts." });
    }

    var currentPermission = await permissions.AuthorizeAsync(assignmentId, null, apiClientId, ct);
    if (!currentPermission.IsAuthorized || currentPermission.Assignment!.Revision != permission.Assignment!.Revision)
    {
        await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Denied, 403,
            metadata: new Dictionary<string, object?> { ["reason"] = "Signing permission changed during upload" }, cancellationToken: ct);
        return Results.Json(new { error = "Signing permission changed during upload." }, statusCode: StatusCodes.Status403Forbidden);
    }
    if (artifactType == ArtifactType.Vsto &&
        !CodeSigningCertificatePolicy.SupportsVsto(currentPermission.Certificate!.Der))
    {
        await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
            clientCorrelationId: clientCorrelationId,
            metadata: new Dictionary<string, object?>
            {
                ["reason"] = "VSTO signing requires an RSA certificate",
                ["artifactType"] = artifactType.ToString()
            }, cancellationToken: ct);
        return Results.Json(new
        {
            error = "VSTO/ClickOnce signing requires an RSA certificate; the selected permission's certificate is not RSA."
        }, statusCode: StatusCodes.Status400BadRequest);
    }
    var job = new SigningJob(
        file.FileName,
        artifactType,
        clientCorrelationId);

    job.BindPermission(currentPermission.Assignment!, currentPermission.Certificate!, currentPermission.Certificate!.RegisteredToken);
    job.SetInputArtifactReference(inputArtifactReference);
    if (idempotencyKey is Guid submissionKey && requestDigest is not null)
        job.BindIdempotency(submissionKey, requestDigest);
    if (innerExtensions.Types != 0)
    {
        job.SelectNupkgInnerArtifacts(innerExtensions.Types);
    }
    else if (innerEntries.Entries.Count != 0)
    {
        try
        {
            job.SelectNupkgInnerEntries(innerEntries.Entries);
        }
        catch (ArgumentException ex)
        {
            await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
            await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
                clientCorrelationId: clientCorrelationId,
                metadata: new Dictionary<string, object?>
                {
                    ["reason"] = "Invalid innerEntries value",
                    ["artifactType"] = artifactType.ToString()
                }, cancellationToken: ct);
            return Results.BadRequest(new { error = ex.Message });
        }
    }

    if (job.HasNupkgInnerSelection)
    {
        var packagePath = await storage.PrepareForProcessingAsync(inputArtifactReference, ct);
        var limitDecision = await nupkgLimitPolicy.EvaluateAsync(
            packagePath,
            job.NupkgInnerArtifactTypes,
            currentPermission.Assignment!.NupkgInnerLimitPolicy,
            ct,
            job.NupkgInnerEntries,
            currentPermission.Assignment);
        if (limitDecision.Error is not null)
        {
            await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
            await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Failure, 400,
                clientCorrelationId: clientCorrelationId,
                metadata: new Dictionary<string, object?>
                {
                    ["reason"] = "NUPKG inner-signing limit exceeded",
                    ["policy"] = currentPermission.Assignment.NupkgInnerLimitPolicy.ToString()
                }, cancellationToken: ct);
            return Results.BadRequest(new
            {
                error = limitDecision.Error,
                errorCode = "NUPKG_INNER_LIMIT_EXCEEDED"
            });
        }

        if (limitDecision.AppliedLimits is { } appliedLimits)
        {
            job.RecordNupkgInnerLimits(
                appliedLimits.MaxEntries,
                appliedLimits.MaxTargets,
                (int)(appliedLimits.MaxEntryBytes / (1024L * 1024L)),
                (int)(appliedLimits.MaxTotalBytes / (1024L * 1024L)));
        }
        if (limitDecision.AllowHardMaximums)
            job.AuthorizeNupkgInnerLimitOverride(limitDecision.RequireAdminApproval);
    }

    job.Enqueue();
    db.SigningJobs.Add(job);

    try
    {
        if (idempotencyKey.HasValue && apiClientId.HasValue)
        {
            await using var insertTransaction = await db.Database.BeginTransactionAsync(ct);
            var lockKey = $"{apiClientId!.Value:N}:{idempotencyKey.Value:N}";
            try
            {
                // Serialize submissions for this exact client/key pair and
                // bound only that key-specific lock wait.
                await db.Database.ExecuteSqlRawAsync(
                    "SET LOCAL lock_timeout = '2000ms'", ct);
                await db.Database.ExecuteSqlInterpolatedAsync(
                    $"SELECT pg_advisory_xact_lock(hashtextextended({lockKey}, 0))", ct);
                await db.Database.ExecuteSqlRawAsync(
                    "SET LOCAL lock_timeout = '0'", ct);
            }
            catch (Exception ex) when (
                FindPostgresException(ex) is { SqlState: PostgresErrorCodes.LockNotAvailable })
            {
                await insertTransaction.RollbackAsync(CancellationToken.None);
                db.ChangeTracker.Clear();
                var winner = await TryLoadJobByKeyFreshAsync(
                    scopeFactory, apiClientId.Value, idempotencyKey.Value);
                if (winner is not null)
                {
                    var replayResult = await BuildIdempotentReplayResultAsync(
                        httpContext, winner, requestDigest!, apiClientId.Value, permissions,
                        auditService, ct);
                    if (replayResult is not null)
                        return replayResult;
                }

                httpContext.Response.Headers.RetryAfter = "1";
                await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Conflict, 409,
                    clientCorrelationId: clientCorrelationId,
                    metadata: new Dictionary<string, object?>
                    {
                        ["reason"] = "Idempotent submission still in progress",
                        ["errorCode"] = "IDEMPOTENCY_IN_PROGRESS"
                    }, cancellationToken: ct);
                return Results.Json(
                    new
                    {
                        error = "A submission with this Idempotency-Key is still in progress. Retry after the indicated delay.",
                        errorCode = "IDEMPOTENCY_IN_PROGRESS"
                    },
                    statusCode: StatusCodes.Status409Conflict);
            }

            await db.SaveChangesAsync(ct);
            commitAmbiguityPossible = true;
            await insertTransaction.CommitAsync(ct);
            commitAmbiguityPossible = false;
        }
        else
        {
            // Outside an explicit transaction the commit result itself can be
            // ambiguous when the connection drops.
            commitAmbiguityPossible = true;
            await db.SaveChangesAsync(ct);
            commitAmbiguityPossible = false;
        }
        inputCommitted = true;
    }
    catch (DbUpdateException ex) when (
        idempotencyKey is Guid racedKey &&
        apiClientId is Guid racedClientId &&
        IsIdempotencyUniqueViolation(ex))
    {
        commitAmbiguityPossible = false;
        db.ChangeTracker.Clear();
        var winner = await LoadJobByKeyFreshAsync(scopeFactory, racedClientId, racedKey, ct);
        if (winner is not null)
        {
            var replayResult = await BuildIdempotentReplayResultAsync(
                httpContext, winner, requestDigest!, racedClientId, permissions,
                auditService, ct);
            if (replayResult is not null)
                return replayResult;
        }
        throw;
    }
    catch (Exception ex) when (ex is not OperationCanceledException)
    {
        // A dropped connection during commit can leave the result ambiguous.
        // Check for the durable row before treating the input as unreferenced.
        db.ChangeTracker.Clear();
        var persisted = await TryLoadJobByInputFreshAsync(scopeFactory, inputArtifactReference);
        if (persisted is null)
            throw;

        inputCommitted = true;
        commitAmbiguityPossible = false;
        if (idempotencyKey is Guid ambiguousKey &&
            apiClientId is Guid ambiguousClientId &&
            persisted.IdempotencyKey == ambiguousKey &&
            persisted.ApiClientId == ambiguousClientId &&
            string.Equals(persisted.IdempotencyRequestDigest, requestDigest, StringComparison.Ordinal))
        {
            var replayResult = await BuildIdempotentReplayResultAsync(
                httpContext, persisted, requestDigest!, ambiguousClientId, permissions,
                auditService, ct);
            if (replayResult is not null)
                return replayResult;
        }

        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Success, 201,
            jobId: persisted.Id,
            clientCorrelationId: persisted.ClientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Persisted after ambiguous commit" },
            cancellationToken: ct);
        return Results.Created($"/api/v1/jobs/{persisted.Id}", SigningJobStatusResponse.FromJob(persisted));
    }

    var response = SigningJobStatusResponse.FromJob(job);

    await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobSubmit, AuditOutcomes.Success, 201,
        jobId: job.Id,
        clientCorrelationId: job.ClientCorrelationId,
        metadata: new Dictionary<string, object?>
        {
            ["fileName"] = job.FileName,
            ["artifactType"] = job.ArtifactType.ToString(),
            ["nupkgInnerArtifactTypes"] = job.NupkgInnerArtifactTypes.ToString(),
            ["nupkgInnerEntries"] = job.NupkgInnerEntries
        }, cancellationToken: ct);

    return Results.Created($"/api/v1/jobs/{job.Id}", response);
    }
    finally
    {
        // Only a definite non-commit can prove this input is a loser. When
        // the commit result is ambiguous, preserve the file for the durable
        // reference check/orphan sweep instead of deleting on a negative read.
        if (!inputCommitted && !commitAmbiguityPossible &&
            await IsInputUnreferencedInFreshContextAsync(scopeFactory, inputArtifactReference))
        {
            try
            {
                await storage.DeleteAsync(inputArtifactReference, CancellationToken.None);
            }
            catch
            {
                // Original failure wins; the orphan sweep is the backstop.
            }
        }
    }
})
.RequireApiScope(ApiScope.Submit)
.WithName("SubmitSigningJob");

// GET /api/v1/jobs/{jobId} — get job status
v1Api.MapGet("/jobs/{jobId:guid}", async (
    Guid jobId,
    HttpContext httpContext,
    IAuditService auditService,
    SealForgeDbContext db,
    CancellationToken ct) =>
{
    var job = await db.SigningJobs.FindAsync(new object[] { jobId }, ct);
    var ownsJob = Guid.TryParse(httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier), out var ownerId) &&
        job?.ApiClientId == ownerId && job.UserId is null;
    if (job == null || !ownsJob)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobStatus, AuditOutcomes.NotFound, 404,
            jobId: jobId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Signing job not found" }, cancellationToken: ct);
        return Results.NotFound(new { error = "Signing job not found." });
    }

    var response = SigningJobStatusResponse.FromStatus(job, DateTimeOffset.UtcNow);

    await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobStatus, AuditOutcomes.Success, 200,
        jobId: job.Id,
        clientCorrelationId: job.ClientCorrelationId,
        metadata: new Dictionary<string, object?> { ["status"] = job.Status.ToString() }, cancellationToken: ct);

    return Results.Ok(response);
})
.RequireApiScope(ApiScope.Status)
.WithName("GetSigningJobStatus");

v1Api.MapPost("/jobs/{jobId:guid}/cancel", async (
    Guid jobId,
    HttpContext httpContext,
    SigningJobActions actions,
    IAuditService auditService,
    CancellationToken ct) =>
{
    var result = await actions.CancelApiAsync(jobId, httpContext.User, ct);
    var (statusCode, auditOutcome) = result.Outcome switch
    {
        SigningJobActionOutcome.Success => (200, AuditOutcomes.Success),
        SigningJobActionOutcome.NotFound => (404, AuditOutcomes.NotFound),
        SigningJobActionOutcome.Forbidden => (403, AuditOutcomes.Denied),
        _ => (409, AuditOutcomes.Denied)
    };
    await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.JobCancelled, auditOutcome, statusCode,
        jobId: jobId, clientCorrelationId: result.Job?.ClientCorrelationId, cancellationToken: ct);

    return result.Job is { } job
        ? Results.Ok(SigningJobStatusResponse.FromJob(job))
        : Results.Json(new { error = result.Error ?? "Job cancellation is not authorized." }, statusCode: statusCode);
})
.RequireApiScope(ApiScope.Submit)
.Produces<SigningJobStatusResponse>()
.WithName("CancelSigningJob");

// GET /api/v1/jobs/{jobId}/download — download signed artifact
v1Api.MapGet("/jobs/{jobId:guid}/download", async (
    Guid jobId,
    HttpContext httpContext,
    IAuditService auditService,
    SealForgeDbContext db,
    DownloadGate downloadGate,
    IArtifactStorage storage,
    IRuntimeConfigurationService runtimeConfiguration,
    ISigningPermissionAuthorizationService permissions,
    CancellationToken ct) =>
{
    var job = await db.SigningJobs.FindAsync(new object[] { jobId }, ct);
    var ownsJob = Guid.TryParse(httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier), out var ownerId) &&
        job?.ApiClientId == ownerId && job.UserId is null;
    if (job == null || !ownsJob)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload, AuditOutcomes.NotFound, 404,
            jobId: jobId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Signing job not found" }, cancellationToken: ct);
        return Results.NotFound(new { error = "Signing job not found." });
    }

    var gateResult = downloadGate.CanDownload(job, DateTimeOffset.UtcNow);
    if (!gateResult.IsAllowed)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload, AuditOutcomes.Denied, 403,
            jobId: job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?> { ["status"] = job.Status.ToString(), ["reason"] = "Download gate denied" }, cancellationToken: ct);
        return Results.Json(new { error = "Download is not available for this job." }, statusCode: StatusCodes.Status403Forbidden);
    }

    // Revocation must also block a download that was already published; a
    // revoke can land between the worker's final check and its ready write.
    var stillAuthorized = await permissions.AuthorizeJobAsync(job, ct);
    if (!stillAuthorized.IsAuthorized)
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload, AuditOutcomes.Denied, 403,
            jobId: job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Signing permission no longer authorizes this job" }, cancellationToken: ct);
        return Results.Json(new { error = "Download is not available for this job." }, statusCode: StatusCodes.Status403Forbidden);
    }

    if (string.IsNullOrEmpty(job.OutputArtifactReference))
    {
        await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload, AuditOutcomes.NotFound, 404,
            jobId: job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?> { ["status"] = job.Status.ToString(), ["reason"] = "Output artifact not available" }, cancellationToken: ct);
        return Results.NotFound(new { error = "Artifact not available." });
    }

    var stream = await storage.RetrieveAsync(job.OutputArtifactReference, ct);

    // Track download with the live per-job post-download retention policy.
    var runtime = await runtimeConfiguration.RefreshAsync(ct);
    job.MarkDownloaded(runtime.PerJobPostDownloadExpiry);
    db.AuditEvents.Add(CreateArtifactDownloadAuditEvent(
        httpContext,
        job,
        actorUserId: null,
        actorApiClientId: ownerId,
        source: "api"));
    await db.SaveChangesAsync(ct);

    await RecordApiAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload, AuditOutcomes.Success, 200,
        jobId: job.Id,
        clientCorrelationId: job.ClientCorrelationId,
        metadata: new Dictionary<string, object?> { ["fileName"] = job.FileName }, cancellationToken: ct);

    return Results.File(stream, "application/octet-stream", job.FileName);
})
.RequireApiScope(ApiScope.Download)
.WithName("DownloadSignedArtifact");

// POST /jobs/{jobId}/download-ticket — mint a short-lived owner-bound browser download ticket
app.MapPost("/jobs/{jobId:guid}/download-ticket", async (
    Guid jobId,
    HttpContext httpContext,
    IAuditService auditService,
    SealForgeDbContext db,
    DownloadGate downloadGate,
    JobDownloadTicketStore ticketStore,
    ISigningPermissionAuthorizationService permissions,
    CancellationToken ct) =>
{
    if (!Guid.TryParse(httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier), out var ownerId))
        return Results.Forbid();

    var job = await db.SigningJobs.FindAsync(new object[] { jobId }, ct);
    if (job is null || job.UserId != ownerId || job.ApiClientId is not null)
    {
        await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
            AuditOutcomes.NotFound, 404, ownerId, jobId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Signing job not found" },
            cancellationToken: ct);
        return Results.NotFound(new { error = "Signing job not found." });
    }

    var gateResult = downloadGate.CanDownload(job, DateTimeOffset.UtcNow);
    if (!gateResult.IsAllowed)
    {
        await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
            AuditOutcomes.Denied, 403, ownerId, job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?>
            {
                ["status"] = job.Status.ToString(),
                ["reason"] = "Download gate denied"
            }, cancellationToken: ct);
        return Results.Forbid();
    }

    var stillAuthorized = await permissions.AuthorizeJobAsync(job, ct);
    if (!stillAuthorized.IsAuthorized)
    {
        await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
            AuditOutcomes.Denied, 403, ownerId, job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Signing permission no longer authorizes this job" },
            cancellationToken: ct);
        return Results.Json(new { error = "Download is not available for this job." },
            statusCode: StatusCodes.Status403Forbidden);
    }

    if (string.IsNullOrEmpty(job.OutputArtifactReference))
    {
        await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
            AuditOutcomes.NotFound, 404, ownerId, job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?>
            {
                ["status"] = job.Status.ToString(),
                ["reason"] = "Output artifact not available"
            }, cancellationToken: ct);
        return Results.NotFound(new { error = "Artifact not available." });
    }

    var ticket = ticketStore.Issue(ownerId, job.Id);
    httpContext.Response.Cookies.Append("SealForge.JobDownloadTicket", ticket, new CookieOptions
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        Path = $"/jobs/{job.Id:D}/download",
        MaxAge = TimeSpan.FromMinutes(2),
        IsEssential = true
    });
    return Results.NoContent();
})
.RequireAuthorization(AuthConstants.InteractiveUserPolicy)
.WithName("IssueOwnArtifactDownloadTicket");

// GET /jobs/{jobId}/download — ticketed owner download for interactive signing jobs
app.MapGet("/jobs/{jobId:guid}/download", async (
    Guid jobId,
    HttpContext httpContext,
    IAuditService auditService,
    SealForgeDbContext db,
    DownloadGate downloadGate,
    IArtifactStorage storage,
    IRuntimeConfigurationService runtimeConfiguration,
    JobDownloadTicketStore ticketStore,
    ISigningPermissionAuthorizationService permissions,
    CancellationToken ct) =>
{
    if (!Guid.TryParse(httpContext.User.FindFirstValue(ClaimTypes.NameIdentifier), out var ownerId))
        return Results.Forbid();

    var job = await db.SigningJobs.FindAsync(new object[] { jobId }, ct);
    if (job is null || job.UserId != ownerId || job.ApiClientId is not null)
    {
        await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
            AuditOutcomes.NotFound, 404, ownerId, jobId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Signing job not found" },
            cancellationToken: ct);
        return Results.NotFound(new { error = "Signing job not found." });
    }

    var downloadPath = $"/jobs/{job.Id:D}/download";
    var ticketConsumed = ticketStore.TryConsume(
        ownerId,
        job.Id,
        httpContext.Request.Cookies["SealForge.JobDownloadTicket"]);
    httpContext.Response.Cookies.Delete("SealForge.JobDownloadTicket", new CookieOptions
    {
        HttpOnly = true,
        Secure = true,
        SameSite = SameSiteMode.Strict,
        Path = downloadPath
    });
    if (!ticketConsumed)
    {
        await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
            AuditOutcomes.Denied, 403, ownerId, job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Download ticket invalid or expired" },
            cancellationToken: ct);
        return Results.Json(
            new { error = "Download link is invalid or expired. Request a new download." },
            statusCode: StatusCodes.Status403Forbidden);
    }

    var gateResult = downloadGate.CanDownload(job, DateTimeOffset.UtcNow);
    if (!gateResult.IsAllowed)
    {
        await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
            AuditOutcomes.Denied, 403, ownerId, job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?>
            {
                ["status"] = job.Status.ToString(),
                ["reason"] = "Download gate denied"
            }, cancellationToken: ct);
        return Results.Forbid();
    }

    var stillAuthorized = await permissions.AuthorizeJobAsync(job, ct);
    if (!stillAuthorized.IsAuthorized)
    {
        await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
            AuditOutcomes.Denied, 403, ownerId, job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?> { ["reason"] = "Signing permission no longer authorizes this job" },
            cancellationToken: ct);
        return Results.Json(new { error = "Download is not available for this job." },
            statusCode: StatusCodes.Status403Forbidden);
    }

    if (string.IsNullOrEmpty(job.OutputArtifactReference))
    {
        await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
            AuditOutcomes.NotFound, 404, ownerId, job.Id,
            clientCorrelationId: job.ClientCorrelationId,
            metadata: new Dictionary<string, object?>
            {
                ["status"] = job.Status.ToString(),
                ["reason"] = "Output artifact not available"
            }, cancellationToken: ct);
        return Results.NotFound(new { error = "Artifact not available." });
    }

    var stream = await storage.RetrieveAsync(job.OutputArtifactReference, ct);
    var runtime = await runtimeConfiguration.RefreshAsync(ct);
    job.MarkDownloaded(runtime.PerJobPostDownloadExpiry);
    db.AuditEvents.Add(CreateArtifactDownloadAuditEvent(
        httpContext,
        job,
        actorUserId: ownerId,
        actorApiClientId: null,
        source: "interactive"));
    await db.SaveChangesAsync(ct);

    await RecordInteractiveAccessAsync(auditService, httpContext, AuditEventTypes.ArtifactDownload,
        AuditOutcomes.Success, 200, ownerId, job.Id,
        clientCorrelationId: job.ClientCorrelationId,
        metadata: new Dictionary<string, object?> { ["fileName"] = job.FileName },
        cancellationToken: ct);

    return Results.File(stream, "application/octet-stream", job.FileName);
})
.RequireAuthorization(AuthConstants.InteractiveUserPolicy)
.WithName("DownloadOwnSignedArtifact");

// ── Rate Limit Admin Endpoints ────────────────────────────────────
// GET /admin/rate-limits — returns list of blocked IPs, active user locks,
// password reset rate limit entries, and blocked API clients.
app.MapGet("/admin/rate-limits", async (
    IInteractiveLoginRateLimiter rateLimiter,
    IPasswordResetRateLimiter passwordResetRateLimiter,
    IApiClientRateLimitAdministration apiClientRateLimitAdministration) =>
{
    var loginEntries = rateLimiter.GetAllBlockedEntries()
        .Select(e => new
        {
            key = e.Key,
            type = e.Type.ToString(),
            blockedUntil = e.BlockedUntil,
            failureCount = e.FailureCount
        })
        .OrderByDescending(e => e.blockedUntil)
        .ToList();

    var passwordResetEntries = passwordResetRateLimiter.GetAllEntries()
        .Select(e => new
        {
            ip = e.Ip,
            type = e.Type.ToString(),
            blockedUntil = e.BlockedUntil,
            failureCount = e.FailureCount
        })
        .OrderByDescending(e => e.blockedUntil)
        .ToList();

    var apiClientEntries = (await apiClientRateLimitAdministration.GetBlockedEntriesAsync())
        .Select(e => new
        {
            clientId = e.ApiClientId,
            name = e.ClientName,
            blockedUntil = e.BlockedUntil,
            acceptedRequests = e.AcceptedRequests,
            effectiveLimit = e.EffectiveLimit
        })
        .OrderByDescending(e => e.blockedUntil)
        .ToList();

    return Results.Ok(new
    {
        entries = loginEntries,
        passwordResetEntries,
        apiClientEntries
    });
})
.RequireAuthorization(AuthConstants.InteractiveAdminPolicy)
.WithName("GetRateLimits");

// POST /admin/rate-limits/unlock — manually unlock a blocked IP or username.
// Unlocking weakens an active brute-force protection, so it requires a fresh
// MFA step-up: the admin policy only proves MFA at sign-in.
app.MapPost("/admin/rate-limits/unlock", async (
    HttpRequest request,
    HttpContext httpContext,
    IRateLimitBlockPersistence blockPersistence,
    IApiClientRateLimitAdministration apiClientRateLimitAdministration,
    InteractiveMfaFreshnessService mfaFreshness,
    ILoggerFactory loggerFactory) =>
{
    if (!mfaFreshness.CheckFreshness(httpContext.User).IsFresh)
    {
        return Results.Problem(
            "Fresh MFA verification is required to unlock a rate limit.",
            statusCode: StatusCodes.Status403Forbidden);
    }

    UnlockRequest? body;
    try
    {
        body = await request.ReadFromJsonAsync<UnlockRequest>();
    }
    catch
    {
        return Results.BadRequest(new { error = "Invalid JSON body. Expected {\"type\": \"ip\"|\"username\"|\"consume\"|\"generate\"|\"apiClient\", \"value\": \"...\"}." });
    }

    if (body is null || string.IsNullOrWhiteSpace(body.Value))
        return Results.BadRequest(new { error = "Both 'type' and 'value' are required." });

    if (string.Equals(body.Type, "apiClient", StringComparison.OrdinalIgnoreCase))
    {
        if (!Guid.TryParse(body.Value, out var apiClientId) || apiClientId == Guid.Empty)
            return Results.BadRequest(new { error = "Value must be a valid API client ID." });

        var unlockAdminUserId = GetInteractiveAdminUserId(httpContext.User)?.ToString();
        var unlockSourceIp = ResolveSourceIp(httpContext);
        try
        {
            await apiClientRateLimitAdministration.UnlockAsync(
                apiClientId,
                new AuditRecord(
                    "ApiClientManagement",
                    AuditEventTypes.ApiClientRateLimitUnlocked,
                    AuditOutcomes.Success,
                    AuditActorTypes.AdminUser,
                    ActorUserId: Guid.TryParse(unlockAdminUserId, out var unlockActorId) ? unlockActorId : null,
                    SourceIp: unlockSourceIp,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["UnlockedKey"] = apiClientId.ToString(),
                        ["EntryType"] = "apiClient",
                        ["ApiClientId"] = apiClientId.ToString(),
                        ["AdminUserId"] = unlockAdminUserId,
                        ["Timestamp"] = DateTimeOffset.UtcNow
                    }));
        }
        catch (Exception ex)
        {
            loggerFactory.CreateLogger("RateLimitUnlock")
                .LogError(ex, "Could not persist the API-client rate-limit unlock; the window remains active.");
            return Results.Problem(
                "The rate-limit block could not be unlocked. The block remains active.",
                statusCode: StatusCodes.Status500InternalServerError);
        }

        return Results.Ok(new { message = $"Unlocked apiClient: {apiClientId}" });
    }

    var parsedAsLogin = Enum.TryParse<BlockedEntryType>(body.Type, ignoreCase: true, out var entryType);
    var parsedAsReset = Enum.TryParse<PasswordResetLimitType>(body.Type, ignoreCase: true, out var resetType);

    if (!parsedAsLogin && !parsedAsReset)
        return Results.BadRequest(new { error = "Type must be 'ip', 'username', 'consume', 'generate', or 'apiClient'." });

    var kind = parsedAsLogin
        ? entryType == BlockedEntryType.Ip ? RateLimitKind.LoginIp : RateLimitKind.LoginUsername
        : resetType == PasswordResetLimitType.Consume
            ? RateLimitKind.PasswordResetConsume
            : RateLimitKind.PasswordResetGenerate;

    var adminUserId = GetInteractiveAdminUserId(httpContext.User)?.ToString();
    var sourceIp = ResolveSourceIp(httpContext);

    // The persisted-row delete and its audit event commit in one transaction.
    // Persistence holds its write lock, so an in-flight block write cannot
    // recreate the row after this delete. Local memory is unlocked only after
    // that commit succeeds.
    try
    {
        await blockPersistence.UnlockAsync(
            kind,
            body.Value,
            new AuditRecord(
                "InteractiveLogin",
                AuditEventTypes.LoginRateLimitUnlocked,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: Guid.TryParse(adminUserId, out var actorId) ? actorId : null,
                SourceIp: sourceIp,
                Metadata: new Dictionary<string, object?>
                {
                    ["UnlockedKey"] = body.Value,
                    ["EntryType"] = body.Type.ToLowerInvariant(),
                    ["AdminUserId"] = adminUserId,
                    ["Timestamp"] = DateTimeOffset.UtcNow
                }));
    }
    catch (Exception ex)
    {
        loggerFactory.CreateLogger("RateLimitUnlock")
            .LogError(ex, "Could not persist the rate-limit unlock; the block remains active.");
        return Results.Problem(
            "The rate-limit block could not be unlocked. The block remains active.",
            statusCode: StatusCodes.Status500InternalServerError);
    }

    return Results.Ok(new { message = $"Unlocked {body.Type}: {body.Value}" });
})
.RequireAuthorization(AuthConstants.InteractiveAdminPolicy)
.WithName("UnlockRateLimit");

// ── Auth Endpoints (Blazor Server SignIn/SignOut workaround) ────
// Blazor Server interactive components cannot call HttpContext.SignInAsync
// because the response has already started. These endpoints are called
// via Navigation.NavigateTo(forceLoad=true) from the login/mfa pages.
app.MapGet("/auth/signin", async (
    HttpContext httpContext,
    LoginResultCache cache,
    SessionManagementService sessionManagement,
    IRuntimeConfigurationService runtimeConfiguration,
    string nonce,
    string? destination) =>
{
    var binding = ClientRequestBinding.FromHttpContext(httpContext);
    var principal = binding is null ? null : cache.Consume(nonce, binding);
    if (principal == null)
    {
        return Results.Redirect("/login?error=expired");
    }

    var runtime = await runtimeConfiguration.RefreshAsync(httpContext.RequestAborted);
    sessionManagement.RegisterSession(principal);

    await httpContext.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        principal,
        InteractiveLoginService.CreateSessionProperties(
            absoluteLifetime: runtime.SessionAbsoluteLifetime));

    return Results.Redirect(SafeLocalRedirect.Resolve(destination));
});

app.MapPost("/auth/mfa-reverify", async (
    HttpContext httpContext,
    MfaReVerificationService mfaReVerificationService,
    MfaReVerificationTicketStore ticketStore,
    SessionManagementService sessionManagement,
    IRuntimeConfigurationService runtimeConfiguration,
    ISessionRevocationStore revocationStore,
    SecurityStampRevocationFallback securityStampFallback,
    ILoggerFactory loggerFactory,
    MfaReVerificationRequest request,
    Microsoft.Extensions.Localization.IStringLocalizer<SealForge.Web.SharedResource> localizer,
    CancellationToken cancellationToken) =>
{
    var result = await mfaReVerificationService.VerifyAsync(
        httpContext.User,
        request.Code,
        cancellationToken);

    if (result.IsAccepted)
    {
        var verifiedAt = result.VerifiedAt ?? DateTimeOffset.UtcNow;
        var refreshedPrincipal = MfaReVerificationService.RefreshMfaFreshnessClaim(
            httpContext.User,
            verifiedAt);
        SessionManagementService.RefreshLastActivityClaim(refreshedPrincipal, verifiedAt);

        var runtime = await runtimeConfiguration.RefreshAsync(cancellationToken);
        sessionManagement.RegisterSession(refreshedPrincipal);

        await httpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            refreshedPrincipal,
            MfaReVerificationService.CreateSessionProperties(
                refreshedPrincipal,
                runtime.SessionAbsoluteLifetime));
        ticketStore.MarkVerified(refreshedPrincipal, verifiedAt);

        return Results.Ok(new MfaReVerificationClientResult(
            Success: true,
            Terminated: false,
            Attempt: 0,
            AttemptsRemaining: MfaReVerificationService.MaxAttempts,
            Message: "MFA verification accepted."));
    }

    if (result.ShouldTerminateSession)
    {
        var revocationPersisted = await TryPersistSessionRevocationWithFallbackAsync(
            httpContext,
            httpContext.User,
            revocationStore,
            securityStampFallback,
            "mfa-reverify-rate-limited",
            loggerFactory.CreateLogger("MfaReVerification"),
            cancellationToken);
        if (!revocationPersisted)
        {
            // Keep the current process honest even when the durable write failed:
            // remove the local ticket and revoke the in-memory session before 503.
            ticketStore.Remove(httpContext.User);
            RevokeSessionIfAuthenticated(httpContext.User,
                httpContext.RequestServices.GetRequiredService<ISessionActivityStore>(),
                "mfa-reverify-rate-limited");
            return Results.Json(
                new MfaReVerificationClientResult(
                    Success: false,
                    Terminated: false,
                    Attempt: result.AttemptCount,
                    AttemptsRemaining: 0,
                    Message: localizer["Mfa.Reverify.SessionTerminationFailed"].Value),
                statusCode: StatusCodes.Status503ServiceUnavailable);
        }

        ticketStore.Remove(httpContext.User);
        RevokeSessionIfAuthenticated(httpContext.User,
            httpContext.RequestServices.GetRequiredService<ISessionActivityStore>(),
            "mfa-reverify-rate-limited");
        await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return Results.Json(
            new MfaReVerificationClientResult(
                Success: false,
                Terminated: true,
                Attempt: result.AttemptCount,
                AttemptsRemaining: 0,
                Message: "Session terminated — too many invalid attempts."),
            statusCode: StatusCodes.Status429TooManyRequests);
    }

    if (result.Outcome == MfaReVerificationOutcome.SessionUnavailable)
    {
        return Results.Json(
            new MfaReVerificationClientResult(
                Success: false,
                Terminated: true,
                Attempt: result.AttemptCount,
                AttemptsRemaining: 0,
                Message: "Session unavailable. Please sign in again."),
            statusCode: StatusCodes.Status401Unauthorized);
    }

    var message = result.Outcome == MfaReVerificationOutcome.CredentialUnavailable
        ? localizer["Mfa.Reverify.CredentialUnavailable"].Value
        : localizer["Mfa.Reverify.InvalidAttempt",
            result.AttemptCount,
            MfaReVerificationService.MaxAttempts].Value;
    return Results.Ok(new MfaReVerificationClientResult(
        Success: false,
        Terminated: false,
        Attempt: result.AttemptCount,
        AttemptsRemaining: result.AttemptsRemaining,
        Message: message));
})
.RequireAuthorization(AuthConstants.InteractiveUserPolicy)
.WithName("MfaReVerification");

// Enrollment completion deliberately returns to the normal sign-in flow: the
// enrollment session must not be upgraded into a full MFA/admin session.
app.MapGet("/auth/signout", async (
    HttpContext httpContext,
    MfaReVerificationTicketStore ticketStore,
    ISessionActivityStore sessionStore,
    ISessionRevocationStore revocationStore,
    SecurityStampRevocationFallback securityStampFallback,
    ILoggerFactory loggerFactory,
    CancellationToken cancellationToken) =>
{
    var revocationPersisted = await TryPersistSessionRevocationWithFallbackAsync(
        httpContext,
        httpContext.User,
        revocationStore,
        securityStampFallback,
        "signout",
        loggerFactory.CreateLogger("SignOut"),
        cancellationToken);
    if (!revocationPersisted)
    {
        return Results.Json(
            new { error = "Sign-out could not be completed durably. Retry when the database is available." },
            statusCode: StatusCodes.Status503ServiceUnavailable);
    }

    ticketStore.Remove(httpContext.User);
    RevokeSessionIfAuthenticated(httpContext.User, sessionStore, "signout");
    await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Redirect("/login");
});

// ── Session-ended endpoint (full-load sign-out from circuit revalidation) ──
// Hit by the session coordinator after the revalidating provider detects a dead
// session. Calls SignOutAsync to clear the cookie server-side, then redirects to
// /login with the reason so the login page can surface a contextual message.
app.MapGet("/auth/session-ended", async (
    HttpContext httpContext,
    MfaReVerificationTicketStore ticketStore,
    ISessionActivityStore sessionStore,
    ISessionRevocationStore revocationStore,
    SecurityStampRevocationFallback securityStampFallback,
    ILoggerFactory loggerFactory,
    [FromQuery] string? reason,
    CancellationToken cancellationToken) =>
{
    var revocationPersisted = await TryPersistSessionRevocationWithFallbackAsync(
        httpContext,
        httpContext.User,
        revocationStore,
        securityStampFallback,
        "session-ended",
        loggerFactory.CreateLogger("SessionEnded"),
        cancellationToken);
    if (!revocationPersisted)
    {
        return Results.Json(
            new { error = "Session revocation could not be persisted durably. Retry when the database is available." },
            statusCode: StatusCodes.Status503ServiceUnavailable);
    }

    ticketStore.Remove(httpContext.User);
    RevokeSessionIfAuthenticated(httpContext.User, sessionStore, "session-ended");
    await httpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

    var redirectReason = !string.IsNullOrWhiteSpace(reason)
        ? Uri.EscapeDataString(reason)
        : "session-ended";
    return Results.Redirect($"/login?reason={redirectReason}");
});

// ── Activity signal endpoint (browser event observer) ────────────
app.MapPost("/auth/activity", (
    HttpContext httpContext,
    ISessionActivityStore sessionStore) =>
{
    var sid = httpContext.User?.FindFirst(AuthConstants.SessionIdClaim)?.Value;
    if (string.IsNullOrWhiteSpace(sid))
    {
        return Results.Ok(); // Not authenticated — silently ignore
    }

    sessionStore.RecordActivity(sid, DateTimeOffset.UtcNow, TimeSpan.FromSeconds(20));
    return Results.Ok();
});

// ── Session deadlines endpoint (header status UI) ──────────────────
// Returns server-authoritative deadline timestamps. The client computes
// countdowns locally but deadlines are always from the server.
app.MapGet("/auth/session-deadlines", async (
    HttpContext httpContext,
    SessionManagementService sessionManagement,
    IRuntimeConfigurationService runtimeConfiguration,
    CancellationToken cancellationToken) =>
{
    var user = httpContext.User;
    if (user?.Identity?.IsAuthenticated != true)
    {
        return Results.Json(new SessionDeadlinesResponse(
            AbsoluteDeadline: null,
            IdleDeadline: null,
            MfaDeadline: null,
            EffectiveDeadline: null,
            IsRevoked: false),
            statusCode: StatusCodes.Status401Unauthorized);
    }

    var runtime = await runtimeConfiguration.RefreshAsync(cancellationToken);
    var now = DateTimeOffset.UtcNow;
    var deadlines = sessionManagement.GetDeadlines(user, now);

    if (deadlines is null)
    {
        return Results.Json(new SessionDeadlinesResponse(
            AbsoluteDeadline: null,
            IdleDeadline: null,
            MfaDeadline: null,
            EffectiveDeadline: null,
            IsRevoked: false),
            statusCode: StatusCodes.Status200OK);
    }

    // Populate MFA deadline from the claim
    var mfaDeadline = ResolveMfaDeadline(user, runtime.MfaFreshnessWindow);

    var effective = sessionManagement.GetEffectiveDeadline(user, now);

    return Results.Ok(new SessionDeadlinesResponse(
        AbsoluteDeadline: deadlines.AbsoluteDeadline,
        IdleDeadline: deadlines.IdleDeadline,
        MfaDeadline: mfaDeadline,
        EffectiveDeadline: effective,
        IsRevoked: deadlines.IsRevoked));
})
.RequireAuthorization(AuthConstants.InteractiveUserPolicy)
.WithName("SessionDeadlines");

// Password changes are also available as a small JSON endpoint for clients that
// are not running inside the Blazor circuit. The profile page calls AccountService
// directly so it does not create a loopback HTTP request from the server circuit.
app.MapPost(AccountService.ChangePasswordEndpoint, async (
    HttpContext httpContext,
    ChangePasswordRequest request,
    AccountService accountService,
    CancellationToken cancellationToken) =>
{
    var result = await accountService.ChangePasswordAsync(
        httpContext.User,
        request.CurrentPassword,
        request.NewPassword,
        cancellationToken);

    return result.Success
        ? Results.Ok(new { message = "Password changed successfully. Please sign in again." })
        : Results.BadRequest(new { error = result.FailureReason });
})
.RequireAuthorization(AuthConstants.InteractiveUserPolicy)
.WithName("ChangePassword");

// ── Health Check Endpoints ────────────────────────────────────────
// ── Command-mode: setup-admin / setup-status / recover-admin ──────
// These run without starting the web server. setup-admin is invoked by the host
// TUI and needs an interactive terminal for the masked password prompt.
if (args.Length > 0 && args[0].Equals("setup-admin", StringComparison.OrdinalIgnoreCase))
{
    if (args.Length > 1)
    {
        Console.Error.WriteLine("ERROR: setup-admin takes no arguments.");
        return 1;
    }

    var setupLogger = app.Services.GetRequiredService<ILoggerFactory>()
        .CreateLogger("FirstAdminCommand");
    return await FirstAdminCommand.RunAsync(app.Services, setupLogger);
}

if (args.Length > 0 && args[0].Equals("setup-status", StringComparison.OrdinalIgnoreCase))
{
    if (args.Length > 1)
    {
        Console.Error.WriteLine("ERROR: setup-status takes no arguments.");
        return 1;
    }

    var statusLogger = app.Services.GetRequiredService<ILoggerFactory>()
        .CreateLogger("SetupStatusCommand");
    return await SetupStatusCommand.RunAsync(app.Services, statusLogger);
}

if (args.Length > 0 && args[0].Equals("recover-admin", StringComparison.OrdinalIgnoreCase))
{
    var commandLogger = app.Services.GetRequiredService<ILoggerFactory>()
        .CreateLogger("AdminRecoveryCommand");
    var exitCode = await AdminRecoveryCommand.RunAsync(args, app.Services, commandLogger);
    return exitCode;
}

app.Run();
return 0;

/// <summary>
/// Resolves the MFA freshness deadline from the principal's claims.
/// Returns null when MFA is not authenticated or the claim is missing/invalid.
/// </summary>
static DateTimeOffset? ResolveMfaDeadline(
    ClaimsPrincipal principal,
    TimeSpan? freshnessWindow = null)
{
    var mfaAuthValue = principal.FindFirst(AuthConstants.MfaAuthenticatedClaim)?.Value;
    if (!string.Equals(mfaAuthValue, AuthConstants.MfaAuthenticatedValue, StringComparison.Ordinal))
        return null;

    var rawValue = principal.FindFirst(AuthConstants.MfaVerifiedAtClaim)?.Value;
    if (string.IsNullOrWhiteSpace(rawValue))
        return null;

    if (!DateTimeOffset.TryParse(
            rawValue,
            CultureInfo.InvariantCulture,
            DateTimeStyles.RoundtripKind,
            out var verifiedAt))
        return null;

    return verifiedAt.Add(freshnessWindow ?? AuthConstants.HighRiskActionMfaFreshnessWindow);
}

/// <summary>
/// Revokes the session in the activity store when the user signs out, is disabled,
/// or their security stamp is rotated.
/// </summary>
static void RevokeSessionIfAuthenticated(
    ClaimsPrincipal? principal,
    ISessionActivityStore sessionStore,
    string reason)
{
    var sid = principal?.FindFirst(AuthConstants.SessionIdClaim)?.Value;
    if (!string.IsNullOrWhiteSpace(sid))
    {
        sessionStore.Revoke(sid, reason);
    }
}

static async Task<bool> TryPersistSessionRevocationWithFallbackAsync(
    HttpContext httpContext,
    ClaimsPrincipal? principal,
    ISessionRevocationStore revocationStore,
    SecurityStampRevocationFallback securityStampFallback,
    string reason,
    ILogger logger,
    CancellationToken cancellationToken)
{
    if (httpContext.Items.ContainsKey(AuthConstants.SessionValidationUnavailableItem))
        return false;

    if (principal?.Identity?.IsAuthenticated == true)
    {
        var sid = principal.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        var rawUserId = principal.FindFirst(AuthConstants.AdminUserIdClaim)?.Value
            ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (string.IsNullOrWhiteSpace(sid) || !Guid.TryParse(rawUserId, out _))
            return false;
    }

    try
    {
        await PersistSessionRevocationAsync(
            principal, revocationStore, reason, cancellationToken);
        return true;
    }
    catch (Exception ex)
    {
        logger.LogError(ex, "Could not persist per-session revocation; trying security-stamp rotation.");
    }

    try
    {
        return await securityStampFallback.TryRotateAsync(principal, cancellationToken);
    }
    catch (Exception ex)
    {
        logger.LogError(ex, "Could not rotate the security stamp after session revocation failed.");
        return false;
    }
}

/// <summary>
/// Persists a per-session revocation. Unlike a global security-stamp rotation,
/// this does not sign out the user's other devices.
/// </summary>
static async Task PersistSessionRevocationAsync(
    ClaimsPrincipal? principal,
    ISessionRevocationStore revocationStore,
    string reason,
    CancellationToken cancellationToken)
{
    var sid = principal?.FindFirst(AuthConstants.SessionIdClaim)?.Value;
    var rawUserId = principal?.FindFirst(AuthConstants.AdminUserIdClaim)?.Value
        ?? principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value;
    if (string.IsNullOrWhiteSpace(sid) || !Guid.TryParse(rawUserId, out var userId))
        return;

    var now = DateTimeOffset.UtcNow;
    await revocationStore.PersistAsync(
        sid,
        userId,
        reason,
        now.AddMinutes(RuntimeConfigurationDefaults.SessionAbsoluteLifetimeMaximumMinutes),
        cancellationToken);
}

/// <summary>Request body for the interactive MFA re-verification endpoint.</summary>
internal sealed record MfaReVerificationRequest
{
    public string Code { get; init; } = string.Empty;
}

/// <summary>Request body for the admin rate-limit unlock endpoint.</summary>
internal sealed record UnlockRequest
{
    public string Type { get; init; } = string.Empty;
    public string Value { get; init; } = string.Empty;
}

/// <summary>Response body for the session deadlines endpoint.</summary>
internal sealed record SessionDeadlinesResponse(
    DateTimeOffset? AbsoluteDeadline,
    DateTimeOffset? IdleDeadline,
    DateTimeOffset? MfaDeadline,
    DateTimeOffset? EffectiveDeadline,
    bool IsRevoked);

public partial class Program { }
