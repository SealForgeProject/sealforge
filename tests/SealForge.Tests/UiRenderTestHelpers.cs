using Bunit;
using Bunit.TestDoubles;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging.Abstractions;
using MudBlazor.Services;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Web.Auth;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;
using SealForge.Web.Ui;
using System.Security.Claims;

namespace SealForge.Tests;

internal static class UiRenderTestHelpers
{
    public static BunitContext CreateContext()
    {
        var context = new BunitContext();
        context.Services.AddMudServices();
        context.Services.AddLocalization(options => options.ResourcesPath = "Resources");
        context.Services.AddSingleton<DisplayTimeZoneFormatter>();
        context.Services.AddSingleton<IReleaseUpdateService>(new StubReleaseUpdateService());
        var pollingTimers = new ManualPagePollingTimerFactory();
        context.Services.AddSingleton<IPagePollingTimerFactory>(pollingTimers);
        context.Services.AddSingleton(pollingTimers);
        context.Services.AddSingleton<ILdapDirectoryService>(new UiLdapDirectoryService());
        context.Services.AddSingleton<ILdapUserSyncService>(new UiLdapUserSyncService());
        context.Services.AddScoped<SigningJobActions>();
        context.Services.AddSingleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService());
        context.Services.AddSingleton<NupkgInnerSigningPreflight>();
        context.Services.AddSingleton<NupkgInnerLimitPolicyEvaluator>();
        context.Services.AddSingleton<ISessionAuthorizationGuard, StubSessionAuthorizationGuard>();
        context.Services.AddSingleton<IAdminActionAuthorizationService, UiAdminAuthorizationService>();
        context.Services.AddSingleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter());
        context.Services.AddSingleton<IApiClientRateLimitAdministration>(new UiApiClientRateLimitAdministration());
        context.Services.AddSingleton<IDatabaseLockService>(new TestDatabaseLockService());
        context.Services.AddSingleton<IRateLimitBlockPersistence>(new UiRateLimitBlockPersistence());
        context.Services.AddScoped<AdminRuntimeConfigurationService>();
        context.Services.AddSingleton<LoginResultCache>();
        context.Services.AddScoped<NotificationMessageFormatter>();
        context.Services.AddScoped<LanguageSwitchGuard>();
        context.Services.AddScoped<SigningJobStatusText>();
        // Components read a circuit-scoped context instead of the ambient HttpContext.
        context.Services.AddSingleton<IHttpContextAccessor>(new HttpContextAccessor());
        context.Services.AddScoped<CircuitRequestContext>(sp => new CircuitRequestContext(
            sp.GetRequiredService<IHttpContextAccessor>(),
            sp.GetService<AuthenticationStateProvider>() ?? new UiAnonymousAuthenticationStateProvider()));
        context.JSInterop.Mode = JSRuntimeMode.Loose;
        return context;
    }

    /// <summary>
    /// Registers the cached health snapshot the Dashboard reads. An empty health
    /// check registry produces a Healthy report without touching a database,
    /// a worker, or the network.
    /// </summary>
    public static HealthSnapshotService AddHealthSnapshot(BunitContext context)
    {
        // bUnit forbids adding to its provider once anything was resolved from it,
        // so the health-check service is built in a throwaway container.
        var probeServices = new ServiceCollection();
        probeServices.AddLogging();
        probeServices.AddHealthChecks();
        var probe = probeServices.BuildServiceProvider();
        var snapshot = new HealthSnapshotService(
            probe.GetRequiredService<HealthCheckService>(),
            NullLogger<HealthSnapshotService>.Instance);
        snapshot.RefreshNowAsync(CancellationToken.None).GetAwaiter().GetResult();
        context.Services.AddSingleton(snapshot);
        return snapshot;
    }

    /// <summary>
    /// Registers the admin rate-limit unlock service with a recording
    /// persistence double so a page click can be asserted without HTTP.
    /// </summary>
    public static UiRateLimitBlockPersistence AddRateLimitAdmin(
        BunitContext context,
        IReadOnlyList<BlockedApiClientRateLimit>? apiClientEntries = null)
    {
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(
            new UiAdminAuthorizationService()));
        var persistence = new UiRateLimitBlockPersistence();
        context.Services.Add(ServiceDescriptor.Singleton<IRateLimitBlockPersistence>(persistence));
        context.Services.Add(ServiceDescriptor.Singleton<IClientIpAccessor>(new UiClientIpAccessor()));
        if (apiClientEntries is not null)
        {
            context.Services.AddSingleton<IApiClientRateLimitAdministration>(
                new UiApiClientRateLimitAdministration(apiClientEntries));
        }
        context.Services.Add(ServiceDescriptor.Scoped<RateLimitAdminService, RateLimitAdminService>());
        return persistence;
    }

    public static DbContextOptions<SealForgeDbContext> AddDatabase(BunitContext context)
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"ui-render-{Guid.NewGuid():N}")
            .Options;
        context.Services.Add(ServiceDescriptor.Scoped<SealForgeDbContext>(_ => new SealForgeDbContext(options)));
        return options;
    }

    public static void AddConfiguration(BunitContext context, string? maxUploadSize = null)
    {
        var values = new Dictionary<string, string?>();
        if (maxUploadSize is not null)
            values["SEALFORGE_MAX_UPLOAD_SIZE"] = maxUploadSize;
        context.Services.Add(ServiceDescriptor.Singleton<IConfiguration>(new ConfigurationBuilder()
            .AddInMemoryCollection(values)
            .Build()));
    }

    public static void AddHttpContext(BunitContext context, ClaimsPrincipal user)
    {
        var httpContext = new DefaultHttpContext { User = user };
        context.Services.Add(ServiceDescriptor.Singleton<IHttpContextAccessor>(new HttpContextAccessor
        {
            HttpContext = httpContext
        }));
    }

    public static BunitAuthorizationContext SetUser(
        BunitContext context,
        bool isAdmin = false,
        bool authenticated = true,
        Guid? userId = null)
    {
        var authorization = context.AddAuthorization();
        if (!authenticated)
        {
            authorization.SetNotAuthorized();
            return authorization;
        }

        authorization.SetAuthorized(isAdmin ? "Admin User" : "Interactive User");
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, (userId ?? Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")).ToString()),
            new(AuthConstants.AdminUserIdClaim, (userId ?? Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")).ToString()),
            new(ClaimTypes.Name, isAdmin ? "Admin User" : "Interactive User")
        };
        if (isAdmin)
            claims.Add(new Claim(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue));
        authorization.SetClaims(claims.ToArray());
        authorization.SetPolicies(isAdmin
            ? new[] { AuthConstants.InteractiveUserPolicy, AuthConstants.InteractiveAdminPolicy }
            : new[] { AuthConstants.InteractiveUserPolicy });
        authorization.SetClaims(claims.ToArray());
        return authorization;
    }

internal sealed class UiAnonymousAuthenticationStateProvider : AuthenticationStateProvider
{
    public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
        Task.FromResult(new AuthenticationState(
            new ClaimsPrincipal(new ClaimsIdentity())));
}

}
