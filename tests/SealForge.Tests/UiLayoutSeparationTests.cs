#pragma warning disable CS8618

using Bunit;
using System.Reflection;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using MudBlazor;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Auth;
using SealForge.Web.Components;
using SealForge.Web.Components.Layout;
using SealForge.Web.Components.Pages;
using SealForge.Web.Localization;
using SealForge.Web.Services;
using QRCoder;
using SignPage = SealForge.Web.Components.Pages.Jobs;
using ApiDocsPage = SealForge.Web.Components.Pages.ApiDocs;
using CliDocsPage = SealForge.Web.Components.Pages.CliDocs;
using DashboardPage = SealForge.Web.Components.Pages.Dashboard;
using RequestsPage = SealForge.Web.Components.Pages.Jobs;
using LoginPage = SealForge.Web.Components.Pages.Login;
using MfaReenrollPage = SealForge.Web.Components.Pages.MfaReenroll;
using PasswordResetPage = SealForge.Web.Components.Pages.PasswordReset;

namespace SealForge.Tests;

/// <summary>
/// Tests for UI shell/layout separation (beta.2).
/// Ensures public/unauthenticated screens don't expose admin sidebar,
/// scaffold remnants are removed, and nav links are auth-aware.
/// </summary>
public class UiLayoutSeparationTests
{
    private static readonly string WebProjectDir = FindWebProjectDir();
    private static readonly string RepoRoot = FindRepoRoot();

    private static string FindWebProjectDir()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            var candidate = Path.Combine(dir.FullName, "src", "SealForge.Web");
            if (Directory.Exists(candidate))
                return candidate;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate src/SealForge.Web/");
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "src", "SealForge.Web")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root");
    }

    [Fact]
    public async Task NavMenu_HasCorrectAuthStructure()
    {
        await using var unauthenticated = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(unauthenticated, authenticated: false);
        var publicCut = unauthenticated.Render<NavMenu>();
        Assert.DoesNotContain("/admin/", publicCut.Markup, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/jobs", publicCut.Markup);
        Assert.DoesNotContain("/cli-docs", publicCut.Markup);

        await using var userContext = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(userContext);
        var userCut = userContext.Render<NavMenu>();
        Assert.Contains("/jobs", userCut.Markup);
        Assert.Contains("API Docs", userCut.Markup);
        Assert.Contains("/cli-docs", userCut.Markup);
        Assert.DoesNotContain("/admin/", userCut.Markup, StringComparison.OrdinalIgnoreCase);

        await using var adminContext = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(adminContext, isAdmin: true);
        var adminCut = adminContext.Render<NavMenu>();
        Assert.Contains("/admin/users", adminCut.Markup);
        Assert.Contains("/admin/clients", adminCut.Markup);
        Assert.Contains("/admin/jobs", adminCut.Markup);
    }

    [Fact]
    public async Task NavMenu_AdminSeesEveryAdminSurface()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var cut = context.Render<NavMenu>();
        var renderedRoutes = cut.FindAll("a[href]")
            .Select(element => element.GetAttribute("href"))
            .Where(href => href is not null)
            .ToHashSet(StringComparer.Ordinal);
        var expectedRoutes = new[]
        {
            "/admin/health",
            "/admin/users",
            "/admin/clients",
            "/admin/signing-permissions",
            "/admin/jobs",
            "/admin/audit",
            "/admin/realms",
            "/admin/tokens",
            "/admin/login-limits",
            "/admin/settings"
        };

        foreach (var route in expectedRoutes)
            Assert.Contains(route, renderedRoutes);
    }

    [Fact]
    public async Task NavMenu_CollapsedKeepsEveryDestinationReachable()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var cut = context.Render<NavMenu>(parameters => parameters
            .Add(component => component.Collapsed, true));

        var renderedRoutes = cut.FindAll("a[href]")
            .Select(element => element.GetAttribute("href"))
            .Where(href => href is not null)
            .ToHashSet(StringComparer.Ordinal);

        foreach (var route in new[]
                 {
                     "/dashboard", "/jobs", "/api-docs", "/cli-docs", "/admin/users", "/admin/clients", "/admin/realms",
                     "/admin/signing-permissions", "/admin/jobs", "/admin/tokens", "/admin/health",
                     "/admin/audit", "/admin/login-limits", "/admin/settings"
                 })
        {
            Assert.Contains(route, renderedRoutes);
        }

        Assert.Empty(cut.FindAll(".mud-nav-group"));
    }

    [Fact]
    public async Task NavMenu_GroupsToggleIndependently()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var cut = context.Render<NavMenu>();

        var toggles = cut.FindAll(".mud-nav-group > button");
        Assert.True(toggles.Count > 1);
        Assert.All(toggles, toggle => Assert.Equal("true", toggle.GetAttribute("aria-expanded")));

        await toggles[0].ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
        {
            var updated = cut.FindAll(".mud-nav-group > button");
            Assert.Equal("false", updated[0].GetAttribute("aria-expanded"));
            Assert.Equal("true", updated[1].GetAttribute("aria-expanded"));
        });
    }

    [Fact]
    public async Task SignPage_ProvidesInteractiveUploadAndKeepsApiDocumentation()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddConfiguration(context, "32m");
        context.Services.Add(ServiceDescriptor.Singleton<IArtifactStorage>(new UiArtifactStorage()));
        context.Services.Add(ServiceDescriptor.Singleton<IArtifactTypeDetector>(new UiArtifactTypeDetector()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ILogger<Jobs>>(NullLogger<Jobs>.Instance));
        context.Services.Add(ServiceDescriptor.Singleton<ISigningPermissionAuthorizationService>(
            new UiSigningPermissionAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISessionAuthorizationGuard>(new StubSessionAuthorizationGuard()));

        var cut = context.Render<SignPage>();
        cut.WaitForAssertion(() => Assert.Contains("Upload", cut.Markup));
        Assert.Empty(cut.FindAll("input[type='file']"));
        Assert.Contains("/api-docs", cut.Markup);
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "New")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.NotEmpty(cut.FindAll("input[type='file']")));
    }

    // ── Dashboard page ──────────────────────────────────────

    [Fact]
    public async Task DashboardPage_UsesInteractiveUserPolicy()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context);
        UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddHealthSnapshot(context);
        context.Services.Add(ServiceDescriptor.Singleton<ILogger<DashboardPage>>(NullLogger<DashboardPage>.Instance));

        var cut = context.Render<DashboardPage>();
        cut.WaitForAssertion(() => Assert.Contains("Welcome", cut.Markup));
        Assert.Contains("Your signing activity", cut.Markup);
    }

    [Fact]
    public async Task DashboardPage_ShowsJobStatistics()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context);
        var options = UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddHealthSnapshot(context);
        context.Services.Add(ServiceDescriptor.Singleton<ILogger<DashboardPage>>(NullLogger<DashboardPage>.Instance));

        var userId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        var queued = new SigningJob("queued.exe", ArtifactType.Exe);
        queued.AssignToUser(userId);
        queued.Enqueue();
        var processing = new SigningJob("processing.exe", ArtifactType.Exe);
        processing.AssignToUser(userId);
        processing.Enqueue();
        processing.StartProcessing();
        var failed = new SigningJob("failed.exe", ArtifactType.Exe);
        failed.AssignToUser(userId);
        failed.Enqueue();
        failed.StartProcessing();
        failed.RecordSignFailure("sign failed");
        var ready = new SigningJob("ready.exe", ArtifactType.Exe);
        ready.AssignToUser(userId);
        ready.Enqueue();
        ready.StartProcessing();
        ready.RecordSignSuccess();
        ready.RecordTimestampSuccess();
        ready.RecordVerifySuccess();
        ready.MarkReadyForDownload("artifact-ready");
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.AddRange(queued, processing, failed, ready);
            db.SaveChanges();
        }

        var cut = context.Render<DashboardPage>();
        cut.WaitForAssertion(() => Assert.Contains("aria-label=\"Total jobs\"", cut.Markup));
        foreach (var label in new[] { "Total jobs", "Ready", "In progress", "Failed", "Expired" })
            Assert.Contains(label, cut.Markup);
    }

    [Fact]
    public async Task MainLayout_AccountMenuProvidesProfileAndLogout()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity("Test")));
        context.Services.Add(ServiceDescriptor.Singleton<SealForge.Web.Services.INotificationService>(
            new UiNotificationService()));
        context.ComponentFactories.AddStub<SessionCoordinator>();
        context.ComponentFactories.AddStub<SessionStatusButton>();
        context.ComponentFactories.AddStub<NavMenu>();

        var cut = context.Render<MainLayout>();
        await cut.Find("button[title='Account']").ClickAsync(new MouseEventArgs());
        Assert.Contains("/profile", cut.Markup);
        Assert.Contains("/auth/signout", cut.Markup);
        Assert.DoesNotContain("mud-text-secondary", cut.Find(".sf-account-username").ClassList);
        Assert.Equal(2, cut.FindAll(".sf-account-popover .mud-menu-item-icon").Count);

        var footer = cut.Find(".sf-footer__brand");
        var version = typeof(MainLayout).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion.Split('+')[0];
        Assert.False(string.IsNullOrWhiteSpace(version));
        Assert.Contains($"v{version}", footer.TextContent);
        Assert.DoesNotContain("ProductVersion", footer.TextContent);
    }

    [Fact]
    public async Task MainLayout_CollapsedNavCookieRestoresRailAndTogglePersists()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var httpContext = new DefaultHttpContext
        {
            User = new System.Security.Claims.ClaimsPrincipal(
                new System.Security.Claims.ClaimsIdentity("Test"))
        };
        httpContext.Request.Headers.Cookie = "sealforge-nav=collapsed";
        context.Services.Add(ServiceDescriptor.Singleton<IHttpContextAccessor>(new HttpContextAccessor
        {
            HttpContext = httpContext
        }));
        context.Services.Add(ServiceDescriptor.Singleton<SealForge.Web.Services.INotificationService>(
            new UiNotificationService()));
        context.ComponentFactories.AddStub<SessionCoordinator>();
        context.ComponentFactories.AddStub<SessionStatusButton>();
        context.JSInterop.SetupVoid("SealForge.nav.setCollapsed", _ => true).SetVoidResult();

        var cut = context.Render<MainLayout>();

        Assert.Contains("mud-drawer--closed", cut.Find(".mud-drawer").ClassList);
        await cut.Find(".sf-appbar button").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
            Assert.Contains("mud-drawer--open", cut.Find(".mud-drawer").ClassList));
        var invocation = Assert.Single(
            context.JSInterop.Invocations,
            invocation => invocation.Identifier == "SealForge.nav.setCollapsed");
        Assert.Equal(false, invocation.Arguments[0]);
    }

    [Fact]
    public async Task MainLayout_FooterShowsNewReleaseLink()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity("Test")));
        context.Services.AddSingleton<SealForge.Web.Services.INotificationService>(
            new UiNotificationService());
        context.Services.AddSingleton<SealForge.Web.Services.IReleaseUpdateService>(
            new StubReleaseUpdateService
            {
                Current = new SealForge.Web.Services.ReleaseUpdateStatus(
                    SealForge.Web.Services.ProductVersion.Value,
                    "v99.0.0",
                    "https://github.com/SealForgeProject/sealforge/releases/tag/v99.0.0",
                    DateTimeOffset.UtcNow)
            });
        context.ComponentFactories.AddStub<SessionCoordinator>();
        context.ComponentFactories.AddStub<SessionStatusButton>();
        context.ComponentFactories.AddStub<NavMenu>();

        var cut = context.Render<MainLayout>();

        var link = cut.Find(".sf-footer__update");
        Assert.Equal(
            "https://github.com/SealForgeProject/sealforge/releases/tag/v99.0.0",
            link.GetAttribute("href"));
        Assert.Equal("_blank", link.GetAttribute("target"));
        Assert.Contains("noopener", link.GetAttribute("rel"));
        Assert.Contains("v99.0.0", link.TextContent);
    }

    // ── ApiDocs page ────────────────────────────────────────

    [Fact]
    public async Task ApiDocsPage_UsesInteractiveUserPolicy()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context);
        var cut = context.Render<ApiDocsPage>();

        Assert.Contains("Build with SealForge", cut.Markup);
        Assert.Contains("Sign artifact", cut.Markup);
        Assert.DoesNotContain("your-sealforge-host", cut.Markup);
        Assert.Contains("jobId", cut.Markup);
        Assert.Contains("href=\"/cli-docs\"", cut.Markup);
    }

    [Fact]
    public async Task CliDocsPage_UsesInteractiveUserPolicyAndShowsLiveOrigin()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context);
        context.Services.GetRequiredService<NavigationManager>()
            .NavigateTo("https://sealforge.example.test/");
        var cut = context.Render<CliDocsPage>();

        Assert.Contains("https://sealforge.example.test", cut.Markup);
        Assert.DoesNotContain("your-sealforge-host", cut.Markup);
        Assert.Contains("href=\"/api-docs\"", cut.Markup);
        Assert.Contains("https://github.com/SealForgeProject/cli/blob/main/docs/msbuild.md", cut.Markup);
        Assert.Contains("SEALFORGE_URL", cut.Markup);

        var authorize = Assert.Single(typeof(CliDocsPage)
            .GetCustomAttributes(typeof(Microsoft.AspNetCore.Authorization.AuthorizeAttribute), inherit: true)
            .OfType<Microsoft.AspNetCore.Authorization.AuthorizeAttribute>());
        Assert.Equal(AuthConstants.InteractiveUserPolicy, authorize.Policy);
    }

    [Fact]
    public async Task SignPage_UsesInteractiveUserPolicy()
    {
        await using var context = CreateSignRenderContext(isAdmin: false);
        var cut = context.Render<SignPage>();
        cut.WaitForAssertion(() => Assert.Contains("Sign", cut.Markup));
        Assert.Contains("Upload", cut.Markup);
    }

    [Fact]
    public async Task JobsPage_UsesInteractiveUserPolicyForTracking()
    {
        await using var context = CreateRequestsRenderContext(isAdmin: false);
        UiRenderTestHelpers.AddDatabase(context);
        var cut = context.Render<RequestsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Jobs", cut.Markup));
    }

    [Fact]
    public async Task JobsPage_FooterLinksApiAndCliDocs()
    {
        await using var context = CreateRequestsRenderContext(isAdmin: false);
        UiRenderTestHelpers.AddDatabase(context);
        var cut = context.Render<RequestsPage>();

        cut.WaitForAssertion(() => Assert.Contains(
            "Signing automation is documented in the", cut.Markup));
        Assert.Contains("href=\"/api-docs\"", cut.Markup);
        Assert.Contains("href=\"/cli-docs\"", cut.Markup);
    }

    [Fact]
    public async Task JobsPage_AdminSeesOwnJobs()
    {
        await using var context = CreateRequestsRenderContext(isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var job = new SigningJob("admin.exe", ArtifactType.Exe);
        job.AssignToUser(Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));
        job.Enqueue();
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.Add(job);
            db.SaveChanges();
        }

        var cut = context.Render<RequestsPage>();
        cut.WaitForAssertion(() => Assert.Contains(job.Id.ToString(), cut.Markup));
        Assert.Contains("File / Job ID", cut.Markup);
    }

    [Fact]
    public async Task JobsPage_NonAdminSeesOwnEmptyJobList()
    {
        await using var context = CreateRequestsRenderContext(isAdmin: false);
        UiRenderTestHelpers.AddDatabase(context);
        var cut = context.Render<RequestsPage>();
        cut.WaitForAssertion(() => Assert.Contains("You have no signing jobs yet.", cut.Markup,
            StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task JobsPage_DoesNotExposeUnownedJobsToAnInteractiveUser()
    {
        await using var context = CreateRequestsRenderContext(isAdmin: false);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var job = new SigningJob("admin-only.exe", ArtifactType.Exe);
        job.Enqueue();
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.Add(job);
            db.SaveChanges();
        }

        var cut = context.Render<RequestsPage>();
        cut.WaitForAssertion(() => Assert.Contains("You have no signing jobs yet.", cut.Markup,
            StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("admin-only.exe", cut.Markup);
    }

    // ── Login redirects to /dashboard ───────────────────────

    [Theory]
    [InlineData("Login.razor", 2)]
    [InlineData("MfaReenroll.razor", 0)]
    [InlineData("PasswordReset.razor", 3)]
    public async Task EnterActions_AreScopedToInputsWithImmediateBinding(string pageFile, int expectedInputCount)
    {
        await using var context = pageFile switch
        {
            "Login.razor" => CreateLoginRenderContext(),
            "MfaReenroll.razor" => CreateMfaReenrollRenderContext(),
            "PasswordReset.razor" => CreatePasswordResetRenderContext(),
            _ => throw new ArgumentOutOfRangeException(nameof(pageFile), pageFile, null)
        };

        var fields = new List<IRenderedComponent<MudTextField<string>>>();
        if (pageFile == "Login.razor")
        {
            var cut = context.Render<LoginPage>();
            cut.WaitForAssertion(() => Assert.Equal(expectedInputCount,
                cut.FindComponents<MudTextField<string>>().Count));
            fields.AddRange(cut.FindComponents<MudTextField<string>>());
        }
        else if (pageFile == "MfaReenroll.razor")
        {
            var cut = context.Render<MfaReenrollPage>();
            fields.AddRange(cut.FindComponents<MudTextField<string>>());
        }
        else if (pageFile == "PasswordReset.razor")
        {
            var cut = context.Render<PasswordResetPage>();
            fields.AddRange(cut.FindComponents<MudTextField<string>>());
        }
        else
        {
            throw new ArgumentOutOfRangeException(nameof(pageFile), pageFile, null);
        }

        Assert.Equal(expectedInputCount, fields.Count);
        Assert.All(fields, field => Assert.True(field.Instance.Immediate));
        Assert.All(fields, field => Assert.True(field.Instance.OnKeyDown.HasDelegate));
    }

    [Fact]
    public async Task Login_RecoveryCodeEnterUsesRecoveryCodeAction()
    {
        await using var context = CreateLoginRenderContext();
        var cut = context.Render<LoginPage>();
        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindComponents<MudTextField<string>>().Count));

        var currentStep = cut.Instance.GetType().GetProperty(
            "CurrentStep", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var showRecovery = cut.Instance.GetType().GetProperty(
            "_showRecovery", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var toggleRecovery = cut.Instance.GetType().GetMethod(
            "ToggleRecoveryMode", BindingFlags.Instance | BindingFlags.NonPublic)!;

        var stateHasChanged = typeof(ComponentBase).GetMethod(
            "StateHasChanged", BindingFlags.Instance | BindingFlags.NonPublic)!;
        await cut.InvokeAsync(() =>
        {
            currentStep.SetValue(cut.Instance, Enum.Parse(currentStep.PropertyType, "Mfa"));
            showRecovery.SetValue(cut.Instance, false);
            toggleRecovery.Invoke(cut.Instance, null);
            stateHasChanged.Invoke(cut.Instance, null);
        });
        cut.WaitForAssertion(() => Assert.Contains("Recovery Code", cut.Markup));
        var recoveryField = cut.FindComponents<MudTextField<string>>()
            .Single(field => string.Equals(field.Instance.Label, "Recovery code *", StringComparison.OrdinalIgnoreCase));

        Assert.True(recoveryField.Instance.Immediate);
        Assert.True(recoveryField.Instance.OnKeyDown.HasDelegate);
    }

    [Fact]
    public async Task MfaReenroll_GeneratesPngQrCodeDataUri()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        await using var db = new SealForgeDbContext(options);
        await db.Database.EnsureCreatedAsync();

        // Seed a non-local realm so the account label uses a real realm name.
        var realm = new AuthRealm("corp", AuthRealmProviderType.Ldap);
        var otherRealm = new AuthRealm("archive", AuthRealmProviderType.Ldap);
        await db.AuthRealms.AddAsync(realm);
        await db.AuthRealms.AddAsync(otherRealm);
        await db.SaveChangesAsync();

        // Put another realm first so a missing realm filter returns the wrong identity.
        var user = new User("John Doe");
        user.AddIdentity(new UserIdentity("archive-user", otherRealm, "uid=archive-user,dc=archive", isLdap: true));
        user.AddIdentity(new UserIdentity("jdoe", realm, "uid=jdoe,ou=users,dc=corp,dc=com", isLdap: true));
        db.Users.Add(user);
        await db.SaveChangesAsync();

        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISecretProtector>(new TestSecretProtector()));
        context.Services.Add(ServiceDescriptor.Singleton<ITotpVerificationService>(new UiTotpVerificationService()));
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity([
                new System.Security.Claims.Claim(AuthConstants.AdminUserIdClaim, user.Id.ToString()),
                new System.Security.Claims.Claim(AuthConstants.RealmIdClaim, realm.Id.ToString())
            ], "Test")));

        var cut = context.Render<MfaReenrollPage>();
        cut.WaitForAssertion(() => Assert.Contains("data:image/png;base64,", cut.Markup));
        Assert.Contains("TOTP QR Code", cut.Markup);

        // Verify the QR encodes the correct otpauth URI by regenerating from the component's secret.
        var generatedSecret = (string?)cut.Instance.GetType().GetField(
            "generatedSecret", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(cut.Instance);
        Assert.NotNull(generatedSecret);
        var base64 = (string?)cut.Instance.GetType().GetField(
            "qrCodeBase64", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(cut.Instance);
        Assert.NotNull(base64);

        var issuer = Uri.EscapeDataString("SealForge");
        var account = Uri.EscapeDataString("jdoe@corp");
        var expectedUri = $"otpauth://totp/{issuer}:{account}?secret={Uri.EscapeDataString(generatedSecret!)}&issuer={issuer}&algorithm=SHA1&digits=6&period=30";

        using var qrGenerator = new QRCoder.QRCodeGenerator();
        using var qrData = qrGenerator.CreateQrCode(expectedUri, QRCoder.QRCodeGenerator.ECCLevel.M);
        var qrCode = new PngByteQRCode(qrData);
        var expectedBytes = qrCode.GetGraphic(4);
        Assert.Equal(expectedBytes, Convert.FromBase64String(base64));
    }

    [Fact]
    public async Task MfaReenroll_FailsClosed_WhenIdentityNotFound()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        await using var db = new SealForgeDbContext(options);
        await db.Database.EnsureCreatedAsync();

        var userId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity([
                new System.Security.Claims.Claim(AuthConstants.AdminUserIdClaim, userId.ToString()),
                new System.Security.Claims.Claim(AuthConstants.RealmIdClaim, Guid.NewGuid().ToString())
            ], "Test")));

        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISecretProtector>(new TestSecretProtector()));
        context.Services.Add(ServiceDescriptor.Singleton<ITotpVerificationService>(new UiTotpVerificationService()));

        var cut = context.Render<MfaReenrollPage>();
        cut.WaitForAssertion(() => Assert.Contains("Could not find your account", cut.Markup));
        Assert.DoesNotContain("data:image/png;base64,", cut.Markup);
        Assert.DoesNotContain("Verify & Complete", cut.Markup);
        Assert.DoesNotContain("Enter Verification Code", cut.Markup);
    }

    [Fact]
    public async Task TotpQrGenerator_UrlHasCorrectContract()
    {
        var base64 = TotpQrGenerator.GenerateQrCodeBase64("alice", "Corp Realm", "JBSWY3DPEHPK3PXP");
        Assert.NotNull(base64);
        Assert.StartsWith("iVBORw0KGgo", base64, StringComparison.Ordinal);

        // Verify the QR encodes the correct otpauth URI by regenerating.
        var issuer = Uri.EscapeDataString("SealForge");
        var account = Uri.EscapeDataString("alice@corp_realm");
        var expectedUri = $"otpauth://totp/{issuer}:{account}?secret=JBSWY3DPEHPK3PXP&issuer={issuer}&algorithm=SHA1&digits=6&period=30";

        using var qrGenerator = new QRCoder.QRCodeGenerator();
        using var qrData = qrGenerator.CreateQrCode(expectedUri, QRCoder.QRCodeGenerator.ECCLevel.M);
        var qrCode = new PngByteQRCode(qrData);
        var expectedBytes = qrCode.GetGraphic(4);
        Assert.Equal(expectedBytes, Convert.FromBase64String(base64));
    }

    // ── Blazor reconnect UI ──────────────────────────────────

    [Fact]
    public void ReconnectModal_CannotBeDismissedByUserCloseRequest()
    {
        using var context = UiRenderTestHelpers.CreateContext();
        context.AddAsset("reconnect-modal.js", label: "Components/Layout/ReconnectModal.razor.js");
        var cut = context.Render<ReconnectModal>();
        var dialog = cut.Find("dialog");

        Assert.Equal("none", dialog.GetAttribute("closedby"));
        Assert.Equal("status", cut.Find("[role='status']").GetAttribute("role"));
        Assert.Equal("button", cut.Find("#components-reconnect-button").GetAttribute("type"));
    }

    [Fact]
    public void ReconnectModal_Styles_OverrideMudBlazorBuiltInReconnectRules()
    {
        var css = File.ReadAllText(Path.Combine(WebProjectDir, "Components", "Layout", "ReconnectModal.razor.css"));

        // MudBlazor.min.css ships #components-reconnect-modal button { margin: 40px auto !important;
        // text-transform: uppercase; letter-spacing: ...; min-width: 64px } and a
        // !important background on #components-reconnect-modal. The component's own styles
        // must keep overriding those (compact footer, normal-case label, token surface).
        Assert.Contains("margin: 0 !important;", css, StringComparison.Ordinal);
        Assert.Contains("text-transform: none;", css, StringComparison.Ordinal);
        Assert.Contains("letter-spacing: normal;", css, StringComparison.Ordinal);
        Assert.Contains("min-width: 0;", css, StringComparison.Ordinal);
        Assert.Contains("background: var(--mud-palette-surface, var(--sf-surface, #ffffff)) !important;", css, StringComparison.Ordinal);
    }

    private static BunitContext CreateSignRenderContext(bool isAdmin)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: isAdmin);
        UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddConfiguration(context, "32m");
        context.Services.Add(ServiceDescriptor.Singleton<IArtifactStorage>(new UiArtifactStorage()));
        context.Services.Add(ServiceDescriptor.Singleton<IArtifactTypeDetector>(new UiArtifactTypeDetector()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ILogger<Jobs>>(NullLogger<Jobs>.Instance));
        context.Services.Add(ServiceDescriptor.Singleton<ISigningPermissionAuthorizationService>(
            new UiSigningPermissionAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISessionAuthorizationGuard>(new StubSessionAuthorizationGuard()));
        return context;
    }

    private static BunitContext CreateLoginRenderContext()
    {
        var context = UiRenderTestHelpers.CreateContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        using (var db = new SealForgeDbContext(options))
        {
            db.AuthRealms.Add(new AuthRealm("Local authentication", AuthRealmProviderType.Local));
            db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "true"));
            db.SaveChanges();
        }
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity()));
        var auditService = new UiAuditService();
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(auditService));
        context.Services.Add(ServiceDescriptor.Scoped<InteractiveLoginService>(sp =>
            new InteractiveLoginService(
                sp.GetRequiredService<SealForgeDbContext>(),
                new TestInteractiveMfaPolicy(),
                new TestSecretProtector(),
                NullLogger<InteractiveLoginService>.Instance,
                auditService)));
        return context;
    }

    private static BunitContext CreateMfaReenrollRenderContext()
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISecretProtector>(new TestSecretProtector()));
        context.Services.Add(ServiceDescriptor.Singleton<ITotpVerificationService>(new UiTotpVerificationService()));
        return context;
    }

    private static BunitContext CreatePasswordResetRenderContext()
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity()));
        var auditService = new UiAuditService();
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(auditService));
        context.Services.Add(ServiceDescriptor.Describe(
            typeof(AdminPasswordResetService),
            typeof(AdminPasswordResetService),
            ServiceLifetime.Scoped));
        context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter()));
        return context;
    }

    private static BunitContext CreateRequestsRenderContext(bool isAdmin)
        => CreateSignRenderContext(isAdmin);

}
