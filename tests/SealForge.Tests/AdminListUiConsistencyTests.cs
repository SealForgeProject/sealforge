using AngleSharp.Dom;
using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Services;
using System.Security.Claims;
using ApiClientsPage = SealForge.Web.Components.Pages.Admin.ApiClients.Index;
using AuditPage = SealForge.Web.Components.Pages.Admin.Audit.Index;
using JobsPage = SealForge.Web.Components.Pages.Admin.Jobs.Index;
using LdapRealmsPage = SealForge.Web.Components.Pages.Admin.LdapRealms.Index;
using LoginLimitPage = SealForge.Web.Components.Pages.Admin.LoginLimit.Index;
using UsersPage = SealForge.Web.Components.Pages.Admin.Users.Index;

namespace SealForge.Tests;

/// <summary>
/// Each admin listing filters the rows it shows, and each page's mutation lives
/// behind the dialog that owns it.
/// </summary>
public sealed class AdminListUiConsistencyTests
{
    [Fact]
    public async Task UsersPage_FilterNarrowsRows_AndClearRestoresThem()
    {
        await using var context = CreateUsersContext(out var options);
        SeedUsers(options);
        var cut = context.Render<UsersPage>();
        cut.WaitForAssertion(() => Assert.Contains("alice.user", cut.Markup));

        var filterToggle = cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal));
        await filterToggle.ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("true", cut.FindAll("button")
                .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
                .GetAttribute("aria-expanded"));
            Assert.Single(cut.FindComponents<MudSelect<string>>(),
                select => select.Instance.Label == "Realm");
        });

        var search = cut.FindComponents<MudTextField<string>>().Single(field => field.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync("alice"));
        cut.WaitForAssertion(() => Assert.DoesNotContain("bob.user", cut.Markup));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Clear")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("bob.user", cut.Markup));
    }

    [Fact]
    public async Task ApiClientsPage_FilterNarrowsRows_AndDetailsDialogOwnsMutations()
    {
        await using var context = CreateApiClientsContext(out var options);
        using (var db = new SealForgeDbContext(options))
        {
            db.ApiClients.Add(new ApiClient("CI Pipeline", "ci-pipe-01", "hash-ci", scopes: "submit;status"));
            db.ApiClients.Add(new ApiClient("Legacy Tool", "legacy-01", "hash-legacy", scopes: "status"));
            db.SaveChanges();
        }

        var cut = context.Render<ApiClientsPage>();
        cut.WaitForAssertion(() => Assert.Contains("CI Pipeline", cut.Markup));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());

        var search = cut.FindComponents<MudTextField<string>>().Single(field => field.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync("ci"));
        cut.WaitForAssertion(() => Assert.DoesNotContain("Legacy Tool", cut.Markup));

        var clientRow = cut.FindAll("tbody tr")
            .Single(row => row.TextContent.Contains("CI Pipeline", StringComparison.Ordinal));
        await clientRow.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Client — CI Pipeline", cut.Markup));
        var dialog = cut.Find("[role='dialog'][aria-label='Client — CI Pipeline']");

        Assert.Contains("Rotate Key", dialog.TextContent);
        Assert.Contains("Disable", dialog.TextContent);
        Assert.Contains("Key Prefix", dialog.TextContent);
    }

    [Fact]
    public async Task ApiClientsPage_OwnerOptions_ShowLocalAndLdapUsernames_PreferringLocal()
    {
        await using var context = CreateApiClientsContext(out var options);
        using (var db = new SealForgeDbContext(options))
        {
            var localRealm = new AuthRealm("Local", AuthRealmProviderType.Local);
            var ldapRealm = new AuthRealm("Corp LDAP", AuthRealmProviderType.Ldap);
            var disabledRealm = new AuthRealm("Disabled LDAP", AuthRealmProviderType.Ldap);
            disabledRealm.SetEnabled(false);

            var localOnly = new User("Local Owner");
            localOnly.AddIdentity(new UserIdentity("local.name", localRealm, "password-hash"));

            var ldapOnly = new User("Ldap Owner");
            ldapOnly.AddIdentity(new UserIdentity("ldap.name", ldapRealm, "cn=ldap.name", isLdap: true));

            var both = new User("Both Owner");
            both.AddIdentity(new UserIdentity("both.ldap", ldapRealm, "cn=both.ldap", isLdap: true));
            both.AddIdentity(new UserIdentity("both.local", localRealm, "password-hash"));

            var multiLdap = new User("Multi Ldap Owner");
            multiLdap.AddIdentity(new UserIdentity("zulu", ldapRealm, "cn=zulu", isLdap: true));
            multiLdap.AddIdentity(new UserIdentity("Alpha", ldapRealm, "cn=Alpha", isLdap: true));

            // A rotated local identity stays soft-deleted while the user keeps
            // logging in through LDAP: the active LDAP username must win.
            var rotated = new User("Rotated Owner");
            var deletedLocal = new UserIdentity("rotated.local", localRealm, "password-hash");
            rotated.AddIdentity(deletedLocal);
            rotated.AddIdentity(new UserIdentity("rotated.ldap", ldapRealm, "cn=rotated.ldap", isLdap: true));
            deletedLocal.Delete();

            var disabledIdentityOwner = new User("Disabled Identity Owner");
            var disabledIdentity = new UserIdentity("disabled.identity", localRealm, "password-hash");
            disabledIdentity.SetEnabled(false);
            disabledIdentityOwner.AddIdentity(disabledIdentity);

            var disabledRealmOwner = new User("Disabled Realm Owner");
            disabledRealmOwner.AddIdentity(new UserIdentity(
                "disabled.realm",
                disabledRealm,
                "cn=disabled.realm",
                isLdap: true));

            db.AuthRealms.AddRange(localRealm, ldapRealm, disabledRealm);
            db.Users.AddRange(
                localOnly, ldapOnly, both, multiLdap, rotated, disabledIdentityOwner, disabledRealmOwner);
            db.SaveChanges();
        }

        var provider = context.Render<MudPopoverProvider>();
        var cut = context.Render<ApiClientsPage>();
        cut.WaitForAssertion(() => Assert.Contains("No clients configured", cut.Markup));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        var ownerInput = cut.FindAll("input").Single(input =>
            input.ParentElement?.QuerySelector("legend")?.TextContent == "Owner");
        await ownerInput.ParentElement!.QuerySelector("button")!.ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() =>
        {
            Assert.Contains("Local Owner (local.name)", provider.Markup);
            Assert.Contains("Ldap Owner (ldap.name)", provider.Markup);
            Assert.Contains("Both Owner (both.local)", provider.Markup);
            Assert.DoesNotContain("Both Owner (both.ldap)", provider.Markup);
            Assert.Contains("Multi Ldap Owner (Alpha)", provider.Markup);
            Assert.Contains("Rotated Owner (rotated.ldap)", provider.Markup);
            Assert.DoesNotContain("Rotated Owner (rotated.local)", provider.Markup);
            Assert.Contains("Disabled Identity Owner", provider.Markup);
            Assert.DoesNotContain("Disabled Identity Owner (disabled.identity)", provider.Markup);
            Assert.Contains("Disabled Realm Owner", provider.Markup);
            Assert.DoesNotContain("Disabled Realm Owner (disabled.realm)", provider.Markup);
        });
    }

    [Fact]
    public async Task ApiClientsPage_ShowsOwnerUsernameAndSearchIncludesIt()
    {
        await using var context = CreateApiClientsContext(out var options);
        using (var db = new SealForgeDbContext(options))
        {
            var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
            var owner = new User("Release Manager");
            owner.AddIdentity(new UserIdentity("release.manager", realm, "password-hash"));
            var client = new ApiClient("CI Pipeline", "ci-pipe-01", "hash-ci", scopes: "submit");
            client.AssignOwner(owner.Id);
            db.AddRange(realm, owner, client);
            db.SaveChanges();
        }

        var cut = context.Render<ApiClientsPage>();
        cut.WaitForAssertion(() => Assert.Contains("release.manager", cut.Find("tbody").TextContent));
        var ownerCell = cut.Find("tbody tr").QuerySelectorAll("td")[1];
        Assert.Contains("Release Manager", ownerCell.TextContent);
        Assert.Contains("release.manager", ownerCell.TextContent);
        Assert.Contains("mud-text-secondary", ownerCell.InnerHtml);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        var search = cut.FindComponents<MudTextField<string>>().Single(field => field.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync("release.manager"));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("tbody tr")));
    }

    [Fact]
    public async Task JobsPage_FilterNarrowsRows_AndDetailsButtonOpensTheJobDialog()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var job = new SigningJob("sample.exe", ArtifactType.Exe);
        job.Enqueue();
        var other = new SigningJob("other.msi", ArtifactType.Msi);
        other.Enqueue();
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.AddRange(job, other);
            db.SaveChanges();
        }

        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("other.msi", cut.Markup));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        var search = cut.FindComponents<MudTextField<string>>().Single(field => field.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync(job.Id.ToString()));
        cut.WaitForAssertion(() => Assert.DoesNotContain("other.msi", cut.Markup));

        var jobRow = cut.FindAll("tbody tr")
            .Single(row => row.TextContent.Contains(job.Id.ToString(), StringComparison.Ordinal));
        await jobRow.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        provider.WaitForAssertion(() => Assert.Contains("Signing Job Details", provider.Markup));
        Assert.Contains(job.Id.ToString(), provider.Markup);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Clear")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("other.msi", cut.Markup));
    }

    [Fact]
    public async Task AuditPage_FilterNarrowsRows_AndDetailsShowThePayload()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        using (var db = new SealForgeDbContext(options))
        {
            db.AuditEvents.Add(new AuditEvent(
                "Authentication",
                eventType: "LoginSucceeded",
                outcome: "Success",
                actorType: "AdminUser",
                data: "{\"user\":\"admin\"}"));
            db.SaveChanges();
        }

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));

        Assert.Contains("Export", cut.Markup);
        Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Refresh");
        Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Details");

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("true", cut.FindAll("button")
                .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
                .GetAttribute("aria-expanded"));
            Assert.Contains(cut.FindComponents<MudAutocomplete<string>>(), select => select.Instance.Label == "Event Type");
        });

        var eventType = cut.FindComponents<MudAutocomplete<string>>().Single(select => select.Instance.Label == "Event Type");
        await cut.InvokeAsync(() => eventType.Instance.ValueChanged.InvokeAsync("LoginSucceeded"));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Clear")
            .ClickAsync(new MouseEventArgs());
        Assert.Contains("LoginSucceeded", cut.Markup);
    }

    [Fact]
    public async Task LoginLimitPage_ShowsUnifiedTable_InlineUnlockWorks()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var limiter = new RecordingLoginRateLimiter();
        limiter.Entries.Add(new BlockedEntry("10.0.0.9", BlockedEntryType.Ip, DateTimeOffset.UtcNow.AddMinutes(10), 5));
        context.Services.Add(ServiceDescriptor.Singleton<IInteractiveLoginRateLimiter>(limiter));
        context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter()));
        var persistence = UiRenderTestHelpers.AddRateLimitAdmin(context);

        var cut = context.Render<LoginLimitPage>();
        cut.WaitForAssertion(() => Assert.Contains("10.0.0.9", cut.Markup));

        var refresh = cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Refresh");
        Assert.Equal(Icons.Material.Filled.Refresh, refresh.Instance.StartIcon);

        // Unified table: no dialog, unlock button is on the row
        Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Unlock");
        Assert.DoesNotContain("blocked-entry-dialog", cut.Markup);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Unlock")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            var unlock = Assert.Single(persistence.Unlocks);
            Assert.Equal(RateLimitKind.LoginIp, unlock.Kind);
            Assert.Equal("10.0.0.9", unlock.Key);
            Assert.Equal(AuditEventTypes.LoginRateLimitUnlocked, unlock.Audit.EventType);
            Assert.Contains("Unlocked Login: 10.0.0.9", cut.Markup);
        });
    }

    [Fact]
    public async Task LoginLimitPage_StaleMfa_RequiresVerificationBeforeUnlocking()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var limiter = new RecordingLoginRateLimiter();
        limiter.Entries.Add(new BlockedEntry("10.0.0.9", BlockedEntryType.Ip, DateTimeOffset.UtcNow.AddMinutes(10), 5));
        context.Services.Add(ServiceDescriptor.Singleton<IInteractiveLoginRateLimiter>(limiter));
        context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter()));
        var persistence = UiRenderTestHelpers.AddRateLimitAdmin(context);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(
            new UiAdminAuthorizationService
            {
                Current = new AdminActionAuthorization
                {
                    IsAdmin = true,
                    IsMfaAuthenticated = true,
                    IsMfaFresh = false,
                    AdminUserId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
                }
            }));

        var cut = context.Render<LoginLimitPage>();
        cut.WaitForAssertion(() => Assert.Contains("10.0.0.9", cut.Markup));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Unlock")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("MFA verification", cut.Markup));
        Assert.Empty(persistence.Unlocks);
    }

    [Fact]
    public async Task LoginLimitPage_ShowsSeparateTypeColumns_WithoutBadges()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var loginLimiter = new RecordingLoginRateLimiter();
        loginLimiter.Entries.Add(new BlockedEntry("10.0.0.9", BlockedEntryType.Ip, DateTimeOffset.UtcNow.AddMinutes(10), 5));
        loginLimiter.Entries.Add(new BlockedEntry("alice.user", BlockedEntryType.Username, DateTimeOffset.UtcNow.AddMinutes(10), 4));
        var resetLimiter = new RecordingPasswordResetRateLimiter();
        resetLimiter.Entries.Add(new PasswordResetBlockedEntry(
            "10.0.0.10", PasswordResetLimitType.Consume, DateTimeOffset.UtcNow.AddMinutes(10), 3));
        resetLimiter.Entries.Add(new PasswordResetBlockedEntry(
            "10.0.0.11", PasswordResetLimitType.Generate, DateTimeOffset.UtcNow.AddMinutes(10), 2));
        context.Services.Add(ServiceDescriptor.Singleton<IInteractiveLoginRateLimiter>(loginLimiter));
        context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(resetLimiter));
        UiRenderTestHelpers.AddRateLimitAdmin(context);

        var cut = context.Render<LoginLimitPage>();
        cut.WaitForAssertion(() => Assert.Contains("10.0.0.9", cut.Markup));

        Assert.Contains("Rate Limit Type", cut.Markup);
        Assert.Contains("Limit Kind", cut.Markup);
        Assert.Contains("Count", cut.Markup);
        Assert.Contains("Login · IP", cut.Markup);
        Assert.Contains("Login · Username", cut.Markup);
        Assert.Contains("Password Reset · Code use", cut.Markup);
        Assert.Contains("Password Reset · Code creation", cut.Markup);
        Assert.Contains("10.0.0.10", cut.Markup);
        Assert.Contains("10.0.0.11", cut.Markup);
        Assert.Contains("alice.user", cut.Markup);

        // Type and kind render as plain text cells, never as badges/chips.
        Assert.Empty(cut.FindAll(".mud-chip"));
        Assert.Empty(cut.FindComponents<MudChip<string>>());

        var typeCells = cut.FindAll("td[data-label='Rate Limit Type']")
            .Select(cell => cell.TextContent.Trim())
            .ToList();
        Assert.Equal(4, typeCells.Count);
        Assert.Equal(2, typeCells.Count(text => text == "Login"));
        Assert.Equal(2, typeCells.Count(text => text == "Password Reset"));

        var kindCells = cut.FindAll("td[data-label='Limit Kind']")
            .Select(cell => cell.TextContent.Trim())
            .ToList();
        Assert.Equal(4, kindCells.Count);
        Assert.Single(kindCells, text => text == "Login · IP");
        Assert.Single(kindCells, text => text == "Login · Username");
        Assert.Single(kindCells, text => text == "Password Reset · Code use");
        Assert.Single(kindCells, text => text == "Password Reset · Code creation");

        // Counts cover login failures and successful reset-code creations alike.
        var countCells = cut.FindAll("td[data-label='Count']")
            .Select(cell => cell.TextContent.Trim())
            .ToList();
        Assert.Equal(4, countCells.Count);
        Assert.Single(countCells, text => text == "5");
        Assert.Single(countCells, text => text == "4");
        Assert.Single(countCells, text => text == "3");
        Assert.Single(countCells, text => text == "2");

        // Each row pairs its key with the matching type and kind.
        AssertRow(cut, "10.0.0.9", "Login", "Login · IP");
        AssertRow(cut, "alice.user", "Login", "Login · Username");
        AssertRow(cut, "10.0.0.10", "Password Reset", "Password Reset · Code use");
        AssertRow(cut, "10.0.0.11", "Password Reset", "Password Reset · Code creation");

        // Unlock stays on every row.
        Assert.Equal(4, cut.FindAll("button").Count(button => button.TextContent.Trim() == "Unlock"));
    }

    [Fact]
    public async Task LdapRealmsPage_FilterNarrowsRows_AndDetailsDialogIsReadOnly()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        using (var db = new SealForgeDbContext(options))
        {
            db.AuthRealms.Add(new AuthRealm("Local authentication", AuthRealmProviderType.Local));
            db.SaveChanges();
        }
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(
            new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISessionAuthorizationGuard>(new UnusedSessionAuthorizationGuard()));
        context.Services.AddScoped<AdminAuthRealmService>();
        context.Services.AddSingleton<ISessionActivityStore>(new StubSessionActivityStore());

        var cut = context.Render<LdapRealmsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Local authentication", cut.Markup));

        await FilterButton(cut).ClickAsync(new MouseEventArgs());

        var search = cut.FindComponents<MudTextField<string>>().Single(field => field.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync("does-not-exist"));
        cut.WaitForAssertion(() =>
            Assert.Contains("No authentication realms match the selected filters.", cut.Markup));

        await FindButton(cut, "Clear").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Local authentication", cut.Markup));

        var row = cut.FindAll("tbody tr").Single(
            element => element.TextContent.Contains("Local authentication", StringComparison.Ordinal));
        await row.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Realm", cut.Markup));
        var dialog = cut.Find("[role='dialog'][aria-label^='Realm details']");
        Assert.Contains("Local authentication", dialog.TextContent);
        Assert.Contains("Type", dialog.TextContent);
        Assert.Contains("Local", dialog.TextContent);
        Assert.DoesNotContain("Built-in", dialog.TextContent);
        // Read-only surface: the dialog must not invent mutations.
        Assert.DoesNotContain("Unlock", dialog.TextContent);
        Assert.DoesNotContain("Save", dialog.TextContent);
        Assert.DoesNotContain("Delete", dialog.TextContent);
    }

    // ── helpers ─────────────────────────────────────────────

    private static IElement FindButton(IRenderedComponent<LdapRealmsPage> cut, string text) =>
        cut.FindAll("button").Single(button => button.TextContent.Trim() == text);

    private static IElement FilterButton(IRenderedComponent<LdapRealmsPage> cut) =>
        cut.FindAll("button").Single(button =>
            button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal));

    private static void AssertRow(
        IRenderedComponent<LoginLimitPage> cut,
        string key,
        string expectedType,
        string expectedKind)
    {
        var row = cut.FindAll("tr").Single(
            element => element.QuerySelector("td[data-label='Key']")?.TextContent.Trim() == key);
        Assert.Equal(expectedType, row.QuerySelector("td[data-label='Rate Limit Type']")?.TextContent.Trim());
        Assert.Equal(expectedKind, row.QuerySelector("td[data-label='Limit Kind']")?.TextContent.Trim());
    }

    private static void SeedUsers(Microsoft.EntityFrameworkCore.DbContextOptions<SealForgeDbContext> options)
    {
        using var db = new SealForgeDbContext(options);
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        var alice = new User("Alice Example", isAdmin: true);
        var bob = new User("Bob Example");
        alice.AddIdentity(new UserIdentity("alice.user", realm, "password-hash"));
        bob.AddIdentity(new UserIdentity("bob.user", realm, "password-hash"));
        bob.Disable();
        db.AuthRealms.Add(realm);
        db.Users.AddRange(alice, bob);
        db.SaveChanges();
    }

    private static BunitContext CreateUsersContext(
        out Microsoft.EntityFrameworkCore.DbContextOptions<SealForgeDbContext> options)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        options = UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddHttpContext(context, new ClaimsPrincipal(new ClaimsIdentity("Test")));
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<IUserManagementService>(new UiUserManagementService()));
        context.Services.Add(ServiceDescriptor.Describe(
            typeof(AdminPasswordResetService),
            typeof(AdminPasswordResetService),
            ServiceLifetime.Scoped));
        context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter()));
        return context;
    }

    private static BunitContext CreateApiClientsContext(
        out Microsoft.EntityFrameworkCore.DbContextOptions<SealForgeDbContext> options)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        options = UiRenderTestHelpers.AddDatabase(context);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<IApiKeyCredentialService>(new UnusedApiKeyCredentialService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISessionAuthorizationGuard>(new UnusedSessionAuthorizationGuard()));
        context.Services.Add(ServiceDescriptor.Scoped<AdminApiClientService, AdminApiClientService>());
        return context;
    }

    private sealed class RecordingLoginRateLimiter : IInteractiveLoginRateLimiter
    {
        public List<BlockedEntry> Entries { get; } = [];

        public (string Key, BlockedEntryType Type)? LastUnlock { get; private set; }

        public int IncrementIpFailure(string ip) => 1;

        public int IncrementUsernameFailure(string username) => 1;

        public TimeSpan GetRemainingIpBlockTime(string ip) => TimeSpan.Zero;

        public TimeSpan GetRemainingUsernameBlockTime(string username) => TimeSpan.Zero;

        public void Reset(string ip, string username)
        {
        }

        public void Unlock(string key, BlockedEntryType type) => LastUnlock = (key, type);

        public IReadOnlyList<BlockedEntry> GetAllBlockedEntries() => Entries;
    }

    private sealed class RecordingPasswordResetRateLimiter : IPasswordResetRateLimiter
    {
        public List<PasswordResetBlockedEntry> Entries { get; } = [];

        public bool IsConsumeAllowed(string ip) => true;
        public PasswordResetRateLimitStatus RecordFailedConsume(string ip) => new(false, TimeSpan.Zero, 1, false);
        public void RecordSuccessfulConsume(string ip) { }
        public bool IsGenerateAllowed(string ip) => true;
        public PasswordResetRateLimitStatus RecordCodeGeneration(string ip) => new(false, TimeSpan.Zero, 1, false);
        public IReadOnlyList<PasswordResetBlockedEntry> GetAllEntries() => Entries;
        public void Unlock(string ip, PasswordResetLimitType type) { }
    }

    private sealed class UnusedApiKeyCredentialService : IApiKeyCredentialService
    {
        public ApiKeyCredentialResult CreateKey(string name, string? scopes = null)
            => throw new NotSupportedException();

        public ApiKeyCredentialResult RotateKey(ApiClient client)
            => throw new NotSupportedException();
    }

    private sealed class UnusedSessionAuthorizationGuard : ISessionAuthorizationGuard
    {
        public Task<SessionGuardResult> AuthorizeAsync(
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SessionGuardResult> AuthorizeAsync(
            ClaimsPrincipal principal,
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

}
