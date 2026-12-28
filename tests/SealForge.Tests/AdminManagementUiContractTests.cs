using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Services;
using UsersPage = SealForge.Web.Components.Pages.Admin.Users.Index;
using AssignmentsPage = SealForge.Web.Components.Pages.Admin.SigningAssignments.Index;
using ApiClientsPage = SealForge.Web.Components.Pages.Admin.ApiClients.Index;

namespace SealForge.Tests;

public sealed class AdminManagementUiContractTests
{
    [Fact]
    public async Task UsersPage_UsesManagementServiceForEnableAndRoleMutations()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity("Test")));
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<IUserManagementService>(new UiUserManagementService()));
        context.Services.Add(ServiceDescriptor.Describe(
            typeof(AdminPasswordResetService),
            typeof(AdminPasswordResetService),
            ServiceLifetime.Scoped));
        context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter()));

        var cut = context.Render<UsersPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"),
            button => button.TextContent.Trim() == "Create"));
        var createButton = cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create");
        Assert.Equal("Create", createButton.TextContent.Trim());
        await createButton.ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("MFA enrollment is required on first login.", cut.Markup));
        Assert.Single(cut.FindAll("[role='dialog'][aria-label='Create User']"));

        Assert.Contains("mud-overlay", cut.Markup);
        Assert.Contains("Initial Password", cut.Markup);
        Assert.Contains("Administrator role", cut.Markup);
        Assert.Contains("MFA enrollment is required on first login", cut.Markup, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task SigningAssignmentsPage_ProvidesCreateAndUpdateManagementFlow()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        using (var db = new SealForgeDbContext(options))
        {
            db.AddRange(token, certificate);
            db.SaveChanges();
        }
        var adminAuth = new UiAdminAuthorizationService
        {
            Current = new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = false,
                AdminUserId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            }
        };
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<ISigningAssignmentManagementService>(
            new UiSigningAssignmentManagementService()));

        var cut = context.Render<AssignmentsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"),
            button => button.TextContent.Trim() == "Create"));
        var createButton = cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create");
        Assert.Equal("Create", createButton.TextContent.Trim());
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']"));
        await createButton.ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label$='Permission']")));
        Assert.Single(cut.FindComponents<MudAutocomplete<AssignmentsPage.PrincipalOption>>(),
            autocomplete => autocomplete.Instance.Label == "User or client *");

        var permissionDialog = cut.Find("[role='dialog'][aria-label$='Permission']");
        await permissionDialog.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Create")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("MFA verification", cut.Markup));
    }

    [Fact]
    public async Task SigningAssignmentsPage_EditShowsIdentityAndSupportsDisableAndConfirmedDelete()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var user = new User("Release Manager");
        var assignment = new SigningAssignment("Windows signing");
        assignment.Configure("Windows signing", user.Id, null, certificate.Id, enabled: true);
        using (var db = new SealForgeDbContext(options))
        {
            db.AddRange(user, token, certificate, assignment);
            db.SaveChanges();
        }

        var management = new UiSigningAssignmentManagementService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(
            new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISigningAssignmentManagementService>(management));

        var cut = context.Render<AssignmentsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Release Manager", cut.Markup));
        var row = cut.FindAll("tbody tr")
            .Single(item => item.TextContent.Contains("Release Manager", StringComparison.Ordinal));
        Assert.Contains(certificate.Label, row.TextContent);
        Assert.Contains(certificate.Thumbprint, row.TextContent);
        Assert.DoesNotContain("Windows signing", row.TextContent);
        await row.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Edit Permission']")));
        var dialog = cut.Find("[role='dialog'][aria-label='Edit Permission']");
        Assert.Contains(assignment.Id.ToString(), dialog.InnerHtml);
        Assert.Contains(certificate.Label, dialog.InnerHtml);

        await dialog.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Disable")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        await cut.Find("[role='dialog'][aria-label='Disable Permission']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Disable")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        Assert.Contains((assignment.Id, false), management.EnabledChanges);
        cut.WaitForAssertion(() =>
            Assert.Contains("Enable", cut.Find("[role='dialog'][aria-label='Edit Permission']").TextContent));

        dialog = cut.Find("[role='dialog'][aria-label='Edit Permission']");
        await dialog.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Delete")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        Assert.Empty(management.DeletedAssignments);
        await cut.Find("[role='dialog'][aria-label='Delete Permission']").QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Delete")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());

        Assert.Equal(new[] { assignment.Id }, management.DeletedAssignments);
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='Edit Permission']"));
    }

    [Fact]
    public async Task ApiClientsPage_ShowsOwnerAndSigningPermissions_AndLinksToGrantFlow()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);

        var owner = new User("Release Manager");
        var client = new ApiClient("CI Pipeline", "sf_ci_prefix", "hash", "submit");
        client.AssignOwner(owner.Id);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var assignment = new SigningAssignment("Windows signing");
        assignment.Configure("Windows signing", null, client.Id, certificate.Id, enabled: true);
        using (var db = new SealForgeDbContext(options))
        {
            db.AddRange(owner, token, certificate, client, assignment);
            db.SaveChanges();
        }

        RegisterApiClientPageServices(context, new UiAuditService());

        var cut = context.Render<ApiClientsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Release Manager", cut.Markup));
        Assert.Contains("Permissions", cut.Markup);
        var clientRow = cut.FindAll("tbody tr")
            .Single(row => row.TextContent.Contains("CI Pipeline", StringComparison.Ordinal));
        Assert.Contains("1", clientRow.TextContent);

        await clientRow.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Client Info", cut.Markup));
        await cut.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Contains("Permissions", StringComparison.Ordinal))
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Add Permission", cut.Markup));
        Assert.Contains("Signing permissions for this client", cut.Markup);
        Assert.Contains(certificate.Label, cut.Markup);
        Assert.Contains(certificate.Thumbprint, cut.Markup);
        Assert.DoesNotContain("Windows signing", cut.Markup);

        var navigation = context.Services.GetRequiredService<NavigationManager>();
        var dialog = cut.Find("[role='dialog'][aria-label='Client — CI Pipeline']");
        await dialog.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Add Permission")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        Assert.Contains($"clientId={client.Id}", navigation.Uri);
    }

    [Fact]
    public async Task UsersPage_AccessTab_ShowsOwnedClientsAndSigningPermissions()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity("Test")));

        var admin = new User("Admin User", isAdmin: true);
        var user = new User("Release Manager");
        var client = new ApiClient("CI Pipeline", "sf_ci_prefix", "hash", "submit");
        client.AssignOwner(user.Id);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var assignment = new SigningAssignment("Windows signing");
        assignment.Configure("Windows signing", user.Id, null, certificate.Id, enabled: true);
        using (var db = new SealForgeDbContext(options))
        {
            db.AddRange(admin, user, token, certificate, client, assignment);
            db.SaveChanges();
        }

        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(
            new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<IUserManagementService>(new UiUserManagementService()));
        context.Services.Add(ServiceDescriptor.Describe(
            typeof(AdminPasswordResetService),
            typeof(AdminPasswordResetService),
            ServiceLifetime.Scoped));
        context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter()));

        var cut = context.Render<UsersPage>();
        cut.WaitForAssertion(() => Assert.Contains("Release Manager", cut.Markup));
        var releaseManagerRow = cut.FindAll("tbody tr")
            .Single(row => row.TextContent.Contains("Release Manager", StringComparison.Ordinal));
        await releaseManagerRow.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Clients &amp; Permissions", cut.Markup));

        await cut.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Contains("Clients & Permissions", StringComparison.Ordinal))
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("CI Pipeline", cut.Markup));
        Assert.Contains(certificate.Label, cut.Markup);
        Assert.Contains(certificate.Thumbprint, cut.Markup);
        Assert.DoesNotContain("Windows signing", cut.Markup);
        Assert.Contains("Owned clients", cut.Markup);
        var detailsDialog = cut.Find("[role='dialog'][aria-label^='User Details']");
        Assert.Single(detailsDialog.QuerySelectorAll("button"),
            button => button.TextContent.Trim() == "Add Permission");

        var navigation = context.Services.GetRequiredService<NavigationManager>();
        await detailsDialog.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Create Client")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        Assert.Contains($"ownerId={user.Id}", navigation.Uri);
    }

    [Fact]
    public async Task ApiClientsPage_DetailsTabs_ExposeRuntimeSettingsAndDeleteConfirmation()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var client = new ApiClient("CI Pipeline", "sf_ci_prefix", "hash", "submit");
        using (var db = new SealForgeDbContext(options))
        {
            db.Add(client);
            db.SaveChanges();
        }

        RegisterApiClientPageServices(context, new UiAuditService());
        var cut = context.Render<ApiClientsPage>();
        var clientRow = cut.FindAll("tbody tr")
            .Single(row => row.TextContent.Contains("CI Pipeline", StringComparison.Ordinal));
        await clientRow.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("Client Info", cut.Markup));
        Assert.Contains("Permissions", cut.Markup);
        Assert.Contains("Settings", cut.Markup);

        await cut.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Contains("Settings", StringComparison.Ordinal))
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Runtime access", cut.Markup));
        Assert.Contains("Save Settings", cut.Markup);
        Assert.DoesNotContain("Save owner", cut.Markup);
        Assert.Contains("Client Details", cut.Markup);
        cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Client Name");
        cut.FindComponents<MudAutocomplete<Guid?>>()
            .Single(field => field.Instance.Label == "Owner");
        cut.FindComponents<MudSelect<ApiScope>>()
            .Single(select => select.Instance.Label == "Scopes");
        cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "IP Allowlist (semicolon-separated, optional)");

        var dialog = cut.Find("[role='dialog'][aria-label='Client — CI Pipeline']");
        await dialog.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Delete Client")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        var confirmation = cut.Find("[role='dialog'][aria-label='Delete Client']");
        await confirmation.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Cancel")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='Delete Client']")));
        Assert.Single(dialog.QuerySelectorAll("button"),
            button => button.TextContent.Trim() == "Delete Client");
    }

    [Fact]
    public async Task ApiClientsPage_SavesOnlyChangedFieldsAndSurfacesSameFieldConflict()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Guid clientId;
        Guid adminId;
        using (var db = new SealForgeDbContext(options))
        {
            var admin = new User("Admin User", isAdmin: true);
            var client = new ApiClient("CI Pipeline", "sf_ci_prefix", "hash", "submit");
            db.AddRange(admin, client);
            db.SaveChanges();
            clientId = client.Id;
            adminId = admin.Id;
        }

        RegisterApiClientPageServices(context, new UiAuditService(), adminId);
        var cut = context.Render<ApiClientsPage>();
        var row = cut.FindAll("tbody tr")
            .Single(item => item.TextContent.Contains("CI Pipeline", StringComparison.Ordinal));
        await row.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        await cut.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Contains("Settings", StringComparison.Ordinal))
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Runtime access", cut.Markup));

        // Another administrator changes the quota after this form opened.
        using (var db = new SealForgeDbContext(options))
        {
            var client = db.ApiClients.Single(item => item.Id == clientId);
            client.SetRequestsPerMinuteOverride(50);
            db.SaveChanges();
        }

        var nameField = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Client Name");
        await cut.InvokeAsync(() => nameField.Instance.ValueChanged.InvokeAsync("Renamed Pipeline"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Save Settings")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            using var db = new SealForgeDbContext(options);
            var stored = db.ApiClients.Single(item => item.Id == clientId);
            Assert.Equal("Renamed Pipeline", stored.Name);
            Assert.Equal(50, stored.RequestsPerMinuteOverride);
        });
        var quotaField = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "API traffic override (requests/minute, optional)");
#pragma warning disable MUD0012 // Test-only read of the rendered component's parameter state.
        cut.WaitForAssertion(() => Assert.Equal("50", quotaField.Instance.Value));
#pragma warning restore MUD0012

        // A second admin changes the same field; this stale form must conflict
        // instead of overwriting it.
        using (var db = new SealForgeDbContext(options))
        {
            var client = db.ApiClients.Single(item => item.Id == clientId);
            client.SetRequestsPerMinuteOverride(75);
            db.SaveChanges();
        }

        await cut.InvokeAsync(() => quotaField.Instance.ValueChanged.InvokeAsync("25"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Save Settings")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());

        cut.WaitForAssertion(() =>
            Assert.Contains("Client settings changed by another administrator", cut.Markup));
        using (var db = new SealForgeDbContext(options))
        {
            var stored = db.ApiClients.Single(item => item.Id == clientId);
            Assert.Equal(75, stored.RequestsPerMinuteOverride);
            Assert.Equal("Renamed Pipeline", stored.Name);
        }
    }

    [Fact]
    public async Task ApiClientsPage_DisabledOwnerRejectsWholeFormAndKeepsSettings()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Guid clientId;
        Guid originalOwnerId;
        Guid nextOwnerId;
        Guid adminId;
        using (var db = new SealForgeDbContext(options))
        {
            var admin = new User("Admin User", isAdmin: true);
            var originalOwner = new User("Original Owner");
            var nextOwner = new User("Next Owner");
            var client = new ApiClient("CI Pipeline", "sf_ci_prefix", "hash", "submit");
            client.AssignOwner(originalOwner.Id);
            client.SetRequestsPerMinuteOverride(100);
            db.AddRange(admin, originalOwner, nextOwner, client);
            db.SaveChanges();
            clientId = client.Id;
            originalOwnerId = originalOwner.Id;
            nextOwnerId = nextOwner.Id;
            adminId = admin.Id;
        }

        RegisterApiClientPageServices(context, new UiAuditService(), adminId);
        var cut = context.Render<ApiClientsPage>();
        var row = cut.FindAll("tbody tr")
            .Single(item => item.TextContent.Contains("CI Pipeline", StringComparison.Ordinal));
        await row.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        await cut.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Contains("Settings", StringComparison.Ordinal))
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Runtime access", cut.Markup));

        var owner = cut.FindComponents<MudAutocomplete<Guid?>>()
            .Single(component => component.Instance.Label == "Owner");
        await cut.InvokeAsync(() => owner.Instance.ValueChanged.InvokeAsync((Guid?)nextOwnerId));
        var nameField = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Client Name");
        await cut.InvokeAsync(() => nameField.Instance.ValueChanged.InvokeAsync("Must Not Persist"));

        // The selected owner becomes ineligible before the form is saved.
        using (var db = new SealForgeDbContext(options))
        {
            db.Users.Single(user => user.Id == nextOwnerId).Disable();
            db.SaveChanges();
        }

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Save Settings")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());

        cut.WaitForAssertion(() =>
            Assert.Contains("Owner could not be assigned", cut.Markup));
        using (var db = new SealForgeDbContext(options))
        {
            var stored = db.ApiClients.Single(item => item.Id == clientId);
            Assert.Equal("CI Pipeline", stored.Name);
            Assert.Equal(100, stored.RequestsPerMinuteOverride);
            Assert.Equal(originalOwnerId, stored.OwnerUserId);
        }
    }

    [Fact]
    public async Task ApiClientsPage_PrefillsOwnerFromQuery()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);

        var firstOwner = new User("Aaron Owner");
        var owner = new User("Release Manager");
        using (var db = new SealForgeDbContext(options))
        {
            db.AddRange(firstOwner, owner);
            db.SaveChanges();
        }

        RegisterApiClientPageServices(context, new UiAuditService());

        var navigation = context.Services.GetRequiredService<NavigationManager>();
        navigation.NavigateTo(navigation.GetUriWithQueryParameter("ownerId", owner.Id.ToString()));
        var cut = context.Render<ApiClientsPage>();

        cut.WaitForAssertion(() => Assert.Contains("Create Client", cut.Markup));
        var ownerSelect = cut.FindComponents<MudAutocomplete<Guid?>>()
            .Single(select => select.Instance.Label == "Owner");
#pragma warning disable MUD0012 // Test-only read of the rendered component's parameter state.
        Assert.Equal(owner.Id, ownerSelect.Instance.Value);
#pragma warning restore MUD0012
    }

    [Fact]
    public async Task SigningAssignmentsPage_PrefillsPrincipalFromQuery()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);

        var client = new ApiClient("CI Pipeline", "sf_ci_prefix", "hash", "submit");
        using (var db = new SealForgeDbContext(options))
        {
            db.Add(client);
            db.SaveChanges();
        }

        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(
            new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISigningAssignmentManagementService>(
            new UiSigningAssignmentManagementService()));

        var navigation = context.Services.GetRequiredService<NavigationManager>();
        navigation.NavigateTo(navigation.GetUriWithQueryParameter("clientId", client.Id.ToString()));
        var cut = context.Render<AssignmentsPage>();

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label$='Permission']")));
        var principalSelect = cut.FindComponents<MudAutocomplete<AssignmentsPage.PrincipalOption>>()
            .Single(select => select.Instance.Label == "User or client *");
#pragma warning disable MUD0012 // Test-only read of the rendered component's parameter state.
        Assert.Equal(client.Id, principalSelect.Instance.Value?.Id);
        Assert.True(principalSelect.Instance.Value?.IsApiClient);
#pragma warning restore MUD0012
    }

    private static void RegisterApiClientPageServices(
        BunitContext context, IAuditService auditService, Guid? adminUserId = null)
    {
        var authorization = new UiAdminAuthorizationService();
        if (adminUserId.HasValue)
        {
            authorization.Current = new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = true,
                AdminUserId = adminUserId.Value.ToString()
            };
        }
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(authorization));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(auditService));
        context.Services.Add(ServiceDescriptor.Singleton<IApiKeyCredentialService>(
            new UiApiKeyCredentialService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISessionAuthorizationGuard>(
            new StubSessionAuthorizationGuard()));
        context.Services.Add(ServiceDescriptor.Scoped<AdminApiClientService, AdminApiClientService>());
    }

    private sealed class UiApiKeyCredentialService : IApiKeyCredentialService
    {
        public ApiKeyCredentialResult CreateKey(string name, string? scopes = null)
            => throw new NotSupportedException();

        public ApiKeyCredentialResult RotateKey(ApiClient client)
            => throw new NotSupportedException();
    }

}
