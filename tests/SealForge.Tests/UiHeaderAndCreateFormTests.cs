using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using MudBlazor.Extensions;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Web.Auth;
using SealForge.Web.Services;
using UsersPage = SealForge.Web.Components.Pages.Admin.Users.Index;

namespace SealForge.Tests;

public sealed class UiHeaderAndCreateFormTests
{
    [Fact]
    public async Task UsersCreateForm_ForLdapRealm_HidesLocalPasswordAndRequiresDirectoryIdentity()
    {
        Guid ldapRealmId = Guid.Empty;
        await using var context = CreateUsersContext(seed: db =>
        {
            var ldapRealm = new AuthRealm("Corp Directory", AuthRealmProviderType.Ldap);
            ldapRealm.ConfigureLdap("ldap.corp.test", 636, "dc=corp,dc=test",
                "cn=svc,dc=corp,dc=test", "secret", "(uid={0})");
            db.AuthRealms.Add(ldapRealm);
            ldapRealmId = ldapRealm.Id;
        });
        var cut = context.Render<UsersPage>();
        cut.WaitForAssertion(() => Assert.Contains("No users found.", cut.Markup));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("MFA enrollment is required on first login.", cut.Markup));
        Assert.Single(cut.FindAll("[role='dialog'][aria-label='Create User']"));

        var realmSelect = cut.FindComponents<MudSelect<Guid>>()
            .Single(select => select.Instance.Label == "Authentication Realm *");
        await cut.InvokeAsync(() => realmSelect.Instance.ValueChanged.InvokeAsync(ldapRealmId));

        cut.WaitForAssertion(() => Assert.Contains("Look up", cut.Markup));
        Assert.Contains("MFA enrollment is required on first login.", cut.Markup);
        Assert.Single(cut.FindAll("button[aria-label='Look up directory account']"));
        var lookupButton = cut.Find("button[aria-label='Look up directory account']");
        Assert.Contains("sf-field-icon-button", lookupButton.ClassList);
        Assert.Contains("sf-input-action-group", lookupButton.ParentElement!.ClassList);
        Assert.DoesNotContain("Initial Password", cut.Markup);
        Assert.DoesNotContain("Created in the Local realm", cut.Markup);

        // Realm, then username, then display name: the directory account is
        // resolved before an identity can be described.
        var labels = cut.FindAll(".mud-input-label").Select(label => label.TextContent.Trim()).ToList();
        var realmIndex = labels.FindIndex(text => text.StartsWith("Authentication Realm", StringComparison.Ordinal));
        var usernameIndex = labels.FindIndex(text => text.StartsWith("Username", StringComparison.Ordinal));
        var displayNameIndex = labels.FindIndex(text => text.StartsWith("Display Name", StringComparison.Ordinal));
        Assert.True(realmIndex >= 0 && realmIndex < usernameIndex && usernameIndex < displayNameIndex,
            $"Expected Realm < Username < Display Name, got {string.Join(", ", labels)}");

        var dnField = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Distinguished Name");
        Assert.Contains("blocks sign-in", dnField.Instance.HelperText, StringComparison.Ordinal);
        Assert.True(dnField.Instance.ReadOnly);

        // Nothing is editable until the lookup has resolved a directory account.
        var displayNameField = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Display Name");
        Assert.True(displayNameField.Instance.Disabled);
        Assert.True(cut.FindComponents<MudSwitch<bool>>().Single().Instance.Disabled);
    }

    [Fact]
    public async Task UsersCreateForm_ForLdapRealm_FillsDisplayNameAndDnFromTheDirectoryLookup()
    {
        var ldap = new StubLdapDirectoryService
        {
            ResolveResult = new LdapDirectoryResult(
                true, null, "CN=Directory User,OU=People,DC=corp,DC=test", "Directory User")
        };
        Guid ldapRealmId = Guid.Empty;
        await using var context = CreateUsersContext(seed: db =>
        {
            var ldapRealm = new AuthRealm("Corp Directory", AuthRealmProviderType.Ldap);
            ldapRealm.ConfigureLdap("ldap.corp.test", 636, "dc=corp,dc=test",
                "cn=svc,dc=corp,dc=test", "secret", "(uid={0})");
            db.AuthRealms.Add(ldapRealm);
            ldapRealmId = ldapRealm.Id;
        }, ldap: ldap);
        var cut = context.Render<UsersPage>();
        cut.WaitForAssertion(() => Assert.Contains("No users found.", cut.Markup));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create")
            .ClickAsync(new MouseEventArgs());

        var realmSelect = cut.FindComponents<MudSelect<Guid>>()
            .Single(select => select.Instance.Label == "Authentication Realm *");
        await cut.InvokeAsync(() => realmSelect.Instance.ValueChanged.InvokeAsync(ldapRealmId));

        var displayName = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Display Name");
        Assert.True(displayName.Instance.Disabled);

        var username = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Username");
        await cut.InvokeAsync(() => username.Instance.ValueChanged.InvokeAsync("directory.user"));
        await cut.Find("button[aria-label='Look up directory account']").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Equal(
            "Directory User", ValueOf(cut, "Display Name")));
        Assert.Equal(
            "CN=Directory User,OU=People,DC=corp,DC=test", ValueOf(cut, "Distinguished Name"));
        Assert.False(cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Display Name").Instance.Disabled);
        Assert.False(cut.FindComponents<MudSwitch<bool>>().Single().Instance.Disabled);
    }

    private static string? ValueOf(IRenderedComponent<UsersPage> cut, string label)
    {
        var field = cut.FindComponents<MudTextField<string>>()
            .Single(candidate => candidate.Instance.Label == label);
        return field.Instance.GetState(state => state.Value);
    }

    private static BunitContext CreateUsersContext(
        Action<SealForge.Infrastructure.Persistence.SealForgeDbContext>? seed = null,
        SealForge.Application.Interfaces.ILdapDirectoryService? ldap = null)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        if (seed is not null)
        {
            using var db = new SealForge.Infrastructure.Persistence.SealForgeDbContext(options);
            seed(db);
            db.SaveChanges();
        }
        UiRenderTestHelpers.AddHttpContext(context, new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity("Test")));
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<IUserManagementService>(new UiUserManagementService()));
        context.Services.Add(ServiceDescriptor.Scoped<AdminPasswordResetService, AdminPasswordResetService>());
        context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter()));
        if (ldap is not null)
            context.Services.Add(ServiceDescriptor.Singleton(ldap));
        return context;
    }
}
