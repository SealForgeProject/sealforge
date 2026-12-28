using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Reflection;
using System.Security.Claims;
using System.Text;
using AngleSharp.Dom;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using MudBlazor.Extensions;
using Npgsql;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Components.Layout;
using SealForge.Web.Services;
using LdapRealmsPage = SealForge.Web.Components.Pages.Admin.LdapRealms.Index;

namespace SealForge.Tests;

/// <summary>
/// Contract for the Realms admin surface: the route/menu rename, the local/LDAP
/// type column, the filter bar, and the complete Add LDAP Realm flow with fresh
/// MFA, validation, audit and encrypted bind-secret persistence.
/// </summary>
public sealed class LdapRealmsUiTests
{
    [Fact]
    public async Task Page_ShowsTypeTextAndFiltersByTypeAndEnabled()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(
            new GatedAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ISessionAuthorizationGuard>(new GatedSessionGuard()));
        context.Services.AddScoped<AdminAuthRealmService>();
        context.Services.AddSingleton<ILdapDirectoryService>(new UiLdapDirectoryService());
        context.Services.AddSingleton<ISessionActivityStore>(new StubSessionActivityStore());
        using (var db = new SealForgeDbContext(options))
        {
            var local = new AuthRealm("Local", AuthRealmProviderType.Local);
            var visible = new AuthRealm("Visible LDAP", AuthRealmProviderType.Ldap);
            var disabled = new AuthRealm("Disabled LDAP", AuthRealmProviderType.Ldap);
            disabled.SetEnabled(false);
            db.AuthRealms.AddRange(local, visible, disabled);
            db.SaveChanges();
        }

        var cut = context.Render<LdapRealmsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Visible LDAP", cut.Markup));
        Assert.Contains("Realms", cut.Markup);

        var rowTexts = RowTexts(cut);
        Assert.Equal(1, rowTexts.Count(text => text.Contains("Local", StringComparison.Ordinal)));
        Assert.Equal(2, rowTexts.Count(text => text.Contains("LDAP", StringComparison.Ordinal)));

        // Type column renders as plain text, not a MudChip — no chip markup in any cell.
        var typeCells = cut.FindAll("tbody tr td:nth-child(2)");
        Assert.Equal(3, typeCells.Count);
        Assert.Equal(1, typeCells.Count(cell => cell.TextContent.Trim() == "Local"));
        Assert.Equal(2, typeCells.Count(cell => cell.TextContent.Trim() == "LDAP"));
        foreach (var cell in typeCells)
        {
            Assert.Empty(cell.QuerySelectorAll(".mud-chip"));
        }
        Assert.Contains("Visible LDAP", cut.Markup);
        Assert.Contains("Disabled LDAP", cut.Markup);

        await FilterButton(cut).ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
        {
            Assert.Equal("true", FilterButton(cut).GetAttribute("aria-expanded"));
            Assert.Contains(cut.FindComponents<MudSelect<string>>(), select => select.Instance.Label == "Type");
        });

        await SelectFilterAsync(cut, "Type", "ldap");
        cut.WaitForAssertion(() => Assert.DoesNotContain(RowTexts(cut), text => text.Contains("local", StringComparison.OrdinalIgnoreCase)));
        Assert.Contains(RowTexts(cut), text => text.Contains("Visible LDAP", StringComparison.Ordinal));
        Assert.Contains(RowTexts(cut), text => text.Contains("Disabled LDAP", StringComparison.Ordinal));

        await SelectFilterAsync(cut, "Enabled", "disabled");
        cut.WaitForAssertion(() => Assert.DoesNotContain(RowTexts(cut), text => text.Contains("Visible LDAP", StringComparison.Ordinal)));
        Assert.Contains(RowTexts(cut), text => text.Contains("Disabled LDAP", StringComparison.Ordinal));

        await SelectFilterAsync(cut, "Enabled", "all");
        await FindButton(cut, "Clear").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains(RowTexts(cut), text => text.Contains("Visible LDAP", StringComparison.Ordinal)));
        Assert.Contains(RowTexts(cut), text => text.Contains("Disabled LDAP", StringComparison.Ordinal));
        Assert.StartsWith("Filter", FilterButton(cut).TextContent.Trim(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateDialog_ShowsValidationErrorsForEmptyRequiredFields()
    {
        await using var page = await PageFixture.CreateAsync();

        await page.OpenCreateDialogAsync();
        // New realms default to the recommended LDAPS transport.
        Assert.Equal("636", page.Field("Port").GetState(x => x.Value));
        await page.SetFieldAsync("Port", string.Empty);
        await page.ClickCreateAsync();

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Contains("Realm name is required.", page.Cut.Markup);
            Assert.Contains("LDAP server is required.", page.Cut.Markup);
            Assert.Contains("Port must be between 1 and 65535.", page.Cut.Markup);
        });
        Assert.Equal(0, await page.CountLdapRealmsAsync());
        Assert.False(page.CreateButton.HasAttribute("disabled"));
        Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Add Realm']"));
    }

    [Fact]
    public async Task CreateDialog_RejectsDuplicateName()
    {
        await using var page = await PageFixture.CreateAsync(seedDuplicate: true);
        await page.OpenCreateDialogAsync();

        await page.FillValidFormAsync(name: "Existing Corporate EU");
        await page.ClickCreateAsync();
        page.Cut.WaitForAssertion(() =>
            Assert.Contains("A realm with this name already exists.", page.Cut.Markup));
        Assert.Equal(1, await page.CountLdapRealmsAsync());
        Assert.False(page.CreateButton.HasAttribute("disabled"));
    }

    [Fact]
    public async Task CreateDialog_GuardDeniedShowsReasonAndWritesNothing()
    {
        await using var page = await PageFixture.CreateAsync();
        page.Guard.Result = new SessionGuardResult(false, "Session was revoked — sign in again.");
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(name: "blocked-realm");

        await page.ClickCreateAsync();

        page.Cut.WaitForAssertion(() => Assert.Contains("Session was revoked", page.Cut.Markup));
        Assert.Equal(0, await page.CountLdapRealmsAsync());
        Assert.Empty(page.Audit.AuditRecords);
        Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Add Realm']"));
        Assert.Equal(1, page.Guard.CallCount);
    }

    [Fact]
    public async Task CreateDialog_ShowsTurkishServiceMessagesWhenUiCultureIsTurkish()
    {
        await using var page = await PageFixture.CreateAsync();

        await page.OpenCreateDialogAsync();
        await page.SetFieldAsync("Port", string.Empty);

        // The dialog is opened with English labels; switching the UI culture
        // before submitting proves the service validation messages are
        // localized at the boundary instead of rendered verbatim.
        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("tr");
        try
        {
            await page.ClickCreateAsync();

            page.Cut.WaitForAssertion(() =>
            {
                Assert.Contains("Bölge adı gerekli.", page.Cut.Markup);
                Assert.Contains("LDAP sunucusu gerekli.", page.Cut.Markup);
                Assert.Contains("Bağlantı noktası 1 ile 65535 arasında olmalıdır.", page.Cut.Markup);
            });
            Assert.Equal(0, await page.CountLdapRealmsAsync());
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public async Task CreateDialog_GuardDeniedShowsTurkishReasonWhenUiCultureIsTurkish()
    {
        await using var page = await PageFixture.CreateAsync();
        page.Guard.Result = new SessionGuardResult(false, "Session was revoked — sign in again.");
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(name: "blocked-realm");

        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("tr");
        try
        {
            await page.ClickCreateAsync();

            page.Cut.WaitForAssertion(() =>
                Assert.Contains("Oturum iptal edildi — yeniden oturum açın.", page.Cut.Markup));
            Assert.Equal(0, await page.CountLdapRealmsAsync());
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public async Task CreateDialog_PersistsLdapRealmRefreshesListEncryptsSecretAndAudits()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(
            name: "Corporate EU",
            server: "ldap.corp.example",
            port: "636",
            baseDn: "DC=corp,DC=example",
            bindDn: "CN=svc-sealforge,DC=corp,DC=example",
            bindSecret: "s3cr3t!",
            filter: "(sAMAccountName={0})");

        await page.ClickCreateAsync();

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Add Realm']"));
            Assert.Contains("LDAP realm created successfully.", page.Cut.Markup);
        });

        await using var db = new SealForgeDbContext(page.DbOptions);
        var realm = await db.AuthRealms.AsNoTracking().SingleAsync(candidate => candidate.Name == "Corporate EU");
        Assert.True(realm.IsLdap);
        Assert.True(realm.Enabled);
        Assert.Equal("ldap.corp.example", realm.LdapServer);
        Assert.Equal(636, realm.LdapPort);
        Assert.Equal("DC=corp,DC=example", realm.LdapBaseDn);
        Assert.Equal("CN=svc-sealforge,DC=corp,DC=example", realm.LdapBindIdentity);
        Assert.Equal("(sAMAccountName={0})", realm.LdapFilter);
        Assert.Equal("s3cr3t!", realm.LdapBindSecret);

        // The value the protector handed to the provider was the plaintext, and
        // the value read back from the store was ciphertext.
        Assert.Contains("s3cr3t!", page.Protector.ProtectedValues);
        Assert.Contains(
            page.Protector.UnprotectedValues,
            value => value.StartsWith("sf-enc:", StringComparison.Ordinal));

        var audit = Assert.Single(page.Audit.AuditRecords, record => record.EventType == "AuthRealmCreated");
        Assert.Equal("AuthRealmManagement", audit.Category);
        Assert.Equal(AuditOutcomes.Success, audit.Outcome);
        Assert.Equal(AuditActorTypes.AdminUser, audit.ActorType);
        Assert.Equal(page.AdminId, audit.ActorUserId);
        Assert.Equal(realm.Id, audit.Metadata!["RealmId"]);
        Assert.DoesNotContain(
            "s3cr3t!",
            string.Join("|", audit.Metadata.Values.Select(value => value?.ToString())),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateDialog_StaleMfaShowsModalAndCancelReleasesForRetry()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(name: "retry-realm");

        await page.ClickCreateAsync();
        page.Cut.WaitForAssertion(() =>
        {
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
            Assert.Single(page.Cut.FindAll(
                ".sf-modal-overlay--top [role='dialog'][aria-label='MFA verification']"));
        });
        Assert.Equal(0, await page.CountLdapRealmsAsync());
        Assert.True(FindButton(page.Cut, "Creating…").HasAttribute("disabled"));

        await page.CancelMfaAsync();

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
            Assert.False(page.CreateButton.HasAttribute("disabled"));
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Add Realm']"));
        });
        Assert.Equal(0, await page.CountLdapRealmsAsync());
        Assert.Equal("retry-realm", page.Field("Name").GetState(x => x.Value));

        page.AdminAuth.Current = PageFixture.FreshAuthorization(page.AdminId);
        await page.ClickCreateAsync();

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Add Realm']"));
            Assert.Contains("retry-realm", page.Cut.Markup);
        });
        Assert.Equal(1, await page.CountLdapRealmsAsync());
    }

    [Fact]
    public async Task CreateDialog_VerifiedMfaResumesExactlyOnce()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(name: "mfa-realm");

        await page.ClickCreateAsync();
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        var staleVerified = page.Cut
            .FindComponent<SealForge.Web.Components.Pages.Admin.MfaReVerificationModal>()
            .Instance.OnVerified;

        page.AdminAuth.Current = PageFixture.FreshAuthorization(page.AdminId);
        page.Context.JSInterop
            .Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new MfaReVerificationClientResult(true, false, 0, 3, "ok"));

        page.Cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        var modal = page.Cut.Find("[role='dialog'][aria-label='MFA verification']");
        await modal.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Verify")
            .ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Add Realm']")));
        Assert.Equal(1, await page.CountLdapRealmsAsync());
        Assert.Equal(1, page.Guard.CallCount);
        Assert.Single(page.Audit.AuditRecords);

        // A stale verification callback must not create a second realm even when
        // a fresh, valid form is queued in the dialog.
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(name: "replay-realm");
        await page.Cut.InvokeAsync(() => staleVerified.InvokeAsync());
        Assert.Equal(1, await page.CountLdapRealmsAsync());
        Assert.Equal(1, page.Guard.CallCount);
        Assert.Single(page.Audit.AuditRecords);
        await using (var db = new SealForgeDbContext(page.DbOptions))
            Assert.False(await db.AuthRealms.AnyAsync(realm => realm.Name == "replay-realm"));
    }

    [Fact]
    public async Task AddDialog_NameField_FullWidth()
    {
        await using var page = await PageFixture.CreateAsync();

        await page.OpenCreateDialogAsync();

        var nameField = page.Field("Name");
        Assert.True(nameField.FullWidth);

        var dialog = page.Cut.Find("[role='dialog'][aria-label='Add Realm']");
        var nameItem = dialog.QuerySelector(".mud-grid .mud-grid-item");
        Assert.NotNull(nameItem);
        var nameItemClass = nameItem!.GetAttribute("class") ?? string.Empty;
        Assert.Contains("mud-grid-item-xs-12", nameItemClass);
        Assert.DoesNotContain("mud-grid-item-md-6", nameItemClass);
    }

    [Fact]
    public async Task AddDialog_SearchFilter_ShowsPlaceholderMeaningWithoutExamples()
    {
        await using var page = await PageFixture.CreateAsync();

        await page.OpenCreateDialogAsync();

        var filterField = page.Field("Search Filter");
        Assert.Equal("(sAMAccountName={0})", filterField.GetState(x => x.Value));
        Assert.False(string.IsNullOrEmpty(filterField.HelperText));
        Assert.Contains("Use {0} for the username", filterField.HelperText, StringComparison.Ordinal);
        Assert.DoesNotContain("uid", filterField.HelperText, StringComparison.Ordinal);
        Assert.DoesNotContain("Examples:", page.Cut.Find("[role='dialog'][aria-label='Add Realm']").TextContent);
        Assert.Equal(500, filterField.MaxLength);

        var filterInput = page.Cut.FindComponents<MudTextField<string>>()
            .Single(component => component.Instance.Label == "Search Filter")
            .Find("input");
        Assert.Equal("text", filterInput.GetAttribute("type"));
        Assert.Equal("500", filterInput.GetAttribute("maxlength"));
    }

    [Fact]
    public async Task AddMenu_AlignsToButtonRight()
    {
        await using var page = await PageFixture.CreateAsync();

        var menu = page.Cut.FindComponent<MudMenu>();
        Assert.Equal(Origin.BottomRight, menu.Instance.AnchorOrigin);
        Assert.Equal(Origin.TopRight, menu.Instance.TransformOrigin);
    }

    [Fact]
    public async Task AddDialog_NoEnabledSwitch()
    {
        await using var page = await PageFixture.CreateAsync();

        await page.OpenCreateDialogAsync();

        var dialog = page.Cut.Find("[role='dialog'][aria-label='Add Realm']");
        Assert.DoesNotContain("mud-switch", dialog.InnerHtml);
        Assert.DoesNotContain("389 for plain LDAP, 636 for TLS", dialog.TextContent);
    }

    [Fact]
    public async Task AddDialog_BindCredentialsShowRequiredMarkersOnlyWhenPaired()
    {
        await using var page = await PageFixture.CreateAsync();

        await page.OpenCreateDialogAsync();

        Assert.Equal("Bind identity", page.Field("Bind identity").Label);
        Assert.Equal("Bind Secret", page.Field("Bind Secret").Label);

        await page.SetFieldAsync("Bind identity", "cn=svc,dc=corp,dc=example");
        Assert.Equal("Bind Secret *", page.Field("Bind Secret").Label);

        await page.SetFieldAsync("Bind identity", string.Empty);
        await page.SetFieldAsync("Bind Secret", "secret");
        Assert.Equal("Bind identity *", page.Field("Bind identity").Label);

        await page.SetFieldAsync("Bind Secret", "   ");
        Assert.Equal("Bind identity *", page.Field("Bind identity").Label);
    }

    [Fact]
    public async Task EditDialog_AlignsFieldsWithAddLayout()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenEditDialogAsync();

        var dialog = page.Cut.Find(".sf-modal[role='dialog']");
        var gridItems = dialog.QuerySelectorAll(".mud-grid .mud-grid-item");
        var expectedLabels = new[]
        {
            "Name *", "LDAP Server *", "Port *", "Transport *", "Base DN", "Bind identity",
            "Bind Secret", "Search Filter"
        };
        Assert.Equal(expectedLabels.Length, gridItems.Length);
        for (var i = 0; i < expectedLabels.Length; i++)
            Assert.Contains(expectedLabels[i], gridItems[i].TextContent);

        var itemClasses = gridItems
            .Select(item => item.GetAttribute("class") ?? string.Empty)
            .ToArray();

        // Widths and order match the Add form.
        Assert.Contains("mud-grid-item-xs-12", itemClasses[0]);
        Assert.DoesNotContain("mud-grid-item-md-6", itemClasses[0]);
        Assert.Contains("mud-grid-item-xs-12", itemClasses[1]);
        Assert.Contains("mud-grid-item-md-8", itemClasses[1]);
        Assert.Contains("mud-grid-item-xs-12", itemClasses[2]);
        Assert.Contains("mud-grid-item-md-4", itemClasses[2]);
        Assert.Contains("mud-grid-item-xs-12", itemClasses[3]);
        Assert.DoesNotContain("mud-grid-item-md-6", itemClasses[3]);
        Assert.Contains("mud-grid-item-xs-12", itemClasses[4]);
        Assert.DoesNotContain("mud-grid-item-sm-6", itemClasses[4]);
        Assert.Contains("mud-grid-item-xs-12", itemClasses[5]);
        Assert.Contains("mud-grid-item-md-6", itemClasses[5]);
        Assert.Contains("mud-grid-item-xs-12", itemClasses[6]);
        Assert.Contains("mud-grid-item-md-6", itemClasses[6]);
        Assert.Contains("mud-grid-item-xs-12", itemClasses[7]);
        Assert.DoesNotContain("mud-grid-item-sm-6", itemClasses[7]);

        var baseDn = page.Field("Base DN");
        Assert.True(baseDn.ReadOnly);
        Assert.Equal("DC=corp,DC=example", baseDn.GetState(x => x.Value));

        var filter = page.Field("Search Filter");
        Assert.False(filter.ReadOnly);
        Assert.Equal("(sAMAccountName={0})", filter.GetState(x => x.Value));

        Assert.True(string.IsNullOrEmpty(page.Field("Port").HelperText));
        Assert.DoesNotContain("389 for plain LDAP, 636 for TLS", dialog.TextContent);

        var bindSecret = page.Field("Bind Secret");
        Assert.Contains("blank", bindSecret.HelperText, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("server, port, transport, and bind identity", bindSecret.HelperText);
        Assert.Contains("unchanged", bindSecret.HelperText);
    }

    [Fact]
    public async Task EditDialog_BindSecretMarkerTracksChangedEndpointAndIdentity()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenEditDialogAsync();

        Assert.Equal("Bind Secret", page.Field("Bind Secret").Label);
        await page.SetFieldAsync("LDAP Server", "ldap.changed.example");
        Assert.Equal("Bind Secret *", page.Field("Bind Secret").Label);

        await page.SetFieldAsync("Bind identity", string.Empty);
        Assert.Equal("Bind Secret", page.Field("Bind Secret").Label);

        await page.SetFieldAsync("Bind identity", "cn=other,dc=corp,dc=example");
        Assert.Equal("Bind Secret *", page.Field("Bind Secret").Label);
        await page.SetFieldAsync("Bind Secret", "rotated-secret");
        Assert.Equal("Bind identity *", page.Field("Bind identity").Label);
    }

    [Fact]
    public async Task EditDialog_FooterShowsTestOnLeftAndRestoresDetailActionsAfterCancel()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenEditDialogAsync();

        var footer = page.Cut.Find(".sf-modal__footer");
        var secondaryActions = footer.Children.First();
        Assert.Contains("sf-modal__secondary-actions", secondaryActions.GetAttribute("class") ?? string.Empty);
        var editButtons = secondaryActions.QuerySelectorAll("button")
            .Select(button => button.TextContent.Trim())
            .ToArray();
        Assert.Equal(new[] { "Test" }, editButtons);
        Assert.DoesNotContain("Disable", footer.TextContent);
        Assert.DoesNotContain("Edit", footer.TextContent);
        Assert.DoesNotContain("Delete", footer.TextContent);

        await FindButton(page.Cut, "Cancel").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            var detailFooter = page.Cut.Find(".sf-modal__footer");
            Assert.Contains("Disable", detailFooter.TextContent);
            Assert.Contains("Edit", detailFooter.TextContent);
            Assert.Contains("Delete", detailFooter.TextContent);
            Assert.DoesNotContain("Test", detailFooter.TextContent);
        });
    }

    [Fact]
    public async Task EditDialog_SearchFilter_IsEditableShowsStoredValueAndMaxLength()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);

        await page.OpenEditDialogAsync();

        var filterField = page.Field("Search Filter");
        Assert.False(filterField.ReadOnly);
        Assert.Equal("(sAMAccountName={0})", filterField.GetState(x => x.Value));
        Assert.Equal(500, filterField.MaxLength);
        Assert.Contains("{0}", filterField.HelperText);
        Assert.Contains("sAMAccountName", filterField.HelperText);
        Assert.Contains("uid", filterField.HelperText);

        var filterInput = page.Cut.FindComponents<MudTextField<string>>()
            .Single(component => component.Instance.Label == "Search Filter")
            .Find("input");
        Assert.Equal("text", filterInput.GetAttribute("type"));
        Assert.Equal("500", filterInput.GetAttribute("maxlength"));
    }

    [Fact]
    public async Task EditDialog_SavesChangedSearchFilter()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenEditDialogAsync();

        await page.SetFieldAsync("Search Filter", "(uid={0})");
        await FindButton(page.Cut, "Save").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() => Assert.Contains("Realm updated.", page.Cut.Markup));
        var dialog = page.Cut.Find("[role='dialog'][aria-label^='Realm details']");
        Assert.Contains("Realm updated.", dialog.TextContent);
        Assert.Single(page.Cut.FindAll(".mud-alert"),
            alert => alert.TextContent.Contains("Realm updated.", StringComparison.Ordinal));
        var footer = page.Cut.Find(".sf-modal__footer");
        Assert.Contains("Disable", footer.TextContent);
        Assert.Contains("Edit", footer.TextContent);
        Assert.Contains("Delete", footer.TextContent);
        Assert.DoesNotContain("Test", footer.TextContent);

        await using var db = new SealForgeDbContext(page.DbOptions);
        var realm = await db.AuthRealms.AsNoTracking()
            .SingleAsync(candidate => candidate.Name == "Corporate EU");
        Assert.Equal("(uid={0})", realm.LdapFilter);

        var audit = Assert.Single(page.Audit.AuditRecords, record => record.EventType == "AuthRealmUpdated");
        Assert.Equal("(sAMAccountName={0})", audit.Metadata!["PreviousLdapFilter"]);
        Assert.Equal("(uid={0})", audit.Metadata["CurrentLdapFilter"]);

        var staleClose = page.Cut.FindComponents<MudIconButton>()
            .Single(button => button.Markup.Contains("aria-label=\"Close realm details\"", StringComparison.Ordinal))
            .Instance.OnClick;
        await page.Cut.InvokeAsync(() =>
            page.Cut.Find("button[aria-label='Close realm details']").ClickAsync(new MouseEventArgs()));
        Assert.DoesNotContain("Realm updated.", page.Cut.Markup);

        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(name: "Another LDAP");
        await page.ClickCreateAsync();
        page.Cut.WaitForAssertion(() => Assert.Contains("LDAP realm created successfully.", page.Cut.Markup));
        await page.Cut.InvokeAsync(() => staleClose.InvokeAsync(new MouseEventArgs()));
        Assert.Contains("LDAP realm created successfully.", page.Cut.Markup);
    }

    [Fact]
    public async Task DetailsDialog_KeepsLeftSideMfaProtectedEnableDisableAndNoEnabledSwitch()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true, freshMfa: false);
        await page.OpenDetailsDialogAsync();

        var dialog = page.Cut.Find(".sf-modal[role='dialog']");
        Assert.Empty(dialog.QuerySelectorAll(".mud-switch"));

        var footer = dialog.QuerySelector(".sf-modal__footer");
        Assert.NotNull(footer);
        var secondaryActions = footer!.Children.First();
        Assert.Contains("sf-modal__secondary-actions", secondaryActions.GetAttribute("class") ?? string.Empty);
        var disableButton = secondaryActions.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Disable");

        await disableButton.ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Disable Realm']")));
        await page.Cut.Find("[role='dialog'][aria-label='Disable Realm']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Disable")
            .ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        await using (var db = new SealForgeDbContext(page.DbOptions))
            Assert.True((await db.AuthRealms.SingleAsync(realm => realm.Name == "Corporate EU")).Enabled);

        await page.CancelMfaAsync();
        page.Cut.WaitForAssertion(() =>
            Assert.Contains("Disable", page.Cut.Find(".sf-modal[role='dialog']").TextContent));
    }

    [Fact]
    public async Task DetailsDialog_KeepsEnableMfaProtectedForDisabledRealm()
    {
        await using var page = await PageFixture.CreateAsync(
            seedLdapRealm: true,
            seedLdapRealmEnabled: false,
            freshMfa: false);
        await page.OpenDetailsDialogAsync();

        var dialog = page.Cut.Find(".sf-modal[role='dialog']");
        var secondaryActions = dialog.QuerySelector(".sf-modal__secondary-actions");
        Assert.NotNull(secondaryActions);
        var enableButton = secondaryActions!.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Enable");

        await enableButton.ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        await using (var db = new SealForgeDbContext(page.DbOptions))
            Assert.False((await db.AuthRealms.SingleAsync(realm => realm.Name == "Corporate EU")).Enabled);

        await page.CancelMfaAsync();
        page.Cut.WaitForAssertion(() =>
            Assert.Contains("Enable", page.Cut.Find(".sf-modal[role='dialog']").TextContent));
    }

    [Fact]
    public async Task DetailsDialog_Delete_RequiresSeparateConfirmationAndClosesDetailsOnSuccess()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenDetailsDialogAsync();

        await FindButton(page.Cut, "Delete").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Delete Realm']")));
        Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label^='Realm details']"));
        Assert.Equal(1, await page.CountLdapRealmsAsync());

        await page.Cut.Find("[role='dialog'][aria-label='Delete Realm']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Cancel")
            .ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Delete Realm']")));
        var details = page.Cut.Find("[role='dialog'][aria-label^='Realm details']");
        Assert.Contains("Delete", details.TextContent);

        await details.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Delete")
            .ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Delete Realm']")));
        await page.Cut.Find("[role='dialog'][aria-label='Delete Realm']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Delete")
            .ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Empty(page.Cut.FindAll("[role='dialog']"));
            Assert.Contains("Realm deleted.", page.Cut.Markup);
        });
        Assert.Equal(0, page.Cut.FindAll("tbody tr").Count(row =>
            row.TextContent.Contains("Corporate EU", StringComparison.Ordinal)));
        await using var db = new SealForgeDbContext(page.DbOptions);
        var archived = await db.AuthRealms.SingleAsync(realm => realm.Name == "Corporate EU");
        Assert.NotNull(archived.DeletedAt);
    }

    [Fact]
    public void LocalRealm_CannotBeDisabled()
    {
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);

        Assert.Throws<InvalidOperationException>(() => realm.SetEnabled(false));
        Assert.True(realm.Enabled);
    }

    [Fact]
    public async Task DetailsDialog_LocalRealm_ShowsTypeLocalAndNoFooterNote()
    {
        await using var page = await PageFixture.CreateAsync();

        // Open the Details dialog for the Local realm.
        var detailButtons = page.Cut.FindAll("button").Where(b => b.TextContent.Trim() == "Details").ToList();
        Assert.Single(detailButtons);
        await detailButtons[0].ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll(".sf-modal[role='dialog']")));

        var dialog = page.Cut.Find(".sf-modal[role='dialog']");
        var fields = dialog.QuerySelectorAll(".sf-detail-grid > div").Where(d =>
            d.QuerySelector("span") != null && d.QuerySelector("strong") != null).ToList();

        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Name"
            && f.QuerySelector("strong")!.TextContent.Trim() == "Local");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Type"
            && f.QuerySelector("strong")!.TextContent.Trim() == "Local");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Enabled"
            && f.QuerySelector("strong")!.TextContent.Trim() == "Yes");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Created At");

        // No "Built-in" or footer note text in the dialog.
        Assert.DoesNotContain("Built-in", dialog.TextContent);
        Assert.DoesNotContain("availability cannot be changed", dialog.TextContent);

        // Close the dialog.
        await FindButton(page.Cut, "Close").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Empty(page.Cut.FindAll(".sf-modal[role='dialog']")));
    }

    [Fact]
    public async Task DetailsDialog_LdapRealm_ShowsTypeLdapAndLdapFields()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);

        // Select the Details button for the seeded LDAP realm by finding its row.
        var ldapRow = page.Cut.FindAll("tbody tr").Single(row => row.TextContent.Contains("Corporate EU", StringComparison.Ordinal));
        var ldapDetailButton = ldapRow.QuerySelectorAll("button").Single(b => b.TextContent.Trim() == "Details");
        await ldapDetailButton.ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll(".sf-modal[role='dialog']")));

        var dialog = page.Cut.Find(".sf-modal[role='dialog']");
        var fields = dialog.QuerySelectorAll(".sf-detail-grid > div").Where(d =>
            d.QuerySelector("span") != null && d.QuerySelector("strong") != null).ToList();

        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Name"
            && f.QuerySelector("strong")!.TextContent.Trim() == "Corporate EU");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Type"
            && f.QuerySelector("strong")!.TextContent.Trim() == "LDAP");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Enabled"
            && f.QuerySelector("strong")!.TextContent.Trim() == "Yes");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "LDAP Server"
            && f.QuerySelector("strong")!.TextContent.Trim() == "ldap.corp.example");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "LDAP Port"
            && f.QuerySelector("strong")!.TextContent.Trim() == "636");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Base DN"
            && f.QuerySelector("strong")!.TextContent.Trim() == "DC=corp,DC=example");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Bind identity"
            && f.QuerySelector("strong")!.TextContent.Trim() == "CN=svc-sealforge,DC=corp,DC=example");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Search Filter"
            && f.QuerySelector("strong")!.TextContent.Trim() == "(sAMAccountName={0})");
        Assert.Contains(fields, f => f.QuerySelector("span")!.TextContent.Trim() == "Bind Secret"
            && f.QuerySelector("strong")!.TextContent.Trim() == "Configured (encrypted at rest)");

        // Footer should show action buttons, not a "Built-in" note.
        Assert.DoesNotContain("Built-in", dialog.TextContent);
        Assert.DoesNotContain("availability cannot be changed", dialog.TextContent);
        Assert.Contains("Edit", dialog.TextContent);
        Assert.Contains("Delete", dialog.TextContent);

        await FindButton(page.Cut, "Close").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Empty(page.Cut.FindAll(".sf-modal[role='dialog']")));
    }

    private static List<string> RowTexts(IRenderedComponent<LdapRealmsPage> cut) =>
        cut.FindAll("tbody tr").Select(row => row.TextContent).ToList();

    private static IElement FindButton(IRenderedComponent<LdapRealmsPage> cut, string text) =>
        cut.FindAll("button").Single(button => button.TextContent.Trim() == text);

    private static IElement FilterButton(IRenderedComponent<LdapRealmsPage> cut) =>
        cut.FindAll("button").Single(button =>
            button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal));

    private static async Task SelectFilterAsync(
        IRenderedComponent<LdapRealmsPage> cut,
        string label,
        string value)
    {
        var select = cut.FindComponents<MudSelect<string>>()
            .Single(component => component.Instance.Label == label);
        await cut.InvokeAsync(() => select.Instance.ValueChanged.InvokeAsync(value));
    }

    private sealed class PageFixture : IAsyncDisposable
    {
        private PageFixture()
        {
        }

        public BunitContext Context { get; private init; } = null!;
        public IRenderedComponent<MudPopoverProvider> Popover { get; private set; } = null!;
        public DbContextOptions<SealForgeDbContext> DbOptions { get; private init; } = null!;
        public GatedAdminAuthorizationService AdminAuth { get; private init; } = new();
        public GatedSessionGuard Guard { get; private init; } = new();
        public UiAuditService Audit { get; private init; } = new();
        public EnvelopeSecretProtector Protector { get; private init; } = null!;
        public UiLdapDirectoryService Directory { get; private init; } = null!;
        public UiLdapAuthenticator Authenticator { get; private init; } = null!;
        public Guid AdminId { get; private init; }
        public IRenderedComponent<LdapRealmsPage> Cut { get; private set; } = null!;
        public IElement CreateButton => FindButton(Cut, "Create");

        public static async Task<PageFixture> CreateAsync(
            bool freshMfa = true,
            bool seedDuplicate = false,
            bool seedLdapRealm = false,
            bool seedLdapRealmEnabled = true)
        {
            var protector = new EnvelopeSecretProtector();
            var services = new ServiceCollection();
            services.AddSingleton<ISecretProtector>(protector);
            // A dedicated EF internal provider gives this fixture its own model
            // cache, so a model built by another test without a protector cannot
            // mask the converter under test.
            var efServices = new ServiceCollection();
            efServices.AddEntityFrameworkInMemoryDatabase();
            var efProvider = efServices.BuildServiceProvider();
            services.AddDbContext<SealForgeDbContext>((serviceProvider, options) =>
                options.UseInternalServiceProvider(efProvider)
                    .UseApplicationServiceProvider(serviceProvider)
                    .UseInMemoryDatabase($"ldap-realms-ui-{Guid.NewGuid():N}"));
            var provider = services.BuildServiceProvider();
            var dbOptions = provider.GetRequiredService<DbContextOptions<SealForgeDbContext>>();
            using (var diContext = provider.GetRequiredService<SealForgeDbContext>())
            {
                Assert.NotNull(diContext.Model
                    .FindEntityType(typeof(AuthRealm))!
                    .FindProperty(nameof(AuthRealm.LdapBindSecret))!
                    .GetValueConverter());
            }

            var context = UiRenderTestHelpers.CreateContext();
            UiRenderTestHelpers.SetUser(context, isAdmin: true);
            context.Services.Add(ServiceDescriptor.Scoped<SealForgeDbContext>(
                _ => new SealForgeDbContext(dbOptions)));

            var fixture = new PageFixture
            {
                Context = context,
                DbOptions = dbOptions,
                Protector = protector,
                Audit = new UiAuditService(),
                AdminAuth = new GatedAdminAuthorizationService(),
                Guard = new GatedSessionGuard(),
                Directory = new UiLdapDirectoryService(),
                Authenticator = new UiLdapAuthenticator(),
                AdminId = Guid.NewGuid()
            };
            var adminAuth = fixture.AdminAuth;
            adminAuth.Current = freshMfa
                ? FreshAuthorization(fixture.AdminId)
                : StaleAuthorization(fixture.AdminId);
            fixture.Context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
            fixture.Context.Services.Add(ServiceDescriptor.Singleton<ISessionAuthorizationGuard>(fixture.Guard));
            fixture.Context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(fixture.Audit));
            fixture.Context.Services.Add(ServiceDescriptor.Singleton(protector));
            fixture.Context.Services.AddScoped<AdminAuthRealmService>();
            fixture.Context.Services.AddSingleton<ILdapDirectoryService>(fixture.Directory);
            fixture.Context.Services.AddSingleton<ILdapAuthenticator>(fixture.Authenticator);
            fixture.Context.Services.AddSingleton<ISessionActivityStore>(new StubSessionActivityStore());

            await using (var db = new SealForgeDbContext(dbOptions))
            {
                db.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
                if (seedDuplicate)
                    db.AuthRealms.Add(new AuthRealm("Existing Corporate EU", AuthRealmProviderType.Ldap));
                if (seedLdapRealm)
                {
                    var ldapRealm = new AuthRealm("Corporate EU", AuthRealmProviderType.Ldap);
                    ldapRealm.ConfigureLdap("ldap.corp.example", 636, "DC=corp,DC=example",
                        "CN=svc-sealforge,DC=corp,DC=example", "s3cr3t!", "(sAMAccountName={0})");
                    if (!seedLdapRealmEnabled)
                        ldapRealm.SetEnabled(false);
                    db.AuthRealms.Add(ldapRealm);
                }
                await db.SaveChangesAsync();
            }

            fixture.Cut = fixture.Context.Render<LdapRealmsPage>();
            fixture.Popover = fixture.Context.Render<MudPopoverProvider>();
            fixture.Cut.WaitForAssertion(() => Assert.Contains("Local", fixture.Cut.Markup));
            return fixture;
        }

        public static AdminActionAuthorization FreshAuthorization(Guid adminId) => new()
        {
            IsAdmin = true,
            IsMfaAuthenticated = true,
            IsMfaFresh = true,
            AdminUserId = adminId.ToString()
        };

        public static AdminActionAuthorization StaleAuthorization(Guid adminId) => new()
        {
            IsAdmin = true,
            IsMfaAuthenticated = true,
            IsMfaFresh = false,
            AdminUserId = adminId.ToString()
        };

        public async Task OpenCreateDialogAsync()
        {
            await FindButton(Cut, "Add").ClickAsync(new MouseEventArgs());
            Popover.WaitForAssertion(() =>
                Assert.Single(Popover.FindAll(".mud-menu-item"), item => item.TextContent.Trim() == "LDAP"));
            var item = Popover.FindAll(".mud-menu-item").Single(item => item.TextContent.Trim() == "LDAP");
            await item.ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() =>
                Assert.Single(Cut.FindAll("[role='dialog'][aria-label='Add Realm']")));
        }

        public async Task OpenDetailsDialogAsync()
        {
            var ldapRow = Cut.FindAll("tbody tr")
                .Single(row => row.TextContent.Contains("Corporate EU", StringComparison.Ordinal));
            await ldapRow.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Details")
                .ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() =>
                Assert.Single(Cut.FindAll(".sf-modal[role='dialog']")));
        }

        public async Task OpenEditDialogAsync()
        {
            await OpenDetailsDialogAsync();

            await FindButton(Cut, "Edit").ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() =>
                Assert.Single(Cut.FindAll("button"), button => button.TextContent.Trim() == "Save"));
        }

        public async Task FillValidFormAsync(
            string name = "Corporate EU",
            string server = "ldap.corp.example",
            string port = "389",
            string baseDn = "DC=corp,DC=example",
            string? bindDn = null,
            string? bindSecret = null,
            string filter = "(uid={0})")
        {
            await SetFieldAsync("Name", name);
            await SetFieldAsync("LDAP Server", server);
            await SetFieldAsync("Port", port);
            await SetFieldAsync("Base DN", baseDn);
            await SetFieldAsync("Bind identity", bindDn ?? string.Empty);
            await SetFieldAsync("Bind Secret", bindSecret ?? string.Empty);
            await SetFieldAsync("Search Filter", filter);
        }

        public async Task SetFieldAsync(string label, string value)
        {
            var field = Cut.FindComponents<MudTextField<string>>()
                .Single(component => LabelWithoutMarker(component.Instance.Label) == label);
            await Cut.InvokeAsync(() => field.Instance.ValueChanged.InvokeAsync(value));
        }

        public MudTextField<string> Field(string label) =>
            Cut.FindComponents<MudTextField<string>>()
                .Single(component => LabelWithoutMarker(component.Instance.Label) == label)
                .Instance;

        public Task ClickCreateAsync() =>
            FindButton(Cut, "Create").ClickAsync(new MouseEventArgs());

        public async Task CancelMfaAsync()
        {
            var modal = Cut.Find("[role='dialog'][aria-label='MFA verification']");
            await modal.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Cancel")
                .ClickAsync(new MouseEventArgs());
        }

        public async Task<int> CountLdapRealmsAsync()
        {
            await using var db = new SealForgeDbContext(DbOptions);
            return await db.AuthRealms.CountAsync(realm => realm.ProviderType == AuthRealmProviderType.Ldap);
        }

        public async ValueTask DisposeAsync()
        {
            AdminAuth.ReleaseAll();
            await Context.DisposeAsync();
        }

        public async Task ClickTestAsync()
        {
            var testBtn = Cut.FindAll("button")
                .Single(b => b.TextContent.Trim() == "Test");
            await testBtn.ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() =>
                Assert.Single(Cut.FindAll("[role='dialog'][aria-label='Test LDAP Authentication']")));
        }

        public async Task SetCredentialFieldAsync(string label, string value)
        {
            var field = Cut.FindComponents<MudTextField<string>>()
                .Single(c => LabelWithoutMarker(c.Instance.Label) == label);
            await Cut.InvokeAsync(() => field.Instance.ValueChanged.InvokeAsync(value));
        }

        private static string LabelWithoutMarker(string? label) =>
            label?.EndsWith(" *", StringComparison.Ordinal) == true
                ? label[..^2]
                : label ?? string.Empty;

        public async Task ClickTestCredentialAsync()
        {
            var dialog = Cut.Find("[role='dialog'][aria-label='Test LDAP Authentication']");
            var testBtn = dialog.QuerySelectorAll("button")
                .Single(b => b.TextContent.Trim() == "Test");
            await testBtn.ClickAsync(new MouseEventArgs());
        }

        public async Task CloseTestCredentialModalAsync()
        {
            var dialog = Cut.Find("[role='dialog'][aria-label='Test LDAP Authentication']");
            var closeBtn = dialog.QuerySelectorAll("button")
                .Single(b => b.TextContent.Trim() == "Close");
            await closeBtn.ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() =>
                Assert.Empty(Cut.FindAll("[role='dialog'][aria-label='Test LDAP Authentication']")));
        }

        public async Task CloseCreateDialogAsync()
        {
            var cancelBtn = FindButton(Cut, "Cancel");
            await cancelBtn.ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() =>
                Assert.Empty(Cut.FindAll("[role='dialog'][aria-label='Add Realm']")));
        }
    }

    private sealed class GatedAdminAuthorizationService : IAdminActionAuthorizationService
    {
        private int _callCount;

        public AdminActionAuthorization Current { get; set; } =
            PageFixture.FreshAuthorization(Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));

        public int CallCount => Volatile.Read(ref _callCount);

        public Task<AdminActionAuthorization> GetCurrentAsync()
        {
            Interlocked.Increment(ref _callCount);
            return Task.FromResult(Current);
        }

        public void ReleaseAll()
        {
        }
    }

    private sealed class GatedSessionGuard : ISessionAuthorizationGuard
    {
        private int _callCount;

        public SessionGuardResult Result { get; set; } = new(true, null);
        public int CallCount => Volatile.Read(ref _callCount);

        public Task<SessionGuardResult> AuthorizeAsync(
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _callCount);
            return Task.FromResult(Result);
        }

        public Task<SessionGuardResult> AuthorizeAsync(
            ClaimsPrincipal principal,
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => AuthorizeAsync(category, requireAdmin, requireMfaFresh, cancellationToken);
    }

    /// <summary>
    /// Encrypts to a recognizable envelope and refuses to decrypt anything that
    /// was not protected, so a plaintext-at-rest regression fails the read.
    /// </summary>
    private sealed class EnvelopeSecretProtector : ISecretProtector
    {
        private const string Prefix = "sf-enc:";

        public List<string> ProtectedValues { get; } = [];
        public List<string> UnprotectedValues { get; } = [];

        public string Protect(string plaintext)
        {
            ProtectedValues.Add(plaintext);
            return Prefix + Convert.ToBase64String(Encoding.UTF8.GetBytes(plaintext));
        }

        public string Unprotect(string protectedValue)
        {
            UnprotectedValues.Add(protectedValue);
            if (!protectedValue.StartsWith(Prefix, StringComparison.Ordinal))
                throw new InvalidOperationException("Plaintext value found at rest.");

            return Encoding.UTF8.GetString(Convert.FromBase64String(protectedValue[Prefix.Length..]));
        }
    }

    [Fact]
    public async Task TestButton_Click_ShowsCredentialModal()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync();

        await page.ClickTestAsync();

        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Test LDAP Authentication']")));
    }

    [Fact]
    public async Task TestButton_EmptyForm_ShowsValidationErrorsWithoutCredentialModal()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();

        await FindButton(page.Cut, "Test").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Contains("Realm name is required.", page.Cut.Markup);
            Assert.Contains("LDAP server is required.", page.Cut.Markup);
            Assert.Contains("Base DN is required.", page.Cut.Markup);
        });
        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Test LDAP Authentication']"));
        Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Add Realm']"));
    }

    [Fact]
    public async Task CredentialModal_ShowsAccountLockoutWarning()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync();
        await page.ClickTestAsync();

        page.Cut.WaitForAssertion(() =>
            Assert.Contains("Account lockout warning", page.Cut.Markup));
    }

    [Fact]
    public async Task Test_UsesUnsavedServiceBindValuesFromAddForm()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();

        await page.FillValidFormAsync(
            name: "probe-realm",
            server: "ldap.test.example",
            port: "636",
            baseDn: "OU=test,DC=example",
            bindDn: "CN=svc,DC=example",
            bindSecret: "b1ndS3cr3t",
            filter: "(sAMAccountName={0})");

        await page.ClickTestAsync();
        await page.SetCredentialFieldAsync("Username", "testuser");
        await page.SetCredentialFieldAsync("Password", "p@ssw0rd");
        await page.ClickTestCredentialAsync();

        Assert.Equal(1, page.Directory.ResolveCalls);
        Assert.Equal("testuser", page.Directory.ResolvedUsername);
        Assert.Equal(1, page.Authenticator.CallCount);
        var authenticatedRealm = Assert.IsType<AuthRealm>(page.Authenticator.Realm);
        var identity = Assert.IsType<UserIdentity>(page.Authenticator.Identity);
        Assert.Same(page.Directory.ResolvedRealm, authenticatedRealm);
        Assert.Equal("probe-realm", authenticatedRealm.Name);
        Assert.Equal("testuser", identity.Username);
        Assert.Equal("CN=resolved,DC=test,DC=example",
            identity.DistinguishedName);
        Assert.Equal("p@ssw0rd", page.Authenticator.Password);
        Assert.Equal("ldap.test.example", authenticatedRealm.LdapServer);
        Assert.Equal<int?>(636, authenticatedRealm.LdapPort);
        Assert.Equal("OU=test,DC=example", authenticatedRealm.LdapBaseDn);
        Assert.Equal("CN=svc,DC=example", authenticatedRealm.LdapBindIdentity);
        Assert.Equal("b1ndS3cr3t", authenticatedRealm.LdapBindSecret);
        Assert.Equal("(sAMAccountName={0})", authenticatedRealm.LdapFilter);
        Assert.Equal(string.Empty, page.Cut.FindComponents<MudTextField<string>>()
            .Single(c => c.Instance.Label == "Password *").Instance.GetState(x => x.Value));
        Assert.Equal(0, await page.CountLdapRealmsAsync());
        Assert.Empty(page.Audit.AuditRecords);
    }

    [Fact]
    public async Task Test_DirectBindMode_ShowsUnsavedDisclosure()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();

        await page.FillValidFormAsync(
            name: "direct-realm",
            bindDn: null,
            bindSecret: "   ");

        await page.ClickTestAsync();

        Assert.Contains("Search Filter was not used", page.Cut.Markup);
        Assert.Contains("DN/UPN", page.Cut.Markup);

        await page.SetCredentialFieldAsync("Username", "alice@corp.example");
        await page.SetCredentialFieldAsync("Password", "p@ssw0rd");
        await page.ClickTestCredentialAsync();

        Assert.Equal(0, page.Directory.ResolveCalls);
        Assert.Equal(1, page.Authenticator.CallCount);
        var identity = Assert.IsType<UserIdentity>(page.Authenticator.Identity);
        Assert.Equal("alice@corp.example", identity.DistinguishedName);
        Assert.Equal("alice@corp.example", identity.Username);
        Assert.Equal("p@ssw0rd", page.Authenticator.Password);
    }

    [Fact]
    public async Task CredentialModal_Close_ClearsPassword()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(name: "preserved-realm");
        await page.ClickTestAsync();

        await page.SetCredentialFieldAsync("Password", "s3cr3t");

        await page.CloseTestCredentialModalAsync();
        await page.ClickTestAsync();

        var passwordField = page.Cut.FindComponents<MudTextField<string>>()
            .Single(c => c.Instance.Label == "Password *");
        Assert.Equal(string.Empty, passwordField.Instance.GetState(x => x.Value));
        Assert.Equal("preserved-realm", page.Field("Name").GetState(x => x.Value));
    }

    [Fact]
    public async Task ParentDialog_Close_ClearsTestPassword()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync();
        await page.ClickTestAsync();

        await page.SetCredentialFieldAsync("Password", "s3cr3t");

        await page.CloseCreateDialogAsync();

        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Add Realm']"));
        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Test LDAP Authentication']"));

        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync();
        await page.ClickTestAsync();
        var passwordField = page.Cut.FindComponents<MudTextField<string>>()
            .Single(c => c.Instance.Label == "Password *");
        Assert.Equal(string.Empty, passwordField.Instance.GetState(x => x.Value));
    }

    [Fact]
    public async Task Test_RetryAllowedAndPasswordClearedAfterEachAttempt()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(
            name: "retry-realm",
            bindDn: "CN=svc,DC=example",
            bindSecret: "b1ndS3cr3t");
        page.Authenticator.Result = LdapAuthenticationResult.Failure("Invalid credentials.");

        await page.ClickTestAsync();
        await page.SetCredentialFieldAsync("Username", "testuser");
        await page.SetCredentialFieldAsync("Password", "first-password");
        await page.ClickTestCredentialAsync();

        var passwordField = page.Cut.FindComponents<MudTextField<string>>()
            .Single(c => c.Instance.Label == "Password *");
        Assert.Equal(string.Empty, passwordField.Instance.GetState(x => x.Value));
        Assert.Equal(1, page.Authenticator.CallCount);

        page.Authenticator.Result = LdapAuthenticationResult.Success();
        await page.SetCredentialFieldAsync("Password", "second-password");
        await page.ClickTestCredentialAsync();

        Assert.Equal(2, page.Authenticator.CallCount);
        Assert.Equal("second-password", page.Authenticator.Password);
        Assert.Equal(string.Empty, passwordField.Instance.GetState(x => x.Value));
    }

    [Fact]
    public async Task Test_ExceptionClearsPassword()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();
        await page.FillValidFormAsync(
            name: "exception-realm",
            bindDn: "CN=svc,DC=example",
            bindSecret: "b1ndS3cr3t");
        await page.ClickTestAsync();
        await page.SetCredentialFieldAsync("Username", "testuser");
        await page.SetCredentialFieldAsync("Password", "secret");
        page.Authenticator.ExceptionToThrow = new InvalidOperationException("Test failure.");

        await page.ClickTestCredentialAsync();

        var passwordField = page.Cut.FindComponents<MudTextField<string>>()
            .Single(c => c.Instance.Label == "Password *");
        Assert.Equal(string.Empty, passwordField.Instance.GetState(x => x.Value));
        Assert.Contains("LDAP authentication test failed", page.Cut.Markup);
    }

    [Fact]
    public async Task Test_Credentials_AreNotPersistedOrAudited()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenCreateDialogAsync();

        await page.FillValidFormAsync(
            name: "audit-test-realm",
            server: "ldap.test.example",
            port: "636",
            baseDn: "DC=test,DC=example",
            bindDn: "CN=svc,DC=example",
            bindSecret: "b1ndS3cr3t",
            filter: "(sAMAccountName={0})");

        await page.ClickTestAsync();
        await page.SetCredentialFieldAsync("Username", "audit-user");
        await page.SetCredentialFieldAsync("Password", "audit-p@ss");
        await page.ClickTestCredentialAsync();

        page.Cut.WaitForAssertion(() =>
            Assert.Empty(page.Audit.AuditRecords));

        Assert.Equal("audit-p@ss", page.Authenticator.Password);
        Assert.Equal(0, await page.CountLdapRealmsAsync());
        var protector = page.Protector;
        Assert.Empty(protector.ProtectedValues);
    }

    [Fact]
    public async Task EditTest_UsesUnsavedValuesAndReusesStoredSecretOnlyForUnchangedBind()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenEditDialogAsync();
        var protectedValueCount = page.Protector.ProtectedValues.Count;
        await page.SetFieldAsync("LDAP Server", "ldap.changed.example");
        await page.SetFieldAsync("Bind identity", "CN=svc-new,DC=corp,DC=example");

        await FindButton(page.Cut, "Test").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll(
                ".sf-modal-overlay--top [role='dialog'][aria-label='Test LDAP Authentication']")));
        await page.SetCredentialFieldAsync("Username", "edit-user");
        await page.SetCredentialFieldAsync("Password", "edit-password");
        await page.ClickTestCredentialAsync();
        Assert.Contains("new Bind Secret", page.Cut.Markup);
        Assert.Equal(0, page.Directory.ResolveCalls);
        Assert.Equal(0, page.Authenticator.CallCount);

        await page.CloseTestCredentialModalAsync();
        await page.SetFieldAsync("LDAP Server", "ldap.corp.example");
        await page.SetFieldAsync("Bind identity", "CN=svc-sealforge,DC=corp,DC=example");
        await FindButton(page.Cut, "Test").ClickAsync(new MouseEventArgs());
        await page.SetCredentialFieldAsync("Username", "edit-user");
        await page.SetCredentialFieldAsync("Password", "edit-password");
        await page.ClickTestCredentialAsync();

        var realm = Assert.IsType<AuthRealm>(page.Authenticator.Realm);
        Assert.Equal("ldap.corp.example", realm.LdapServer);
        Assert.Equal("CN=svc-sealforge,DC=corp,DC=example", realm.LdapBindIdentity);
        Assert.Equal("s3cr3t!", realm.LdapBindSecret);
        Assert.Empty(page.Audit.AuditRecords);
        Assert.Equal(protectedValueCount, page.Protector.ProtectedValues.Count);
        Assert.Equal(string.Empty, page.Cut.FindComponents<MudTextField<string>>()
            .Single(component => component.Instance.Label == "Password *").Instance.GetState(x => x.Value));
    }

    [Theory]
    [InlineData("LDAP Server", "ldap.changed.example")]
    [InlineData("Port", "637")]
    [InlineData("Bind identity", "CN=svc-new,DC=corp,DC=example")]
    public async Task EditTest_ChangedBindFieldRequiresNewSecret(string field, string value)
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenEditDialogAsync();
        await page.SetFieldAsync(field, value);
        await FindButton(page.Cut, "Test").ClickAsync(new MouseEventArgs());
        await page.SetCredentialFieldAsync("Username", "edit-user");
        await page.SetCredentialFieldAsync("Password", "edit-password");
        await page.ClickTestCredentialAsync();

        Assert.Contains("new Bind Secret", page.Cut.Markup);
        Assert.Equal(0, page.Directory.ResolveCalls);
        Assert.Equal(0, page.Authenticator.CallCount);
    }

    [Fact]
    public async Task EditTest_WhitespaceAroundUnchangedBindReusesStoredSecret()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenEditDialogAsync();
        await page.SetFieldAsync("LDAP Server", " ldap.corp.example ");
        await page.SetFieldAsync("Bind identity", " CN=svc-sealforge,DC=corp,DC=example ");
        await FindButton(page.Cut, "Test").ClickAsync(new MouseEventArgs());
        await page.SetCredentialFieldAsync("Username", "edit-user");
        await page.SetCredentialFieldAsync("Password", "edit-password");
        await page.ClickTestCredentialAsync();

        var realm = Assert.IsType<AuthRealm>(page.Authenticator.Realm);
        Assert.Equal("ldap.corp.example", realm.LdapServer);
        Assert.Equal("CN=svc-sealforge,DC=corp,DC=example", realm.LdapBindIdentity);
        Assert.Equal("s3cr3t!", realm.LdapBindSecret);
        Assert.Equal(1, page.Authenticator.CallCount);
    }

    [Fact]
    public async Task EditTest_SecretWithoutBindIdentityRejectedBeforeLdapCalls()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenEditDialogAsync();
        await page.SetFieldAsync("Bind identity", string.Empty);
        await page.SetFieldAsync("Bind Secret", "orphan-secret");
        await FindButton(page.Cut, "Test").ClickAsync(new MouseEventArgs());
        await page.SetCredentialFieldAsync("Username", "edit-user");
        await page.SetCredentialFieldAsync("Password", "edit-password");
        await page.ClickTestCredentialAsync();

        Assert.Contains("Bind identity and Bind Secret must both be configured", page.Cut.Markup);
        Assert.Equal(0, page.Directory.ResolveCalls);
        Assert.Equal(0, page.Authenticator.CallCount);
    }

    [Fact]
    public async Task EditTest_DisabledRealmDoesNotCallLdap()
    {
        await using var page = await PageFixture.CreateAsync(
            seedLdapRealm: true,
            seedLdapRealmEnabled: false);
        await page.OpenEditDialogAsync();
        await FindButton(page.Cut, "Test").ClickAsync(new MouseEventArgs());
        await page.SetCredentialFieldAsync("Username", "edit-user");
        await page.SetCredentialFieldAsync("Password", "edit-password");
        await page.ClickTestCredentialAsync();

        Assert.Equal(0, page.Directory.ResolveCalls);
        Assert.Equal(0, page.Authenticator.CallCount);
    }

    [Fact]
    public async Task EditTest_DirectBindUsesUnsavedValuesAndDisclosesUnusedFilter()
    {
        await using var page = await PageFixture.CreateAsync(seedLdapRealm: true);
        await page.OpenEditDialogAsync();
        await page.SetFieldAsync("LDAP Server", "ldap.edit.example");
        await page.SetFieldAsync("Bind identity", string.Empty);
        await page.SetFieldAsync("Search Filter", "(uid={0})");
        await FindButton(page.Cut, "Test").ClickAsync(new MouseEventArgs());

        Assert.Contains("Search Filter was not used", page.Cut.Markup);
        await page.SetCredentialFieldAsync("Username", "alice@corp.example");
        await page.SetCredentialFieldAsync("Password", "direct-password");
        await page.ClickTestCredentialAsync();

        var realm = Assert.IsType<AuthRealm>(page.Authenticator.Realm);
        var identity = Assert.IsType<UserIdentity>(page.Authenticator.Identity);
        Assert.Equal("ldap.edit.example", realm.LdapServer);
        Assert.Equal("(uid={0})", realm.LdapFilter);
        Assert.Null(realm.LdapBindIdentity);
        Assert.Equal("alice@corp.example", identity.DistinguishedName);
        Assert.Equal("direct-password", page.Authenticator.Password);
        Assert.Equal(string.Empty, page.Field("Password").GetState(x => x.Value));
        Assert.Empty(page.Audit.AuditRecords);
    }

    private sealed class UiLdapDirectoryService : ILdapDirectoryService
    {
        public int ResolveCalls { get; private set; }
        public AuthRealm? ResolvedRealm { get; private set; }
        public string? ResolvedUsername { get; private set; }

        public Task<LdapConnectionTestResult> TestConnectionAsync(
            AuthRealm realm,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new LdapConnectionTestResult(false, null));

        public Task<LdapDirectoryResult> ResolveDistinguishedNameAsync(
            AuthRealm realm,
            string username,
            CancellationToken cancellationToken = default)
        {
            ResolveCalls++;
            ResolvedRealm = realm;
            ResolvedUsername = username;
            return Task.FromResult(new LdapDirectoryResult(
                true, null, "CN=resolved,DC=test,DC=example"));
        }

        public Task<LdapDirectoryListResult> ListAccountsAsync(
            AuthRealm realm,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new LdapDirectoryListResult(
                false, "Bulk directory listing is not used by this test.", []));
    }

    private sealed class UiLdapAuthenticator : ILdapAuthenticator
    {
        public int CallCount { get; private set; }
        public AuthRealm? Realm { get; private set; }
        public UserIdentity? Identity { get; private set; }
        public string? Password { get; private set; }
        public LdapAuthenticationResult Result { get; set; } = LdapAuthenticationResult.Success();
        public Exception? ExceptionToThrow { get; set; }

        public Task<LdapAuthenticationResult> AuthenticateAsync(
            AuthRealm realm,
            UserIdentity identity,
            string password,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            Realm = realm;
            Identity = identity;
            Password = password;
            if (ExceptionToThrow is not null)
                throw ExceptionToThrow;

            return Task.FromResult(Result);
        }
    }
}

/// <summary>
/// Service-level checks for the LDAP realm create contract: authorization,
/// field validation, reserved/duplicate names and audit-free failure paths.
/// </summary>
public sealed class AdminAuthRealmServiceTests
{
    [Fact]
    public async Task CreateAsync_RequiresFreshMfaAdmin()
    {
        await using var fixture = await ServiceFixture.CreateAsync(
            new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = false,
                AdminUserId = Guid.NewGuid().ToString()
            });

        var result = await fixture.Service.CreateLdapRealmAsync(ServiceFixture.ValidRequest());

        Assert.False(result.Succeeded);
        Assert.Contains("fresh MFA", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, await fixture.CountLdapRealmsAsync());
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task CreateAsync_CollectsRequiredFieldErrors()
    {
        await using var fixture = await ServiceFixture.CreateAsync();

        var result = await fixture.Service.CreateLdapRealmAsync(new CreateLdapRealmRequest(
            Name: " ",
            LdapServer: "",
            Port: "",
            BaseDn: "",
            BindIdentity: null,
            BindSecret: null,
            SearchFilter: null));

        Assert.False(result.Succeeded);
        Assert.Equal("Realm name is required.", result.FieldErrors["Name"]);
        Assert.Equal("LDAP server is required.", result.FieldErrors["LdapServer"]);
        Assert.Equal("Port must be between 1 and 65535.", result.FieldErrors["Port"]);
        Assert.Equal("Base DN is required.", result.FieldErrors["BaseDn"]);
        Assert.Equal(0, await fixture.CountLdapRealmsAsync());
    }

    [Fact]
    public async Task CreateAsync_RejectsDuplicateName()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        await fixture.SeedLdapRealmAsync("CORP-EU");

        var duplicate = await fixture.Service.CreateLdapRealmAsync(
            ServiceFixture.ValidRequest() with { Name = "corp-eu " });
        Assert.False(duplicate.Succeeded);
        Assert.Equal("A realm with this name already exists.", duplicate.FieldErrors["Name"]);
        Assert.Equal(1, await fixture.CountLdapRealmsAsync());
    }

    [Fact]
    public async Task CreateAsync_GuardDeniedReturnsGuardReasonAndWritesNothing()
    {
        var adminId = Guid.NewGuid();
        await using var fixture = await ServiceFixture.CreateAsync(
            new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = true,
                AdminUserId = adminId.ToString()
            },
            new SessionGuardResult(false, "Session was revoked — sign in again."));

        var result = await fixture.Service.CreateLdapRealmAsync(ServiceFixture.ValidRequest());

        Assert.False(result.Succeeded);
        Assert.Equal("Session was revoked — sign in again.", result.Error);
        Assert.Empty(result.FieldErrors);
        Assert.Equal(1, fixture.Guard.CallCount);
        Assert.Equal("AuthRealmManagement", fixture.Guard.LastCategory);
        Assert.True(fixture.Guard.LastRequireAdmin);
        Assert.True(fixture.Guard.LastRequireMfaFresh);
        Assert.Equal(0, fixture.AdminAuth.CallCount);
        Assert.Equal(0, await fixture.CountLdapRealmsAsync());
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task CreateAsync_RejectsBindSecretOverUtf8ByteLimit()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var secret = new string('ş', 601);
        Assert.Equal(1202, Encoding.UTF8.GetByteCount(secret));

        var result = await fixture.Service.CreateLdapRealmAsync(ServiceFixture.ValidRequest() with
        {
            BindIdentity = "CN=svc-sealforge,DC=corp,DC=example",
            BindSecret = secret
        });

        Assert.False(result.Succeeded);
        Assert.Contains("bytes", result.FieldErrors["BindSecret"], StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, await fixture.CountLdapRealmsAsync());
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task CreateAsync_RejectsSearchFilterWithoutPlaceholder()
    {
        await using var fixture = await ServiceFixture.CreateAsync();

        var result = await fixture.Service.CreateLdapRealmAsync(ServiceFixture.ValidRequest() with
        {
            SearchFilter = "(uid=user)"
        });

        Assert.False(result.Succeeded);
        Assert.Contains("{0}", result.FieldErrors["SearchFilter"]);
        Assert.Equal(0, await fixture.CountLdapRealmsAsync());
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task CreateAsync_RejectsSearchFilterOver500Characters()
    {
        await using var fixture = await ServiceFixture.CreateAsync();

        var result = await fixture.Service.CreateLdapRealmAsync(ServiceFixture.ValidRequest() with
        {
            SearchFilter = "(uid={0})" + new string('x', 492)
        });

        Assert.False(result.Succeeded);
        Assert.Contains("500", result.FieldErrors["SearchFilter"]);
        Assert.Equal(0, await fixture.CountLdapRealmsAsync());
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task UpdateAsync_RejectsInvalidSearchFilter()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var realmId = await fixture.SeedConfiguredLdapRealmAsync();

        var missingPlaceholder = await fixture.Service.UpdateLdapRealmAsync(
            realmId,
            ServiceFixture.ValidEditRequest("(uid=user)"));
        Assert.False(missingPlaceholder.Succeeded);
        Assert.Contains("{0}", missingPlaceholder.FieldErrors["SearchFilter"]);

        var tooLong = await fixture.Service.UpdateLdapRealmAsync(
            realmId,
            ServiceFixture.ValidEditRequest("(uid={0})" + new string('x', 492)));
        Assert.False(tooLong.Succeeded);
        Assert.Contains("500", tooLong.FieldErrors["SearchFilter"]);

        Assert.Empty(fixture.Audit.AuditRecords);
        await using var db = new SealForgeDbContext(fixture.DbOptions);
        var realm = await db.AuthRealms.AsNoTracking().SingleAsync(candidate => candidate.Id == realmId);
        Assert.Equal("(sAMAccountName={0})", realm.LdapFilter);
    }

    [Fact]
    public async Task UpdateAsync_PersistsSearchFilterAndAudits()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var realmId = await fixture.SeedConfiguredLdapRealmAsync();

        var result = await fixture.Service.UpdateLdapRealmAsync(
            realmId,
            ServiceFixture.ValidEditRequest("  (uid={0})  "));

        Assert.True(result.Succeeded, result.Error);
        await using var db = new SealForgeDbContext(fixture.DbOptions);
        var realm = await db.AuthRealms.AsNoTracking().SingleAsync(candidate => candidate.Id == realmId);
        Assert.Equal("(uid={0})", realm.LdapFilter);

        var audit = Assert.Single(fixture.Audit.AuditRecords, record => record.EventType == "AuthRealmUpdated");
        Assert.Equal("(sAMAccountName={0})", audit.Metadata!["PreviousLdapFilter"]);
        Assert.Equal("(uid={0})", audit.Metadata["CurrentLdapFilter"]);
    }

    [Fact]
    public async Task UpdateAsync_BlankSearchFilterResetsToDefault()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var realmId = await fixture.SeedConfiguredLdapRealmAsync();

        var result = await fixture.Service.UpdateLdapRealmAsync(
            realmId,
            ServiceFixture.ValidEditRequest("   "));

        Assert.True(result.Succeeded, result.Error);
        await using var db = new SealForgeDbContext(fixture.DbOptions);
        var realm = await db.AuthRealms.AsNoTracking().SingleAsync(candidate => candidate.Id == realmId);
        Assert.Equal(AuthRealm.DefaultLdapFilter, realm.LdapFilter);

        var audit = Assert.Single(fixture.Audit.AuditRecords, record => record.EventType == "AuthRealmUpdated");
        Assert.Equal("(sAMAccountName={0})", audit.Metadata!["PreviousLdapFilter"]);
        Assert.Equal(AuthRealm.DefaultLdapFilter, audit.Metadata["CurrentLdapFilter"]);
    }

    [Fact]
    public async Task TestAuthenticationAsync_BoundRealmResolvesBeforeBindingUser()
    {
        using var cancellation = new CancellationTokenSource();
        await using var fixture = await ServiceFixture.CreateAsync(
            new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = false,
                AdminUserId = Guid.NewGuid().ToString()
            },
            directoryResult: new LdapDirectoryResult(
                true, null, "CN=Alice,DC=corp,DC=example"));
        var realm = fixture.CreateUnsavedLdapRealm(withServiceBind: true);
        const string password = "  Pa55 word  ";

        var result = await fixture.Service.TestAuthenticationAsync(
            realm,
            " alice ",
            password,
            cancellation.Token);

        Assert.True(result.Succeeded, result.Message);
        Assert.True(result.SearchFilterUsed);
        Assert.Equal(new[] { "resolve", "authenticate" }, fixture.LdapCalls);
        Assert.Equal("alice", fixture.Directory.LastUsername);
        Assert.Equal("CN=Alice,DC=corp,DC=example", fixture.Authenticator.LastIdentity!.DistinguishedName);
        Assert.Equal("alice", fixture.Authenticator.LastIdentity.Username);
        Assert.Null(fixture.Authenticator.LastIdentity.PasswordHash);
        Assert.Equal(password, fixture.Authenticator.LastPassword);
        Assert.Equal(cancellation.Token, fixture.Directory.LastCancellationToken);
        Assert.Equal(cancellation.Token, fixture.Authenticator.LastCancellationToken);
        Assert.False(fixture.Guard.LastRequireMfaFresh);
        Assert.Empty(fixture.Audit.AuditRecords);
        await using var db = new SealForgeDbContext(fixture.DbOptions);
        Assert.Empty(db.UserIdentities);
        Assert.DoesNotContain(password, result.Message);
    }

    [Fact]
    public async Task TestAuthenticationAsync_BoundLookupFailureSkipsUserBind()
    {
        await using var fixture = await ServiceFixture.CreateAsync(
            directoryResult: new LdapDirectoryResult(false, "Directory lookup failed.", null));
        var realm = fixture.CreateUnsavedLdapRealm(withServiceBind: true);

        var result = await fixture.Service.TestAuthenticationAsync(realm, "alice", "secret");

        Assert.False(result.Succeeded);
        Assert.Contains("Directory lookup failed.", result.Message);
        Assert.True(result.SearchFilterUsed);
        Assert.Equal(new[] { "resolve" }, fixture.LdapCalls);
        Assert.Equal(0, fixture.Authenticator.CallCount);
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task TestAuthenticationAsync_BoundEmptyDistinguishedNameSkipsUserBind()
    {
        await using var fixture = await ServiceFixture.CreateAsync(
            directoryResult: new LdapDirectoryResult(true, null, " "));
        var realm = fixture.CreateUnsavedLdapRealm(withServiceBind: true);

        var result = await fixture.Service.TestAuthenticationAsync(realm, "alice", "secret");

        Assert.False(result.Succeeded);
        Assert.Contains("distinguished name", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(new[] { "resolve" }, fixture.LdapCalls);
        Assert.Equal(0, fixture.Authenticator.CallCount);
    }

    [Fact]
    public async Task TestAuthenticationAsync_DirectBindSkipsLookupAndReportsFilterUnused()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var realm = fixture.CreateUnsavedLdapRealm();

        var result = await fixture.Service.TestAuthenticationAsync(
            realm,
            "  CN=Alice,OU=Users,DC=corp,DC=example  ",
            "secret");

        Assert.True(result.Succeeded, result.Message);
        Assert.False(result.SearchFilterUsed);
        Assert.Equal(0, fixture.Directory.CallCount);
        Assert.Equal(new[] { "authenticate" }, fixture.LdapCalls);
        Assert.Equal(
            "CN=Alice,OU=Users,DC=corp,DC=example",
            fixture.Authenticator.LastIdentity!.DistinguishedName);
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task TestAuthenticationAsync_DirectBindDoesNotValidateUnusedFilter()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var realm = fixture.CreateUnsavedLdapRealm(searchFilter: "(uid=alice)");

        var result = await fixture.Service.TestAuthenticationAsync(
            realm,
            "CN=Alice,DC=corp,DC=example",
            "secret");

        Assert.True(result.Succeeded, result.Message);
        Assert.False(result.SearchFilterUsed);
        Assert.Equal(0, fixture.Directory.CallCount);
        Assert.Equal(1, fixture.Authenticator.CallCount);
    }

    [Fact]
    public async Task TestAuthenticationAsync_BoundRealmRejectsFilterWithoutPlaceholder()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var realm = fixture.CreateUnsavedLdapRealm(
            withServiceBind: true,
            searchFilter: "(uid=alice)");

        var result = await fixture.Service.TestAuthenticationAsync(realm, "alice", "secret");

        Assert.False(result.Succeeded);
        Assert.Contains("{0}", result.Message);
        Assert.True(result.SearchFilterUsed);
        Assert.Empty(fixture.LdapCalls);
    }

    [Fact]
    public async Task TestAuthenticationAsync_BoundRealmRejectsFilterOver500Characters()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var realm = fixture.CreateUnsavedLdapRealm(
            withServiceBind: true,
            searchFilter: "(uid={0})" + new string('x', 492));

        var result = await fixture.Service.TestAuthenticationAsync(realm, "alice", "secret");

        Assert.False(result.Succeeded);
        Assert.Contains("500", result.Message);
        Assert.True(result.SearchFilterUsed);
        Assert.Empty(fixture.LdapCalls);
    }

    [Fact]
    public async Task TestAuthenticationAsync_RejectsEmptyCredentialsBeforeLdapCalls()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var realm = fixture.CreateUnsavedLdapRealm(withServiceBind: true);

        var emptyUsername = await fixture.Service.TestAuthenticationAsync(realm, "   ", "secret");
        var emptyPassword = await fixture.Service.TestAuthenticationAsync(realm, "alice", string.Empty);

        Assert.False(emptyUsername.Succeeded);
        Assert.Contains("Username", emptyUsername.Message);
        Assert.False(emptyPassword.Succeeded);
        Assert.Contains("Password", emptyPassword.Message);
        Assert.Equal(0, fixture.Directory.CallCount);
        Assert.Equal(0, fixture.Authenticator.CallCount);
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task TestAuthenticationAsync_RejectsDisabledAndLocalRealmsBeforeLdapCalls()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var disabledRealm = fixture.CreateUnsavedLdapRealm(
            withServiceBind: true,
            enabled: false);
        await using var db = new SealForgeDbContext(fixture.DbOptions);
        var localRealm = await db.AuthRealms
            .Where(r => r.ProviderType == AuthRealmProviderType.Local)
            .SingleOrDefaultAsync();

        var disabled = await fixture.Service.TestAuthenticationAsync(
            disabledRealm, "alice", "secret");
        var local = await fixture.Service.TestAuthenticationAsync(localRealm!, "admin", "secret");

        Assert.False(disabled.Succeeded);
        Assert.Contains("disabled", disabled.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(local.Succeeded);
        Assert.Contains("local", local.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(fixture.LdapCalls);
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task TestAuthenticationAsync_RequiresMfaAuthenticatedAdmin()
    {
        await using var fixture = await ServiceFixture.CreateAsync(
            new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = false,
                IsMfaFresh = false,
                AdminUserId = Guid.NewGuid().ToString()
            });
        var realm = fixture.CreateUnsavedLdapRealm(withServiceBind: true);

        var result = await fixture.Service.TestAuthenticationAsync(realm, "alice", "secret");

        Assert.False(result.Succeeded);
        Assert.Contains("MFA", result.Message);
        Assert.False(result.SearchFilterUsed);
        Assert.Empty(fixture.LdapCalls);
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task TestAuthenticationAsync_GuardDenialSkipsLdapCalls()
    {
        await using var fixture = await ServiceFixture.CreateAsync(
            guardResult: new SessionGuardResult(false, "Session was revoked — sign in again."));
        var realm = fixture.CreateUnsavedLdapRealm(withServiceBind: true);

        var result = await fixture.Service.TestAuthenticationAsync(realm, "alice", "secret");

        Assert.False(result.Succeeded);
        Assert.Equal("Session was revoked — sign in again.", result.Message);
        Assert.False(result.SearchFilterUsed);
        Assert.False(fixture.Guard.LastRequireMfaFresh);
        Assert.Equal(0, fixture.AdminAuth.CallCount);
        Assert.Empty(fixture.LdapCalls);
    }

    [Fact]
    public async Task TestAuthenticationAsync_FailureDoesNotLeakPasswordOrAudit()
    {
        const string password = "Sup3r-Secret-Passw0rd";
        await using var fixture = await ServiceFixture.CreateAsync(
            authenticationResult: LdapAuthenticationResult.Failure("Invalid username or password"));
        var realm = fixture.CreateUnsavedLdapRealm();

        var result = await fixture.Service.TestAuthenticationAsync(
            realm,
            "CN=Alice,DC=corp,DC=example",
            password);

        Assert.False(result.Succeeded);
        Assert.Equal("Invalid username or password", result.Message);
        Assert.DoesNotContain(password, result.Message);
        Assert.Empty(fixture.Audit.AuditRecords);
        await using var db = new SealForgeDbContext(fixture.DbOptions);
        Assert.Empty(db.UserIdentities);
    }

    [Fact]
    public async Task TestAuthenticationAsync_UsesUnsavedRealmWithoutDatabaseRow()
    {
        await using var fixture = await ServiceFixture.CreateAsync();
        var realm = fixture.CreateUnsavedLdapRealm(withServiceBind: true);

        var ldapRealmCount = await fixture.CountLdapRealmsAsync();

        var result = await fixture.Service.TestAuthenticationAsync(realm, "alice", "secret");

        Assert.True(result.Succeeded, result.Message);
        Assert.True(result.SearchFilterUsed);
        Assert.Equal(new[] { "resolve", "authenticate" }, fixture.LdapCalls);
        Assert.Equal(ldapRealmCount, await fixture.CountLdapRealmsAsync());
    }

    [Fact]
    public async Task TestAuthenticationAsync_RejectsPartialBindConfiguration()
    {
        await using var fixture = await ServiceFixture.CreateAsync();

        var realmWithDnOnly = new AuthRealm("Partial Bind Identity", AuthRealmProviderType.Ldap);
        realmWithDnOnly.ConfigureLdap(
            "ldap.corp.example",
            636,
            "DC=corp,DC=example",
            "CN=svc,DC=corp,DC=example",
            null,
            "(sAMAccountName={0})");

        var realmWithSecretOnly = new AuthRealm("Partial Bind Secret", AuthRealmProviderType.Ldap);
        realmWithSecretOnly.ConfigureLdap(
            "ldap.corp.example",
            636,
            "DC=corp,DC=example",
            null,
            "s3cr3t!",
            "(sAMAccountName={0})");

        var dnOnlyResult = await fixture.Service.TestAuthenticationAsync(
            realmWithDnOnly, "alice", "secret");
        var secretOnlyResult = await fixture.Service.TestAuthenticationAsync(
            realmWithSecretOnly, "alice", "secret");

        Assert.False(dnOnlyResult.Succeeded);
        Assert.Contains("Bind identity and Bind Secret must both be configured", dnOnlyResult.Message);
        Assert.False(secretOnlyResult.Succeeded);
        Assert.Contains("Bind identity and Bind Secret must both be configured", secretOnlyResult.Message);
        Assert.Empty(fixture.LdapCalls);
    }

    [Fact]
    public async Task CreateAsync_MapsUniqueViolationToDuplicateName()
    {
        await using var fixture = await ServiceFixture.CreateAsync(dbFactory: options =>
            new FailingSaveDbContext(options, new DbUpdateException(
                "duplicate key",
                new PostgresException(
                    "duplicate key value violates unique constraint",
                    "ERROR",
                    "ERROR",
                    "23505",
                    constraintName: "IX_auth_realms_Name"))));

        var result = await fixture.Service.CreateLdapRealmAsync(ServiceFixture.ValidRequest());

        Assert.False(result.Succeeded);
        Assert.Equal("A realm with this name already exists.", result.FieldErrors["Name"]);
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task CreateAsync_MapsOtherUpdateFailureToGenericSaveError()
    {
        await using var fixture = await ServiceFixture.CreateAsync(dbFactory: options =>
            new FailingSaveDbContext(options, new DbUpdateException(
                "write failed",
                new InvalidOperationException("disk full"))));

        var result = await fixture.Service.CreateLdapRealmAsync(ServiceFixture.ValidRequest());

        Assert.False(result.Succeeded);
        Assert.Contains("could not be saved", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("already exists", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(result.FieldErrors);
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    [Fact]
    public async Task CreateAsync_MapsSerializationFailureToRetryableConflict()
    {
        await using var fixture = await ServiceFixture.CreateAsync(dbFactory: options =>
            new FailingSaveDbContext(options, new DbUpdateException(
                "could not serialize access",
                new PostgresException("could not serialize access due to concurrent update", "ERROR", "ERROR", "40001"))));

        var result = await fixture.Service.CreateLdapRealmAsync(ServiceFixture.ValidRequest());

        Assert.False(result.Succeeded);
        Assert.Contains("try again", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("already exists", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(fixture.Audit.AuditRecords);
    }

    private sealed class ServiceFixture : IAsyncDisposable
    {
        private ServiceFixture()
        {
        }

        public DbContextOptions<SealForgeDbContext> DbOptions { get; private init; } = null!;
        public AdminAuthRealmService Service { get; private init; } = null!;
        public UiAuditService Audit { get; private init; } = null!;
        public CountingSessionGuard Guard { get; private init; } = null!;
        public StubAdminAuthorizationService AdminAuth { get; private init; } = null!;
        public RecordingLdapDirectoryService Directory { get; private init; } = null!;
        public RecordingLdapAuthenticator Authenticator { get; private init; } = null!;
        public List<string> LdapCalls { get; private init; } = null!;

        public static async Task<ServiceFixture> CreateAsync(
            AdminActionAuthorization? authorization = null,
            SessionGuardResult? guardResult = null,
            Func<DbContextOptions<SealForgeDbContext>, SealForgeDbContext>? dbFactory = null,
            LdapDirectoryResult? directoryResult = null,
            LdapAuthenticationResult? authenticationResult = null,
            List<string>? ldapCalls = null)
        {
            var options = new DbContextOptionsBuilder<SealForgeDbContext>()
                .UseInMemoryDatabase($"ldap-realms-service-{Guid.NewGuid():N}")
                .Options;
            var audit = new UiAuditService();
            var adminAuth = new StubAdminAuthorizationService(
                authorization ?? new AdminActionAuthorization
                {
                    IsAdmin = true,
                    IsMfaAuthenticated = true,
                    IsMfaFresh = true,
                    AdminUserId = Guid.NewGuid().ToString()
                });
            var guard = new CountingSessionGuard(guardResult ?? new SessionGuardResult(true, null));
            var calls = ldapCalls ?? [];
            var directory = new RecordingLdapDirectoryService(
                calls,
                directoryResult ?? new LdapDirectoryResult(
                    true, null, "CN=Test User,DC=corp,DC=example"));
            var authenticator = new RecordingLdapAuthenticator(
                calls,
                authenticationResult ?? LdapAuthenticationResult.Success(
                    "CN=Test User,DC=corp,DC=example"));

            var services = new ServiceCollection();
            services.AddSingleton<ILdapDirectoryService>(directory);
            services.AddSingleton<ISessionActivityStore>(new StubSessionActivityStore());
            services.AddDbContext<SealForgeDbContext>((sp, opts) =>
                opts.UseInternalServiceProvider(
                    new ServiceCollection()
                        .AddEntityFrameworkInMemoryDatabase()
                        .BuildServiceProvider())
                    .UseApplicationServiceProvider(
                        new ServiceCollection()
                            .AddSingleton(sp)
                            .BuildServiceProvider())
                    .UseInMemoryDatabase($"ldap-realms-service-2-{Guid.NewGuid():N}"));

            var built = services.BuildServiceProvider();
            var dbContext = built.GetRequiredService<SealForgeDbContext>();

            var fixture = new ServiceFixture
            {
                DbOptions = options,
                Audit = audit,
                AdminAuth = adminAuth,
                Guard = guard,
                Directory = directory,
                Authenticator = authenticator,
                LdapCalls = calls,
                Service = new AdminAuthRealmService(
                    dbFactory?.Invoke(options) ?? new SealForgeDbContext(options),
                    adminAuth,
                    audit,
                    guard,
                    built.GetRequiredService<ILdapDirectoryService>(),
                    built.GetRequiredService<ISessionActivityStore>(),
                    authenticator)
            };
            await using (var seed = new SealForgeDbContext(options))
            {
                await seed.AuthRealms.AddAsync(new AuthRealm("Local", AuthRealmProviderType.Local));
                await seed.SaveChangesAsync();
            }
            return fixture;
        }

        public static CreateLdapRealmRequest ValidRequest() => new(
            Name: "Corporate EU",
            LdapServer: "ldap.corp.example",
            Port: "389",
            BaseDn: "DC=corp,DC=example",
            BindIdentity: null,
            BindSecret: null,
            SearchFilter: null);

        public static EditLdapRealmRequest ValidEditRequest(string searchFilter) => new(
            Name: "Corporate EU",
            LdapServer: "ldap.corp.example",
            Port: "636",
            BindIdentity: null,
            BindSecret: null,
            SearchFilter: searchFilter);

        public async Task SeedLdapRealmAsync(string name)
        {
            await using var db = new SealForgeDbContext(DbOptions);
            db.AuthRealms.Add(new AuthRealm(name, AuthRealmProviderType.Ldap));
            await db.SaveChangesAsync();
        }

        public AuthRealm CreateUnsavedLdapRealm(
            bool withServiceBind = false,
            bool enabled = true,
            string searchFilter = "(sAMAccountName={0})")
        {
            var realm = new AuthRealm("Corporate EU", AuthRealmProviderType.Ldap);
            realm.ConfigureLdap(
                "ldap.corp.example",
                636,
                "DC=corp,DC=example",
                withServiceBind ? "CN=svc-sealforge,DC=corp,DC=example" : null,
                withServiceBind ? "s3cr3t!" : null,
                searchFilter);
            if (!enabled)
                realm.SetEnabled(false);
            return realm;
        }

        public async Task<Guid> SeedConfiguredLdapRealmAsync(
            bool withServiceBind = false,
            bool enabled = true,
            string searchFilter = "(sAMAccountName={0})")
        {
            await using var db = new SealForgeDbContext(DbOptions);
            var realm = new AuthRealm("Corporate EU", AuthRealmProviderType.Ldap);
            realm.ConfigureLdap(
                "ldap.corp.example",
                636,
                "DC=corp,DC=example",
                withServiceBind ? "CN=svc-sealforge,DC=corp,DC=example" : null,
                withServiceBind ? "s3cr3t!" : null,
                searchFilter);
            if (!enabled)
                realm.SetEnabled(false);
            db.AuthRealms.Add(realm);
            await db.SaveChangesAsync();
            return realm.Id;
        }

        public async Task<int> CountLdapRealmsAsync()
        {
            await using var db = new SealForgeDbContext(DbOptions);
            return await db.AuthRealms.CountAsync(realm => realm.ProviderType == AuthRealmProviderType.Ldap);
        }

        public async ValueTask DisposeAsync()
        {
            await Task.CompletedTask;
        }
    }

    private sealed class StubAdminAuthorizationService(AdminActionAuthorization authorization)
        : IAdminActionAuthorizationService
    {
        private int _callCount;

        public int CallCount => Volatile.Read(ref _callCount);

        public Task<AdminActionAuthorization> GetCurrentAsync()
        {
            Interlocked.Increment(ref _callCount);
            return Task.FromResult(authorization);
        }
    }

    private sealed class CountingSessionGuard(SessionGuardResult result) : ISessionAuthorizationGuard
    {
        private int _callCount;

        public int CallCount => Volatile.Read(ref _callCount);
        public string? LastCategory { get; private set; }
        public bool LastRequireAdmin { get; private set; }
        public bool LastRequireMfaFresh { get; private set; }

        public Task<SessionGuardResult> AuthorizeAsync(
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _callCount);
            LastCategory = category;
            LastRequireAdmin = requireAdmin;
            LastRequireMfaFresh = requireMfaFresh;
            return Task.FromResult(result);
        }

        public Task<SessionGuardResult> AuthorizeAsync(
            ClaimsPrincipal principal,
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => AuthorizeAsync(category, requireAdmin, requireMfaFresh, cancellationToken);
    }

    private sealed class RecordingLdapDirectoryService(
        List<string> calls,
        LdapDirectoryResult result) : ILdapDirectoryService
    {
        public int CallCount { get; private set; }
        public string? LastUsername { get; private set; }
        public CancellationToken LastCancellationToken { get; private set; }

        public Task<LdapConnectionTestResult> TestConnectionAsync(
            AuthRealm realm,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new LdapConnectionTestResult(false, null));

        public Task<LdapDirectoryResult> ResolveDistinguishedNameAsync(
            AuthRealm realm,
            string username,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            calls.Add("resolve");
            LastUsername = username;
            LastCancellationToken = cancellationToken;
            return Task.FromResult(result);
        }

        public Task<LdapDirectoryListResult> ListAccountsAsync(
            AuthRealm realm,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new LdapDirectoryListResult(
                false, "Bulk directory listing is not used by this test.", []));
    }

    private sealed class RecordingLdapAuthenticator(
        List<string> calls,
        LdapAuthenticationResult result) : ILdapAuthenticator
    {
        public int CallCount { get; private set; }
        public UserIdentity? LastIdentity { get; private set; }
        public string? LastPassword { get; private set; }
        public CancellationToken LastCancellationToken { get; private set; }

        public Task<LdapAuthenticationResult> AuthenticateAsync(
            AuthRealm realm,
            UserIdentity identity,
            string password,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            calls.Add("authenticate");
            LastIdentity = identity;
            LastPassword = password;
            LastCancellationToken = cancellationToken;
            return Task.FromResult(result);
        }
    }

    private sealed class FailingSaveDbContext(
        DbContextOptions<SealForgeDbContext> options,
        Exception failure) : SealForgeDbContext(options)
    {
        public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
            => Task.FromException<int>(failure);
    }
}
