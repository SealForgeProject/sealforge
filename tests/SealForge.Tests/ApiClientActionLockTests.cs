using System.Security.Claims;
using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;
using ApiClientsPage = SealForge.Web.Components.Pages.Admin.ApiClients.Index;

namespace SealForge.Tests;

public sealed class ApiClientActionLockTests
{
    [Fact]
    public async Task CreateClient_HoldsCreateAndCancelThroughAuthAndService_AndRejectsQueuedCallback()
    {
        var fixture = CreateFixture();
        fixture.Authorization.Gate = new TaskCompletionSource();
        fixture.Guard.Gate = new TaskCompletionSource();
        fixture.Guard.Entered = new TaskCompletionSource();

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);
        var staleCancel = cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Cancel").Instance.OnClick;

        var createClick = CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
        {
            Assert.True(CreateDialogPrimary(cut).HasAttribute("disabled"));
            Assert.True(FindButton(cut, "Cancel").HasAttribute("disabled"));
        });

        // A click queued before the first render must not start a second create.
        CreateDialogPrimary(cut).Click();

        fixture.Authorization.Gate.SetResult();
        await fixture.Guard.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() =>
        {
            Assert.True(CreateDialogPrimary(cut).HasAttribute("disabled"));
            Assert.True(FindButton(cut, "Cancel").HasAttribute("disabled"));
        });

        fixture.Guard.Gate.SetResult();
        await createClick;

        cut.WaitForAssertion(() => Assert.Contains("Client Created", cut.Markup));
        Assert.Equal(1, fixture.Credentials.CreateCalls);
        Assert.False(FindButton(cut, "Done").HasAttribute("disabled"));
        await cut.InvokeAsync(() => staleCancel.InvokeAsync(new MouseEventArgs()));
        Assert.Contains("created successfully.", cut.Find("[role='dialog'][aria-label='Generated client key']").TextContent);

        await FindButton(cut, "Create").ClickAsync(new MouseEventArgs());
        Assert.DoesNotContain("Expiry (optional)", cut.Markup);
    }

    [Fact]
    public async Task CreateClient_MfaCancelReleasesTheLockAndRetryCreatesOnce()
    {
        var fixture = CreateFixture();
        fixture.Authorization.Current = NonFreshAuthorization(fixture.AdminUserId);

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);

        await CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.True(CreateDialogPrimary(cut).HasAttribute("disabled"));
        Assert.True(FindCreateDialogButton(cut, "Cancel").HasAttribute("disabled"));

        await FindMfaButton(cut, "Cancel").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.False(CreateDialogPrimary(cut).HasAttribute("disabled"));
        Assert.False(FindCreateDialogButton(cut, "Cancel").HasAttribute("disabled"));

        fixture.Authorization.Current = FreshAuthorization(fixture.AdminUserId);
        await CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("Client Created", cut.Markup));
        Assert.Equal(1, fixture.Credentials.CreateCalls);
    }

    [Fact]
    public async Task CreateClient_MfaVerifiedResumeOwnsTheLockWhileTheModalIsHidden()
    {
        var fixture = CreateFixture();
        fixture.Authorization.Current = NonFreshAuthorization(fixture.AdminUserId);
        SetupMfaSuccess(context: fixture.Context);

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);
        await CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        fixture.Authorization.Current = FreshAuthorization(fixture.AdminUserId);
        fixture.Guard.Gate = new TaskCompletionSource();
        fixture.Guard.Entered = new TaskCompletionSource();

        cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        var verifyClick = FindMfaButton(cut, "Verify").ClickAsync(new MouseEventArgs());
        await fixture.Guard.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
        cut.WaitForAssertion(() =>
        {
            Assert.True(CreateDialogPrimary(cut).HasAttribute("disabled"));
            Assert.True(FindCreateDialogButton(cut, "Cancel").HasAttribute("disabled"));
        });

        fixture.Guard.Gate.SetResult();
        await verifyClick;

        cut.WaitForAssertion(() => Assert.Contains("Client Created", cut.Markup));
        Assert.Equal(1, fixture.Credentials.CreateCalls);
        Assert.False(FindButton(cut, "Done").HasAttribute("disabled"));
    }

    [Fact]
    public async Task CreateClient_StaleMfaCancelDoesNotReleaseHeldMutation()
    {
        var fixture = CreateFixture();
        fixture.Authorization.Current = NonFreshAuthorization(fixture.AdminUserId);
        SetupMfaSuccess(context: fixture.Context);

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);

        await CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        var staleCancel = cut
            .FindComponent<SealForge.Web.Components.Pages.Admin.MfaReVerificationModal>()
            .Instance.OnCancelled;

        fixture.Authorization.Current = FreshAuthorization(fixture.AdminUserId);
        fixture.Guard.Gate = new TaskCompletionSource();
        fixture.Guard.Entered = new TaskCompletionSource();

        cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        var verifyClick = FindMfaButton(cut, "Verify").ClickAsync(new MouseEventArgs());
        await fixture.Guard.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='MFA verification']"));

        await cut.InvokeAsync(() => staleCancel.InvokeAsync());

        cut.WaitForAssertion(() =>
        {
            Assert.True(CreateDialogPrimary(cut).HasAttribute("disabled"));
            Assert.True(FindCreateDialogButton(cut, "Cancel").HasAttribute("disabled"));
        });

        // A stale cancel must not let a second create start while the first is held.
        CreateDialogPrimary(cut).Click();

        fixture.Guard.Gate.SetResult();
        await verifyClick;

        cut.WaitForAssertion(() => Assert.Contains("Client Created", cut.Markup));
        Assert.Equal(1, fixture.Credentials.CreateCalls);
    }

    [Fact]
    public async Task ManageActions_HoldTheDialogThroughServiceRefresh_AndRejectStaleCallbacksWhileKeyIsShown()
    {
        var fixture = CreateFixture(seedClient: true);
        fixture.Guard.Gate = new TaskCompletionSource();
        fixture.Guard.Entered = new TaskCompletionSource();

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await FindButton(cut, "Details").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Disable", cut.Markup));

        await FindButton(cut, "Disable").ClickAsync(new MouseEventArgs());
        var toggleClick = FindConfirmButton(cut, "Disable Client", "Disable")
            .ClickAsync(new MouseEventArgs());
        await fixture.Guard.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() =>
        {
            Assert.True(FindButton(cut, "Disable").HasAttribute("disabled"));
            Assert.True(FindButton(cut, "Rotate Key").HasAttribute("disabled"));
            Assert.True(FindCloseManageButton(cut).HasAttribute("disabled"));
        });

        fixture.Guard.Gate.SetResult();
        await toggleClick;
        cut.WaitForAssertion(() => Assert.Contains("Enable", cut.Markup));
        Assert.False(FindButton(cut, "Enable").HasAttribute("disabled"));

        fixture.Guard.Gate = new TaskCompletionSource();
        fixture.Guard.Entered = new TaskCompletionSource();
        var rotateClick = FindButton(cut, "Rotate Key").ClickAsync(new MouseEventArgs());
        await fixture.Guard.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() => Assert.True(FindButton(cut, "Rotate Key").HasAttribute("disabled")));

        fixture.Guard.Gate.SetResult();
        await rotateClick;
        cut.WaitForAssertion(() => Assert.Contains("Key Rotated", cut.Markup));
        Assert.Equal(1, fixture.Credentials.RotateCalls);
        Assert.False(FindButton(cut, "Done").HasAttribute("disabled"));

        await FindButton(cut, "Rotate Key").ClickAsync(new MouseEventArgs());
        Assert.Equal(1, fixture.Credentials.RotateCalls);
    }

    [Fact]
    public async Task RotateKey_FailureReleasesTheManageLock()
    {
        var fixture = CreateFixture(seedClient: true);
        fixture.Guard.Result = new SessionGuardResult(false, "not authorized");

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await FindButton(cut, "Details").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Rotate Key", cut.Markup));

        await FindButton(cut, "Rotate Key").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("Client not found or authorization failed.", cut.Markup));
        Assert.False(FindButton(cut, "Rotate Key").HasAttribute("disabled"));
        Assert.False(FindCloseManageButton(cut).HasAttribute("disabled"));
    }

    [Fact]
    public async Task ManageDialog_ClientRemovedDuringRefresh_ShowsStatusOnPage()
    {
        var fixture = CreateFixture(seedClient: true);
        fixture.Context.Services.AddSingleton<IAuditService>(new DeleteClientDuringAudit(fixture.Options));

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Details"));
        await cut.InvokeAsync(() => FindButton(cut, "Details").ClickAsync(new MouseEventArgs()));
        await cut.InvokeAsync(() => FindButton(cut, "Disable").ClickAsync(new MouseEventArgs()));
        await cut.InvokeAsync(() => FindConfirmButton(cut, "Disable Client", "Disable")
            .ClickAsync(new MouseEventArgs()));

        cut.WaitForAssertion(() =>
        {
            Assert.Empty(cut.FindAll("[role='dialog']"));
            Assert.Contains("Client disabled successfully.", cut.Markup);
        });
    }

    [Fact]
    public async Task DeleteClient_ConfirmedInSeparateDialog_ClosesDetailsAndRemovesClient()
    {
        var fixture = CreateFixture(seedClient: true);

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await FindButton(cut, "Details").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
            Assert.Single(cut.FindAll("[role='dialog'][aria-label='Client — CI Pipeline']")));
        await cut.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Contains("Settings", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
            Assert.Contains("Delete Client", cut.Find("[role='dialog'][aria-label='Client — CI Pipeline']").TextContent));

        await cut.Find("[role='dialog'][aria-label='Client — CI Pipeline']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Delete Client")
            .ClickAsync(new MouseEventArgs());
        using (var before = new SealForgeDbContext(fixture.Options))
            Assert.False((await before.ApiClients.SingleAsync()).IsDeleted);

        cut.WaitForAssertion(() =>
            Assert.Single(cut.FindAll("[role='dialog'][aria-label='Delete Client']")));
        await FindConfirmButton(cut, "Delete Client", "Delete")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            Assert.Empty(cut.FindAll("[role='dialog']"));
            Assert.Contains("Client \"CI Pipeline\" deleted.", cut.Markup);
        });
        using var db = new SealForgeDbContext(fixture.Options);
        var stored = await db.ApiClients.SingleAsync();
        Assert.True(stored.IsDeleted);
        Assert.False(stored.Enabled);
    }

    [Fact]
    public async Task CreateClient_ValidationErrorRendersInsideCreateDialog_NotPage()
    {
        var fixture = CreateFixture();

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        await cut.InvokeAsync(() => CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs()));

        cut.WaitForAssertion(() =>
        {
            var dialog = cut.Find("[role='dialog'][aria-label='Create Client']");
            Assert.Contains("Name is required.", dialog.TextContent);
            Assert.Single(cut.FindAll(".mud-alert"),
                alert => alert.TextContent.Contains("Name is required.", StringComparison.Ordinal));
        });

        await cut.InvokeAsync(() => FindCreateDialogButton(cut, "Cancel").ClickAsync(new MouseEventArgs()));
        Assert.DoesNotContain("Name is required.", cut.Markup);
    }

    [Fact]
    public async Task CreateClient_SuccessMessageRendersInsideKeyDialog()
    {
        var fixture = CreateFixture();

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);
        await cut.InvokeAsync(() => CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs()));

        cut.WaitForAssertion(() =>
        {
            var dialog = cut.Find("[role='dialog'][aria-label='Generated client key']");
            Assert.Contains("Client \"CI Pipeline\" created successfully.", dialog.TextContent);
            Assert.Single(cut.FindAll(".mud-alert"),
                alert => alert.TextContent.Contains("created successfully.", StringComparison.Ordinal));
        });
    }

    [Fact]
    public async Task CopyKey_SendsDisplayedKeyToBrowserAndShowsSuccessInDialog()
    {
        var fixture = CreateFixture();
        await using var context = fixture.Context;
        var copy = context.JSInterop.Setup<bool>("SealForge.copyToClipboard", _ => true);
        copy.SetResult(true);
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);
        await cut.InvokeAsync(() => CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs()));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Generated client key']")));

        var textField = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.ReadOnly && field.Instance.AdornmentIcon == Icons.Material.Filled.ContentCopy);
        await cut.InvokeAsync(() => textField.Instance.OnAdornmentClick.InvokeAsync(new MouseEventArgs()));

        var invocation = Assert.Single(copy.Invocations);
        Assert.Equal("plaintext-create-key", Assert.IsType<string>(Assert.Single(invocation.Arguments)));
        var dialog = cut.Find("[role='dialog'][aria-label='Generated client key']");
        Assert.Contains("Key copied to clipboard.", dialog.TextContent);
        Assert.Single(cut.FindAll(".mud-alert"),
            alert => alert.TextContent.Contains("Key copied to clipboard.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task CopyKey_BrowserRefusal_FallsBackToManualInstruction()
    {
        var fixture = CreateFixture();
        await using var context = fixture.Context;
        context.JSInterop.Setup<bool>("SealForge.copyToClipboard", _ => true).SetResult(false);
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);
        await cut.InvokeAsync(() => CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs()));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Generated client key']")));

        var textField = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.ReadOnly && field.Instance.AdornmentIcon == Icons.Material.Filled.ContentCopy);
        await cut.InvokeAsync(() => textField.Instance.OnAdornmentClick.InvokeAsync(new MouseEventArgs()));

        var dialog = cut.Find("[role='dialog'][aria-label='Generated client key']");
        Assert.Contains("Could not copy automatically", dialog.TextContent);
        Assert.Contains("please copy it manually", dialog.TextContent);
    }

    [Fact]
    public async Task CopyKey_MessageRendersOnlyInsideKeyDialog_NotDuplicated()
    {
        var fixture = CreateFixture();

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);
        await cut.InvokeAsync(() => CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs()));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Generated client key']")));

        var textField = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.ReadOnly && field.Instance.AdornmentIcon == Icons.Material.Filled.ContentCopy);
        await cut.InvokeAsync(() => textField.Instance.OnAdornmentClick.InvokeAsync(new MouseEventArgs()));

        cut.WaitForAssertion(() =>
        {
            var dialog = cut.Find("[role='dialog'][aria-label='Generated client key']");
            Assert.Contains("please copy it manually", dialog.TextContent);
            Assert.Single(cut.FindAll(".mud-alert"),
                alert => alert.TextContent.Contains("please copy it manually", StringComparison.Ordinal));
        });

        await cut.InvokeAsync(() => FindButton(cut, "Done").ClickAsync(new MouseEventArgs()));
        Assert.DoesNotContain("please copy it manually", cut.Markup);
    }

    [Fact]
    public async Task RotateKey_MessageRendersOnlyInKeyDialog_NotInManageDialog()
    {
        var fixture = CreateFixture(seedClient: true);

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await cut.InvokeAsync(() => FindButton(cut, "Details").ClickAsync(new MouseEventArgs()));
        cut.WaitForAssertion(() => Assert.Contains("Disable", cut.Markup));
        await cut.InvokeAsync(() => FindButton(cut, "Rotate Key").ClickAsync(new MouseEventArgs()));

        cut.WaitForAssertion(() =>
        {
            var keyDialog = cut.Find("[role='dialog'][aria-label='Generated client key']");
            var manageDialog = cut.Find("[role='dialog'][aria-label='Client — CI Pipeline']");
            Assert.Contains("Key rotated successfully", keyDialog.TextContent);
            Assert.DoesNotContain("Key rotated successfully", manageDialog.TextContent);
            Assert.Single(cut.FindAll(".mud-alert"),
                alert => alert.TextContent.Contains("Key rotated successfully", StringComparison.Ordinal));
        });
    }

    [Fact]
    public async Task KeyDialog_StaleCloseDoesNotClearNewCreateError()
    {
        var fixture = CreateFixture();
        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);
        await cut.InvokeAsync(() => CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs()));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Generated client key']")));

        var staleDone = cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Done").Instance.OnClick;
        await cut.InvokeAsync(() => FindButton(cut, "Done").ClickAsync(new MouseEventArgs()));
        await OpenCreateDialog(cut, fixture.AdminUserId);
        await cut.InvokeAsync(() => CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs()));

        cut.WaitForAssertion(() => Assert.Contains("Name is required.", cut.Markup));
        await cut.InvokeAsync(() => staleDone.InvokeAsync(new MouseEventArgs()));
        Assert.Contains("Name is required.", cut.Find("[role='dialog'][aria-label='Create Client']").TextContent);
    }

    [Fact]
    public async Task ManageDialog_StaleCloseDoesNotClearNewCreateError()
    {
        var fixture = CreateFixture(seedClient: true);
        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await cut.InvokeAsync(() => FindButton(cut, "Details").ClickAsync(new MouseEventArgs()));
        cut.WaitForAssertion(() => Assert.Contains("Rotate Key", cut.Markup));

        var staleClose = cut.FindComponents<MudIconButton>()
            .Single(button => button.Markup.Contains("aria-label=\"Close client details\"", StringComparison.Ordinal))
            .Instance.OnClick;
        await cut.InvokeAsync(() => FindCloseManageButton(cut).ClickAsync(new MouseEventArgs()));
        await OpenCreateDialog(cut, fixture.AdminUserId);
        await cut.InvokeAsync(() => CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs()));

        cut.WaitForAssertion(() => Assert.Contains("Name is required.", cut.Markup));
        await cut.InvokeAsync(() => staleClose.InvokeAsync(new MouseEventArgs()));
        Assert.Contains("Name is required.", cut.Find("[role='dialog'][aria-label='Create Client']").TextContent);
    }

    [Fact]
    public async Task CreateClient_UsesOwnerSelectedFromSearchableAutocomplete()
    {
        var fixture = CreateFixture();
        var selectedOwner = new User("Selected Owner");
        using (var db = new SealForgeDbContext(fixture.Options))
        {
            db.Users.Add(selectedOwner);
            db.SaveChanges();
        }

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        await OpenCreateDialog(cut, fixture.AdminUserId);
        FillCreateName(cut);

        var ownerAutocomplete = cut.FindComponents<MudAutocomplete<Guid?>>()
            .Single(component => component.Instance.Label == "Owner");
        var search = ownerAutocomplete.Instance.SearchFunc
            ?? throw new InvalidOperationException("Owner search was not configured.");
        var searchTask = search("Selected", CancellationToken.None);
        Assert.Contains(
            (Guid?)selectedOwner.Id,
            searchTask is null ? Enumerable.Empty<Guid?>() : await searchTask);
        await cut.InvokeAsync(() => ownerAutocomplete.Instance.ValueChanged.InvokeAsync(selectedOwner.Id));
        await CreateDialogPrimary(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("Client Created", cut.Markup));
        using var verifyDb = new SealForgeDbContext(fixture.Options);
        Assert.Equal(
            selectedOwner.Id,
            verifyDb.ApiClients.Single(client => client.Name == "CI Pipeline").OwnerUserId);
    }

    [Fact]
    public async Task ManageClient_SavesNameAndOwnerFromSearchableAutocomplete()
    {
        var fixture = CreateFixture(seedClient: true);
        var selectedOwner = new User("Selected Owner");
        using (var db = new SealForgeDbContext(fixture.Options))
        {
            db.Users.Add(selectedOwner);
            db.ApiClients.Single().AssignOwner(fixture.AdminUserId);
            db.SaveChanges();
        }

        await using var context = fixture.Context;
        var cut = context.Render<ApiClientsPage>();
        var clientRow = cut.FindAll("tbody tr")
            .Single(row => row.TextContent.Contains("CI Pipeline", StringComparison.Ordinal));
        await clientRow.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        await cut.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Trim() == "Settings")
            .ClickAsync(new MouseEventArgs());

        var ownerAutocomplete = cut.FindComponents<MudAutocomplete<Guid?>>()
            .Single(component => component.Instance.Label == "Owner");
#pragma warning disable MUD0012 // Test-only read of the rendered component's parameter state.
        Assert.Equal(fixture.AdminUserId, ownerAutocomplete.Instance.Value);
#pragma warning restore MUD0012
        var search = ownerAutocomplete.Instance.SearchFunc
            ?? throw new InvalidOperationException("Owner search was not configured.");
        var searchTask = search("Selected", CancellationToken.None);
        Assert.Contains(
            (Guid?)selectedOwner.Id,
            searchTask is null ? Enumerable.Empty<Guid?>() : await searchTask);
        await cut.InvokeAsync(() => ownerAutocomplete.Instance.ValueChanged.InvokeAsync(selectedOwner.Id));
        var nameField = cut.FindComponents<MudTextField<string>>()
            .Single(component => component.Instance.Label == "Client Name");
        await cut.InvokeAsync(() => nameField.Instance.ValueChanged.InvokeAsync("Renamed Pipeline"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Save Settings")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("Client settings updated successfully.", cut.Markup));
        using var verifyDb = new SealForgeDbContext(fixture.Options);
        var savedClient = verifyDb.ApiClients.Single();
        Assert.Equal(selectedOwner.Id, savedClient.OwnerUserId);
        Assert.Equal("Renamed Pipeline", savedClient.Name);
    }

    private static (BunitContext Context, GatedAdminAuthorizationService Authorization,
        GatedSessionGuard Guard, RecordingApiKeyCredentialService Credentials, Guid AdminUserId,
        DbContextOptions<SealForgeDbContext> Options)
        CreateFixture(bool seedClient = false)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);

        var admin = new User("Admin User", isAdmin: true);
        using (var db = new SealForgeDbContext(options))
        {
            db.Users.Add(admin);
            if (seedClient)
                db.ApiClients.Add(new ApiClient("CI Pipeline", "sf_prefix1", "hash", "submit"));
            db.SaveChanges();
        }

        var authorization = new GatedAdminAuthorizationService(admin.Id);
        var guard = new GatedSessionGuard();
        var credentials = new RecordingApiKeyCredentialService();
        context.Services.AddSingleton<IAdminActionAuthorizationService>(authorization);
        context.Services.AddSingleton<ISessionAuthorizationGuard>(guard);
        context.Services.AddSingleton<IApiKeyCredentialService>(credentials);
        context.Services.AddSingleton<IAuditService>(new UiAuditService());
        context.Services.AddScoped<AdminApiClientService, AdminApiClientService>();
        return (context, authorization, guard, credentials, admin.Id, options);
    }

    private static async Task OpenCreateDialog(IRenderedComponent<ApiClientsPage> cut, Guid ownerId)
    {
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Create"));
        var createButton = cut.FindAll("button").Single(button => button.TextContent.Trim() == "Create");
        Assert.Equal("Create", createButton.TextContent.Trim());
        await createButton.ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Expiry (optional)", cut.Markup));

        var ownerSelect = cut.FindComponents<MudAutocomplete<Guid?>>()
            .Single(select => select.Instance.Label == "Owner");
        await cut.InvokeAsync(() => ownerSelect.Instance.ValueChanged.InvokeAsync(ownerId));
    }

    private static void FillCreateName(IRenderedComponent<ApiClientsPage> cut)
        => cut.Find("input[placeholder='e.g. CI Pipeline']").Input("CI Pipeline");

    private static AngleSharp.Dom.IElement CreateDialogPrimary(IRenderedComponent<ApiClientsPage> cut)
        => cut.FindAll(".sf-dialog-card button").Last();

    private static AngleSharp.Dom.IElement FindButton(IRenderedComponent<ApiClientsPage> cut, string text)
        => cut.FindAll("button").Single(button => button.TextContent.Trim() == text);

    private static AngleSharp.Dom.IElement FindCreateDialogButton(IRenderedComponent<ApiClientsPage> cut, string text)
        => cut.FindAll(".sf-dialog-card:not(.sf-mfa-modal) button")
            .Single(button => button.TextContent.Trim() == text);

    private static AngleSharp.Dom.IElement FindMfaButton(IRenderedComponent<ApiClientsPage> cut, string text)
        => cut.FindAll(".sf-mfa-modal button").Single(button => button.TextContent.Trim() == text);

    private static AngleSharp.Dom.IElement FindConfirmButton(
        IRenderedComponent<ApiClientsPage> cut,
        string dialogLabel,
        string text)
        => cut.Find($"[role='dialog'][aria-label='{dialogLabel}']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == text);

    private static AngleSharp.Dom.IElement FindCloseManageButton(IRenderedComponent<ApiClientsPage> cut)
        => cut.Find("button[aria-label='Close client details']");

    private static void SetupMfaSuccess(BunitContext context)
    {
        context.JSInterop
            .Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new MfaReVerificationClientResult(true, false, 1, 1, "ok"));
    }

    private static AdminActionAuthorization FreshAuthorization(Guid adminUserId) => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = true,
        AdminUserId = adminUserId.ToString()
    };

    private static AdminActionAuthorization NonFreshAuthorization(Guid adminUserId) => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = false,
        AdminUserId = adminUserId.ToString()
    };

    private sealed class GatedAdminAuthorizationService(Guid adminUserId) : IAdminActionAuthorizationService
    {
        public AdminActionAuthorization Current { get; set; } = FreshAuthorization(adminUserId);

        public TaskCompletionSource? Gate { get; set; }

        public Task<AdminActionAuthorization> GetCurrentAsync()
            => Gate is null ? Task.FromResult(Current) : Await(Gate.Task, Current);

        private static async Task<AdminActionAuthorization> Await(Task gate, AdminActionAuthorization result)
        {
            await gate;
            return result;
        }
    }

    private sealed class DeleteClientDuringAudit(DbContextOptions<SealForgeDbContext> options) : IAuditService
    {
        public async Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
        {
            if (record.EventType != AuditEventTypes.ApiClientDisabled)
                return;

            await using var db = new SealForgeDbContext(options);
            var client = await db.ApiClients.SingleAsync(cancellationToken);
            client.Delete();
            await db.SaveChangesAsync(cancellationToken);
        }

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }

    private sealed class GatedSessionGuard : ISessionAuthorizationGuard
    {
        public TaskCompletionSource? Gate { get; set; }

        public TaskCompletionSource Entered { get; set; } = new();

        public SessionGuardResult Result { get; set; } = new(true, null);

        public Task<SessionGuardResult> AuthorizeAsync(
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => RunAsync();

        public Task<SessionGuardResult> AuthorizeAsync(
            ClaimsPrincipal principal,
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => RunAsync();

        private async Task<SessionGuardResult> RunAsync()
        {
            Entered.TrySetResult();
            if (Gate is not null)
                await Gate.Task;
            return Result;
        }
    }

    private sealed class RecordingApiKeyCredentialService : IApiKeyCredentialService
    {
        public int CreateCalls { get; private set; }

        public int RotateCalls { get; private set; }

        public ApiKeyCredentialResult CreateKey(string name, string? scopes = null)
        {
            CreateCalls++;
            var prefix = $"sf_create{CreateCalls}";
            var client = new ApiClient(name, prefix, "hash", scopes);
            return new ApiKeyCredentialResult("plaintext-create-key", prefix, "hash", client);
        }

        public ApiKeyCredentialResult RotateKey(ApiClient client)
        {
            RotateCalls++;
            var prefix = $"sf_rotate{RotateCalls}";
            client.RotateKey(prefix, "hash");
            return new ApiKeyCredentialResult("plaintext-rotate-key", prefix, "hash", client);
        }
    }
}
