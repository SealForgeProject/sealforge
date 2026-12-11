using Bunit;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using MudBlazor;
using MudBlazor.Extensions;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PermissionsPage = SealForge.Web.Components.Pages.Admin.SigningAssignments.Index;
using SettingsPage = SealForge.Web.Components.Pages.Admin.Settings.Index;
using SignPage = SealForge.Web.Components.Pages.Jobs;
using TokensPage = SealForge.Web.Components.Pages.Admin.Tokens.Index;

namespace SealForge.Tests;

/// <summary>
/// UI contract for the core signing pages (Admin → Tokens, Admin → Signing
/// Permissions, Sign) standardized on the admin list-page pattern: a top-right
/// creation button that opens a modal, row-end Details/Edit buttons that open
/// the same modal prefilled, a collapsed filter bar only where a real listing
/// needs one, and explicit certificate selection that never auto-selects a
/// default. The Tokens page keeps its registration inventory semantics: key
/// access rows belong to the currently registered token only.
/// </summary>
public sealed class CoreSigningUiConsistencyTests
{
    [Fact]
    public async Task SigningPermissionsPage_CreationAndEditHappenInModal_WithExplicitCertificateSelect()
    {
        await using var context = CreateAdminContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        var seed = SeedPermissionData(options);
        AddPermissionFakes(context);

        var cut = context.Render<PermissionsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Alice Example", cut.Markup));
        var clientRow = cut.FindAll("tbody tr").Single(row => row.TextContent.Contains("CI Pipeline"));
        Assert.Contains("Client · Client Owner (client.owner)", clientRow.TextContent);
        Assert.DoesNotContain("Permission ·", cut.Find("tbody").TextContent);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label$='Permission']")));

        Assert.DoesNotContain(cut.FindComponents<MudTextField<string>>(),
            field => field.Instance.Label == "Name");
        Assert.DoesNotContain(cut.FindComponents<MudSwitch<bool>>(),
            toggle => toggle.Instance.Label == "Enabled");

        var tokenSelect = cut.FindComponents<MudSelect<Guid?>>()
            .Single(select => select.Instance.Label == "Token");
        Assert.True(tokenSelect.Instance.Disabled);
#pragma warning disable MUD0012 // Test-only read of the rendered component's parameter state.
        Assert.Equal(seed.TokenId, tokenSelect.Instance.Value);
#pragma warning restore MUD0012

        // Fresh grants show enrolled certificates, disable ineligible entries,
        // and keep the target explicit.
        var createCertificateSelect = FindCertificateSelect(cut);
        Assert.Null(createCertificateSelect.Instance.GetState(x => x.Value));
        var createOptions = cut.FindComponents<MudSelectItem<Guid?>>()
            .Where(option => option.Instance.Value == seed.InvalidCertificateId
                || option.Instance.Value == seed.ValidCertificateId)
            .ToList();
        Assert.Equal(2, createOptions.Count);
        Assert.Equal(
            seed.InvalidCertificateId,
            createOptions.Single(option => option.Instance.Disabled).Instance.Value);
        Assert.Equal(
            seed.ValidCertificateId,
            createOptions.Single(option => !option.Instance.Disabled).Instance.Value);
        Assert.False(cut.FindAll(".sf-dialog-card button")
            .Single(button => button.TextContent.Trim() == "Create").HasAttribute("disabled"));

        await cut.Find("button[aria-label='Close signing permission dialog']").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']")));

        // Row-end Details opens the editable modal prefilled with this row's
        // permission — including its own certificate, even when ineligible.
        var sampleRow = cut.FindAll("tbody tr").Single(row => row.TextContent.Contains("Alice Example"));
        Assert.Contains("Backup certificate", sampleRow.TextContent);
        Assert.Contains(seed.InvalidCertificateThumbprint, sampleRow.TextContent);
        Assert.DoesNotContain("Sample permission", sampleRow.TextContent);
        await sampleRow.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label$='Permission']")));

        Assert.DoesNotContain(cut.FindComponents<MudTextField<string>>(),
            field => field.Instance.Label == "Name");
        var editCertificateSelect = FindCertificateSelect(cut);
        Assert.Equal(seed.InvalidCertificateId, editCertificateSelect.Instance.GetState(x => x.Value));
        Assert.DoesNotContain(
            cut.FindComponents<MudSelectItem<Guid?>>()
                .Where(option => option.Instance.Value == seed.InvalidCertificateId),
            option => option.Instance.Disabled);
        Assert.Single(cut.FindAll(".sf-modal__footer button"),
            button => button.TextContent.Trim() == "Disable");
    }

    [Fact]
    public async Task SigningPermissionsPage_CreateSearchesTypedPrincipalsAndGeneratesName()
    {
        await using var context = CreateAdminContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        var seed = SeedPermissionData(options);
        var service = AddPermissionFakes(context);
        var cut = context.Render<PermissionsPage>();

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create")
            .ClickAsync(new MouseEventArgs());
        var principalAutocomplete = FindPrincipalAutocomplete(cut);
        var search = principalAutocomplete.Instance.SearchFunc
            ?? throw new InvalidOperationException("Principal search was not configured.");

        async Task<IEnumerable<PermissionsPage.PrincipalOption>> SearchPrincipals(string term)
        {
            var pending = search(term, CancellationToken.None);
            return pending is null ? [] : await pending;
        }

        var user = Assert.Single(await SearchPrincipals("alice.local"));
        Assert.False(user.IsApiClient);
        Assert.Equal("Alice Example (alice.local)", user.DisplayLabel);
        Assert.Equal("User", user.GroupLabel);
        Assert.Empty(await SearchPrincipals("alice.disabled"));
        Assert.Empty(await SearchPrincipals("alice.rotated"));
        Assert.Empty(await SearchPrincipals("alice.disabled-realm"));
        var clientByUsername = Assert.Single(
            await SearchPrincipals("client.owner"),
            option => option.IsApiClient);
        Assert.StartsWith("CI Pipeline", clientByUsername.DisplayLabel);
        Assert.Contains("owner: Client Owner (client.owner)", clientByUsername.DisplayLabel);
        Assert.DoesNotContain("(client)", clientByUsername.DisplayLabel);
        var client = Assert.Single(
            await SearchPrincipals("API client"),
            option => option.IsApiClient);
        Assert.True(client.IsApiClient);
        Assert.Equal("Client", client.GroupLabel);
        Assert.DoesNotContain("(client)", client.DisplayLabel);
        Assert.Contains("owner: Client Owner (client.owner)", client.Label);
        var suggestions = await SearchPrincipals(string.Empty);
        Assert.Contains(suggestions, option => option.GroupLabel == "User" && option.ShowGroupHeading);
        Assert.Contains(suggestions, option => option.GroupLabel == "Client" && option.ShowGroupHeading);
        await cut.InvokeAsync(() => principalAutocomplete.Instance.ValueChanged.InvokeAsync(user));

        var certificateSelect = FindCertificateSelect(cut);
        await cut.InvokeAsync(() =>
            certificateSelect.Instance.ValueChanged.InvokeAsync(seed.ValidCertificateId));
        await cut.FindAll(".sf-dialog-card button")
            .Single(button => button.TextContent.Trim() == "Create")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("Permission granted successfully.", cut.Markup));
        Assert.Equal("Alice Example (alice.local) — Signing certificate", service.CreatedChange?.Name);
    }

    [Fact]
    public async Task SigningPermissionsPage_NoUsableCertificateBlocksCreateButEditCanDisableStalePermission()
    {
        await using var context = CreateAdminContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        var seed = SeedPermissionWithoutUsableCertificate(options);
        var service = AddPermissionFakes(context);
        var cut = context.Render<PermissionsPage>();

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("No usable token or certificate is available.", cut.Markup));
        Assert.True(cut.FindAll(".sf-dialog-card button")
            .Single(button => button.TextContent.Trim() == "Create").HasAttribute("disabled"));

        await cut.Find("button[aria-label='Close signing permission dialog']")
            .ClickAsync(new MouseEventArgs());
        var row = cut.FindAll("tbody tr")
            .Single(item => item.TextContent.Contains("Legacy User", StringComparison.Ordinal));
        await row.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
            Assert.Contains("You can still disable this permission.", cut.Markup));
        var certificateSelect = FindCertificateSelect(cut);
        Assert.Equal(seed.CertificateId, certificateSelect.Instance.GetState(x => x.Value));
        await cut.FindAll(".sf-modal__footer button")
            .Single(button => button.TextContent.Trim() == "Disable")
            .ClickAsync(new MouseEventArgs());
        await cut.Find("[role='dialog'][aria-label='Disable Permission']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Disable")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("Permission disabled successfully.", cut.Markup));
        Assert.Equal((seed.AssignmentId, false), Assert.Single(service.EnabledChanges));
        Assert.Null(service.UpdatedChange);
    }

    [Fact]
    public async Task SigningPermissionsPage_FilterBarUsesPrincipalAndNupkgSelects()
    {
        await using var context = CreateAdminContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        SeedPermissionData(options);
        AddPermissionFakes(context);

        var cut = context.Render<PermissionsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Alice Example", cut.Markup));
        Assert.Contains(cut.FindAll("th"), header => header.TextContent.Trim() == "NUPKG limit");

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Equal("true", cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .GetAttribute("aria-expanded")));

        Assert.DoesNotContain(cut.FindComponents<MudTextField<string>>(),
            field => field.Instance.Label == "Search");
        Assert.Single(cut.FindComponents<MudAutocomplete<PermissionsPage.PrincipalOption>>(),
            field => field.Instance.Label == "Principal");
        Assert.Single(cut.FindComponents<MudSelect<NupkgInnerLimitPolicy?>>(),
            select => select.Instance.Label == "NUPKG limit");

        var nupkgPolicy = cut.FindComponents<MudSelect<NupkgInnerLimitPolicy?>>()
            .Single(select => select.Instance.Label == "NUPKG limit");
        await cut.InvokeAsync(() => nupkgPolicy.Instance.ValueChanged.InvokeAsync(
            NupkgInnerLimitPolicy.Allow));
        cut.WaitForAssertion(() => Assert.Contains("No signing permissions match the selected filters.", cut.Markup));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Clear")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Alice Example", cut.Markup));
    }

    [Fact]
    public async Task SignPage_RequestFormOpensInTopRightModal_AndNeverPreselectsAPermission()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: false);
        UiRenderTestHelpers.AddConfiguration(context);
        context.Services.AddLogging();
        var options = UiRenderTestHelpers.AddDatabase(context);
        var userId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
        SeedSignablePermission(options, userId, out var permissionId);

        var authorization = new CoreUiSigningPermissionAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<ISigningPermissionAuthorizationService>(authorization));
        context.Services.Add(ServiceDescriptor.Singleton<ISessionAuthorizationGuard>(new CoreUiSessionAuthorizationGuard()));
        context.Services.Add(ServiceDescriptor.Singleton<IArtifactStorage>(new CoreUiArtifactStorage()));
        context.Services.Add(ServiceDescriptor.Singleton<IArtifactTypeDetector>(new CoreUiArtifactTypeDetector()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new CoreUiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<AuthenticationStateProvider>(
            new CoreUiAuthenticationStateProvider(userId)));
        authorization.Resolver = assignmentId => assignmentId == permissionId
            ? new SigningPermissionDecision(
                new SigningAssignment("Interactive permission"),
                new TokenCertificate(Guid.NewGuid(), "Interactive permission", CreateCertificateDer("CN=Interactive"), "aabb01"))
            : SigningPermissionDecision.Denied();

        var cut = context.Render<SignPage>();
        cut.WaitForAssertion(() => Assert.Contains("Jobs", cut.Markup));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "New")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='New Job']")));

        // The permission selector is explicit: the page never preselects one for the
        // user, and every authorized permission is offered as an option.
        var permissionSelect = cut.FindComponents<MudSelect<Guid?>>()
            .Single(select => select.Instance.Label == "Signing Permission");
        Assert.Null(permissionSelect.Instance.GetState(x => x.Value));
        Assert.Contains(
            permissionId,
            cut.FindComponents<MudSelectItem<Guid?>>().Select(option => option.Instance.Value));

        // API instructions remain available alongside the real owner-scoped job listing.
        Assert.Contains("href=\"/api-docs\"", cut.Markup);

        // Idle modal closes normally; results are reached through the details modal button.
        await cut.Find("button[aria-label='Close new job dialog']").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='New Job']")));
    }

    [Fact]
    public async Task TokensPage_KeepsRegistrationInventory_AndScopesKeyAccessToTheRegisteredToken()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var registeredTokenId = Guid.NewGuid();
        var retiredTokenId = Guid.NewGuid();
        using (var db = new SealForgeDbContext(options))
        {
            var currentLock = new KeyAccessState($"token:{registeredTokenId:N}", "Registered PKCS#11 Token");
            currentLock.SoftLock("PIN attempts exceeded.");
            var retiredLock = new KeyAccessState($"token:{retiredTokenId:N}", "Retired PKCS#11 Token");
            retiredLock.SoftLock("PIN attempts exceeded.");
            db.KeyAccessStates.AddRange(currentLock, retiredLock);
            db.SaveChanges();
        }

        var adminAuth = new CoreUiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new CoreUiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(
            new CoreUiTokenConfigurationService(registeredTokenId)));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(
            new CoreUiRuntimeConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(
            CoreUiHttp.SlotsClient(CoreUiHttp.EmptySlots))));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(
            CoreUiHttp.Client(new CoreUiHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(DetectedTokenStatus())
            })))));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CoreUiHttp.Client(), adminAuth)));

        var cut = context.Render<TokensPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-row")));

        var tokenRow = cut.Find("tbody tr");
        await tokenRow.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']")));

        // A registered token lock opens Security first; General also shows the
        // read-only certificate inventory.
        await cut.FindAll(".mud-tab").Single(tab => tab.TextContent.Contains("General"))
            .ClickAsync(new MouseEventArgs());
        var inventory = cut.Find(".sf-token-inventory");
        Assert.Contains("Certificates (2)", inventory.TextContent);
        Assert.Equal(2, inventory.QuerySelectorAll(".sf-token-certificate").Length);
        Assert.Contains("Signing certificate", inventory.TextContent);
        Assert.Contains("Backup certificate", inventory.TextContent);
        Assert.DoesNotContain(cut.FindAll(".mud-tab"), tab => tab.TextContent.Contains("Certificates"));

        // Key access shows the registered token's own lock only — never retired/historical locks.
        await cut.FindAll(".mud-tab").Single(tab => tab.TextContent.Contains("Security"))
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-key-states")));
        Assert.NotEmpty(cut.FindAll("table .sf-key-instance"));
        Assert.Equal($"token:{registeredTokenId:N}",
            cut.Find(".sf-key-instance").GetAttribute("title"));
        Assert.DoesNotContain($"token:{retiredTokenId:N}", cut.Markup);

        await cut.Find("button[aria-label='Close token details']").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='Token Details']")));
    }

    [Fact]
    public async Task SettingsPage_StaysASingleConfigForm_WithoutSyntheticListActions_AndEnglishCopy()
    {
        await using var context = CreateAdminContext();
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(
            new CoreUiRuntimeConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(
            CoreUiHttp.Client(new CoreUiHttpMessageHandler(request =>
                request.RequestUri?.AbsolutePath == "/api/v1/pkcs11-module-candidates"
                    ? new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = JsonContent.Create(new Pkcs11ModuleCandidatesResponse(
                            [],
                            DateTimeOffset.UtcNow))
                    }
                    : new HttpResponseMessage(HttpStatusCode.NotFound))))));

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));

        // A single configuration form is not a listing: no Add affordance.
        Assert.DoesNotContain(cut.FindAll("button"), button => button.TextContent.Trim() == "Create");

        var modulesCategory = cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "PKCS#11 Modules");
        await modulesCategory.ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Advanced: edit raw list", cut.Markup));
        Assert.DoesNotContain("zarfı", cut.Markup);
        Assert.DoesNotContain("Kapalı", cut.Markup);
    }

    [Theory]
    [InlineData(TokenSlotStatus.Operable, true)]
    [InlineData(TokenSlotStatus.PinRequired, true)]
    [InlineData(TokenSlotStatus.Error, false)]
    public async Task TokensWizard_AllowsPinProtectedInventoryWithoutPublicCertificates(TokenSlotStatus status, bool selectable)
    {
        await using var context = CreateAdminContext();
        UiRenderTestHelpers.AddDatabase(context);
        var candidate = new TokenSlotInfo(42, "PIN-protected token", "SERIAL-001", "Test vendor",
            "/usr/lib/pkcs11/vendor.so", status, Certificates: []);
        AddWizardServices(context, candidate, new WizardRegistrationService([]));
        var cut = context.Render<TokensPage>();
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-select")));
        var select = cut.Find("button.sf-token-wizard-select");
        Assert.Equal(!selectable, select.HasAttribute("disabled"));
        if (selectable)
        {
            await select.ClickAsync(new MouseEventArgs());
            Assert.False(cut.Find(".sf-token-wizard-scan-next").HasAttribute("disabled"));
            Assert.Contains("No public certificates detected", cut.Markup);
            Assert.DoesNotContain("No default certificate is selected", cut.Markup);
            await cut.Find(".sf-token-wizard-scan-next").ClickAsync(new MouseEventArgs());
            cut.WaitForAssertion(() => Assert.Contains("Provision the token PIN", cut.Markup));
        }
    }

    [Fact]
    public async Task TokensWizard_UsesHealthStyleMetadataAndCompactCertificateList()
    {
        await using var context = CreateAdminContext();
        UiRenderTestHelpers.AddDatabase(context);
        var candidate = new TokenSlotInfo(
            42,
            "Test token",
            "SERIAL-001",
            "Test vendor",
            "/usr/lib/pkcs11/vendor.so",
            TokenSlotStatus.Operable,
            Certificates:
            [
                new TokenCertificateInfo("ABC123", "Signing certificate"),
                new TokenCertificateInfo("DEF456", "Backup certificate")
            ]);
        AddWizardServices(context, candidate, new WizardRegistrationService([]));
        var cut = context.Render<TokensPage>();
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-select")));

        Assert.Single(cut.FindAll(".setup-stepper-nav"));
        Assert.Single(cut.FindAll(".sf-token-stepper-nav"));
        Assert.Empty(cut.FindAll(".sf-token-stepper-label"));

        await cut.Find(".sf-token-wizard-select").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Detected certificates (2)", cut.Markup));
        Assert.Contains("Token Label", cut.Markup);
        Assert.Contains("Serial number", cut.Markup);
        Assert.Equal(2, cut.FindAll(".sf-token-certificate").Count);
        Assert.Contains("Signing certificate", cut.Markup);
        Assert.Contains("ABC123", cut.Markup);
        Assert.Contains("Backup certificate", cut.Markup);
        Assert.Contains("DEF456", cut.Markup);
        Assert.DoesNotContain("No default certificate is selected", cut.Markup);
        Assert.DoesNotContain("Preparing", cut.Markup);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TokensWizard_PassesEncryptedPinToEnrollmentService(bool registrationSucceeds)
    {
        await using var context = CreateAdminContext();
        UiRenderTestHelpers.AddDatabase(context);
        var events = new List<string>();
        var registration = new WizardRegistrationService(events);
        var candidate = new TokenSlotInfo(42, "PIN-protected token", "SERIAL-001", "Test vendor",
            "/usr/lib/pkcs11/vendor.so", TokenSlotStatus.Operable, Certificates: []);
        var encrypted = new EncryptedPinBlob("test-key", "wrapped-test-key", "nonce", "ciphertext");
        context.JSInterop.Setup<bool>("SealForge.tokenPinHasInput", _ => true).SetResult(true);
        context.JSInterop.Setup<EncryptedPinBlob>("SealForge.encryptPinFromInput", _ => true).SetResult(encrypted);
        var pinClient = CoreUiHttp.Client(new CoreUiHttpMessageHandler(request =>
        {
            if (request.RequestUri?.AbsolutePath == "/api/v1/pin/public-key")
                return new(HttpStatusCode.OK) { Content = JsonContent.Create(
                    new PinPublicKeyResponse("test-key", "RSA-OAEP-256", 2048, "public-test-key")) };
            throw new Xunit.Sdk.XunitException("The wizard must pass the encrypted PIN to token enrollment.");
        }));
        registration.RegistrationSucceeds = registrationSucceeds;
        AddWizardServices(context, candidate, registration, pinClient);
        var cut = context.Render<TokensPage>();
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-select")));
        await cut.Find(".sf-token-wizard-select").ClickAsync(new MouseEventArgs());
        await cut.Find(".sf-token-wizard-scan-next").ClickAsync(new MouseEventArgs());
        await cut.Find(".sf-token-wizard-pin-next").ClickAsync(new MouseEventArgs());
        Assert.Empty(events);
        await cut.Find(".sf-token-wizard-save").ClickAsync(new MouseEventArgs());
        Assert.Equal(new[] { "enroll" }, events);
        Assert.Equal(encrypted, registration.SubmittedPin);
        if (!registrationSucceeds)
        {
            Assert.Contains(cut.FindAll(".mud-alert"),
                alert => alert.TextContent.Contains("The encrypted PIN could not be delivered to the worker."));
        }
    }

    private static void AddWizardServices(BunitContext context, TokenSlotInfo candidate,
        ITokenConfigurationService registration, HttpClient? pinClient = null)
    {
        context.Services.AddSingleton(registration);
        context.Services.AddSingleton<IRuntimeConfigurationService>(new CoreUiRuntimeConfigurationService());
        context.Services.AddSingleton(new WorkerTokenSlotsService(CoreUiHttp.SlotsClient(() =>
            new TokenSlotsResponse([candidate], [], DateTimeOffset.UtcNow, PcscDiagnosticStatus.Reachable))));
        context.Services.AddSingleton(new WorkerTokenStatusService(CoreUiHttp.Client(new CoreUiHttpMessageHandler(_ =>
            new(HttpStatusCode.OK) { Content = JsonContent.Create(DetectedTokenStatus()) }))));
        context.Services.AddSingleton(new WorkerPinSecretService(pinClient ?? CoreUiHttp.Client(),
            new CoreUiAdminAuthorizationService()));
    }

    private sealed class WizardRegistrationService(List<string> events) : ITokenConfigurationService
    {
        public bool RegistrationSucceeds { get; set; }
        public EncryptedPinBlob? SubmittedPin { get; private set; }
        public Task<TokenRegistration?> GetRegistrationAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<TokenRegistration?>(null);
        public Task<TokenConfigurationResult> RegisterAsync(TokenSlotInfo token, TokenOperationalSettings settings,
            EncryptedPinBlob encryptedPin, CancellationToken cancellationToken = default)
        {
            events.Add("enroll");
            SubmittedPin = encryptedPin;
            return Task.FromResult(RegistrationSucceeds ? TokenConfigurationResult.Success()
                : TokenConfigurationResult.Failure("The encrypted PIN could not be delivered to the worker."));
        }
        public Task<TokenConfigurationResult> UpdateSettingsAsync(Guid expectedRegistrationId,
            TokenOperationalSettings originalSettings, TokenOperationalSettings settings,
            CancellationToken cancellationToken = default) => Task.FromResult(TokenConfigurationResult.Success());
        public Task<TokenConfigurationResult> ReplacePinAsync(Guid expectedRegistrationId, EncryptedPinBlob encryptedPin,
            CancellationToken cancellationToken = default) => Task.FromResult(TokenConfigurationResult.Success());
        public Task<TokenConfigurationResult> RemoveAsync(Guid expectedRegistrationId, CancellationToken cancellationToken = default)
            => Task.FromResult(TokenConfigurationResult.Success());
        public Task<TokenConfigurationResult> ReEnableKeyAccessAsync(Guid keyAccessStateId,
            string confirmationPhrase, CancellationToken cancellationToken = default)
            => Task.FromResult(TokenConfigurationResult.Success());
    }

    // ── helpers ─────────────────────────────────────────────

    private static BunitContext CreateAdminContext()
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(
            new CoreUiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new CoreUiAuditService()));
        return context;
    }

    private static CoreUiSigningAssignmentManagementService AddPermissionFakes(BunitContext context)
    {
        var service = new CoreUiSigningAssignmentManagementService();
        context.Services.Add(ServiceDescriptor.Singleton<ISigningAssignmentManagementService>(
            service));
        return service;
    }

    private static IRenderedComponent<MudSelect<Guid?>> FindCertificateSelect(
        IRenderedComponent<PermissionsPage> cut)
        => cut.FindComponents<MudSelect<Guid?>>()
            .Single(select => select.Instance.Label == "Certificate");

    private static IRenderedComponent<MudAutocomplete<PermissionsPage.PrincipalOption>>
        FindPrincipalAutocomplete(IRenderedComponent<PermissionsPage> cut) =>
        cut.FindComponents<MudAutocomplete<PermissionsPage.PrincipalOption>>()
            .Single(autocomplete => autocomplete.Instance.Label == "User or client *");

    private static PermissionSeed SeedPermissionData(DbContextOptions<SealForgeDbContext> options)
    {
        using var db = new SealForgeDbContext(options);
        var token = new RegisteredToken(42, "/usr/lib/pkcs11/vendor.so", "Registered token", "SERIAL-001", "Test vendor");
        var validCertificate = new TokenCertificate(
            token.Id, "Signing certificate", CreateCertificateDer("CN=Signing certificate"), "aabb01");
        var invalidCertificate = new TokenCertificate(
            token.Id,
            "Backup certificate",
            CreateCertificateDer("CN=Backup certificate", "1.3.6.1.5.5.7.3.1"),
            "ccdd02");
        db.RegisteredTokens.Add(token);
        db.TokenCertificates.AddRange(validCertificate, invalidCertificate);

        var localRealm = new AuthRealm("Local", AuthRealmProviderType.Local);
        var ldapRealm = new AuthRealm("Corp LDAP", AuthRealmProviderType.Ldap);
        var user = new User("Alice Example");
        user.AddIdentity(new UserIdentity("alice.ldap", ldapRealm, "cn=alice", isLdap: true));
        user.AddIdentity(new UserIdentity("alice.local", localRealm, "password-hash"));
        var disabledIdentity = new UserIdentity("alice.disabled", localRealm, "password-hash");
        disabledIdentity.SetEnabled(false);
        user.AddIdentity(disabledIdentity);
        var deletedIdentity = new UserIdentity("alice.rotated", localRealm, "password-hash");
        deletedIdentity.Delete();
        user.AddIdentity(deletedIdentity);
        var disabledRealm = new AuthRealm("Disabled LDAP", AuthRealmProviderType.Ldap);
        disabledRealm.SetEnabled(false);
        user.AddIdentity(new UserIdentity("alice.disabled-realm", disabledRealm, "cn=alice", isLdap: true));
        var clientOwner = new User("Client Owner");
        clientOwner.AddIdentity(new UserIdentity("client.owner", localRealm, "password-hash"));
        var apiClient = new ApiClient("CI Pipeline", "ci-pipe-01", "hash-ci");
        apiClient.AssignOwner(clientOwner.Id);
        db.AuthRealms.AddRange(localRealm, ldapRealm, disabledRealm);
        db.Users.AddRange(user, clientOwner);
        db.ApiClients.Add(apiClient);

        // The editable permission points at the non-code-signing certificate on
        // purpose: the row's own certificate must stay selectable on edit even
        // though fresh grants would disable it.
        var userPermission = new SigningAssignment("Sample permission");
        userPermission.Configure("Sample permission", user.Id, null, invalidCertificate.Id, enabled: true);
        var apiPermission = new SigningAssignment("CI pipeline permission");
        apiPermission.Configure("CI pipeline permission", null, apiClient.Id, validCertificate.Id, enabled: false);
        db.SigningAssignments.AddRange(userPermission, apiPermission);
        db.SaveChanges();

        return new PermissionSeed(
            validCertificate.Id,
            invalidCertificate.Id,
            token.Id,
            user.Id,
            invalidCertificate.Thumbprint);
    }

    private static PermissionSeedWithoutUsableCertificateSeed SeedPermissionWithoutUsableCertificate(
        DbContextOptions<SealForgeDbContext> options)
    {
        using var db = new SealForgeDbContext(options);
        var token = new RegisteredToken(42, "/usr/lib/pkcs11/vendor.so", "Legacy token", "SERIAL-OLD", "Test vendor");
        var certificate = new TokenCertificate(
            token.Id,
            "Legacy certificate",
            CreateCertificateDer("CN=Legacy certificate", "1.3.6.1.5.5.7.3.1"),
            "ddeeff");
        var user = new User("Legacy User");
        db.AddRange(token, certificate, user);

        var assignment = new SigningAssignment("Legacy permission");
        assignment.Configure("Legacy permission", user.Id, null, certificate.Id, enabled: true);
        db.SigningAssignments.Add(assignment);
        db.SaveChanges();

        return new PermissionSeedWithoutUsableCertificateSeed(certificate.Id, assignment.Id);
    }

    private static void SeedSignablePermission(
        DbContextOptions<SealForgeDbContext> options,
        Guid signerUserId,
        out Guid permissionId)
    {
        using var db = new SealForgeDbContext(options);
        var token = new RegisteredToken(42, "/usr/lib/pkcs11/vendor.so", "Registered token", "SERIAL-001", "Test vendor");
        var certificate = new TokenCertificate(
            token.Id, "Interactive permission", CreateCertificateDer("CN=Interactive permission"), "eeff03");
        db.RegisteredTokens.Add(token);
        db.TokenCertificates.Add(certificate);

        var permission = new SigningAssignment("Interactive permission");
        permission.Configure("Interactive permission", signerUserId, null, certificate.Id, enabled: true);
        db.SigningAssignments.Add(permission);
        db.SaveChanges();
        permissionId = permission.Id;
    }

    private static byte[] CreateCertificateDer(string subject, string ekuOid = "1.3.6.1.5.5.7.3.3")
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new(ekuOid) },
            true));
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));
        return certificate.RawData;
    }

    private static HardwareTokenStatusResponse DetectedTokenStatus() => new(
        HardwareTokenStatus.Detected,
        ModuleConfigured: true,
        ModuleAvailable: true,
        ConfigurationComplete: true,
        TokenDetected: true,
        TokenLabel: "Registered token",
        TokenSerialNumber: "SERIAL-001",
        TokenCertificateThumbprints: [],
        PinSecretFileConfigured: true,
        PinSecretFileExists: true,
        PinSecretFileReadable: true,
        PinSecretFileOwnerOnly: true,
        PinSecretFileHasContent: true,
        Message: "Token ready",
        CheckedAtUtc: DateTimeOffset.UtcNow,
        PinConfigured: true,
        PinStorageMode: "encrypted-blob",
        EncryptedPinBlobPresent: true,
        PinPersistenceEnabled: true,
        ToolsReady: true,
        TimestampReachable: true,
        Pkcs11Module: new(Pkcs11ModuleState.Loaded, null, null),
        Token: new(HardwareTokenState.TokenPresent, "Registered token", "SERIAL-001", null),
        SigningReadiness: new(SigningReadinessState.Ready, null, "Ready"));

    private sealed record PermissionSeed(
        Guid ValidCertificateId,
        Guid InvalidCertificateId,
        Guid TokenId,
        Guid UserId,
        string InvalidCertificateThumbprint);
    private sealed record PermissionSeedWithoutUsableCertificateSeed(Guid CertificateId, Guid AssignmentId);

    // ── fixtures ────────────────────────────────────────────

    private sealed class CoreUiAdminAuthorizationService : IAdminActionAuthorizationService
    {
        public Task<AdminActionAuthorization> GetCurrentAsync() => Task.FromResult(new AdminActionAuthorization
        {
            IsAdmin = true,
            IsMfaAuthenticated = true,
            IsMfaFresh = true,
            AdminUserId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        });
    }

    private sealed class CoreUiAuditService : IAuditService
    {
        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }

    private sealed class CoreUiSigningAssignmentManagementService : ISigningAssignmentManagementService
    {
        public SigningAssignmentChange? CreatedChange { get; private set; }
        public SigningAssignmentChange? UpdatedChange { get; private set; }
        public List<(Guid AssignmentId, bool Enabled)> EnabledChanges { get; } = [];

        public Task<SigningAssignmentManagementResult> CreateAsync(
            SigningAssignmentChange change,
            CancellationToken cancellationToken = default)
        {
            CreatedChange = change;
            return Task.FromResult(SigningAssignmentManagementResult.Success(Guid.NewGuid(), true));
        }

        public Task<SigningAssignmentManagementResult> UpdateAsync(
            Guid assignmentId,
            SigningAssignmentChange change,
            CancellationToken cancellationToken = default)
        {
            UpdatedChange = change;
            return Task.FromResult(SigningAssignmentManagementResult.Success(assignmentId, true));
        }

        public Task<SigningAssignmentManagementResult> SetEnabledAsync(
            Guid assignmentId,
            bool enabled,
            CancellationToken cancellationToken = default)
        {
            EnabledChanges.Add((assignmentId, enabled));
            return Task.FromResult(SigningAssignmentManagementResult.Success(assignmentId, true));
        }

        public Task<SigningAssignmentManagementResult> DeleteAsync(
            Guid assignmentId,
            CancellationToken cancellationToken = default)
            => Task.FromResult(SigningAssignmentManagementResult.Success(assignmentId, true));
    }

    private sealed class CoreUiTokenConfigurationService : ITokenConfigurationService
    {
        private readonly Guid _registeredTokenId;

        public CoreUiTokenConfigurationService(Guid registeredTokenId) => _registeredTokenId = registeredTokenId;

        public Task<TokenRegistration?> GetRegistrationAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<TokenRegistration?>(new TokenRegistration(
                _registeredTokenId,
                42,
                "Registered token",
                "/usr/lib/pkcs11/vendor.so",
                 "SERIAL-001",
                 "Test vendor",
                 string.Empty,
                 false,
                new[]
                {
                    new TokenCertificateInfo("AAAA111122223333444455556666777788889999", "Signing certificate", KeyId: "aabb01"),
                    new TokenCertificateInfo("BBBB111122223333444455556666777788889999", "Backup certificate", KeyId: "ccdd02")
                }));

        public Task<TokenConfigurationResult> RegisterAsync(
            TokenSlotInfo token,
            TokenOperationalSettings settings,
            EncryptedPinBlob encryptedPin,
            CancellationToken cancellationToken = default)
            => Task.FromResult(TokenConfigurationResult.Success());

        public Task<TokenConfigurationResult> UpdateSettingsAsync(Guid expectedRegistrationId,
            TokenOperationalSettings originalSettings, TokenOperationalSettings settings,
            CancellationToken cancellationToken = default) => Task.FromResult(TokenConfigurationResult.Success());
        public Task<TokenConfigurationResult> ReplacePinAsync(Guid expectedRegistrationId, EncryptedPinBlob encryptedPin,
            CancellationToken cancellationToken = default) => Task.FromResult(TokenConfigurationResult.Success());
        public Task<TokenConfigurationResult> RemoveAsync(Guid expectedRegistrationId, CancellationToken cancellationToken = default)
            => Task.FromResult(TokenConfigurationResult.Success());
        public Task<TokenConfigurationResult> ReEnableKeyAccessAsync(Guid keyAccessStateId,
            string confirmationPhrase, CancellationToken cancellationToken = default)
            => Task.FromResult(TokenConfigurationResult.Success());
    }

    private sealed class CoreUiRuntimeConfigurationService : IRuntimeConfigurationService
    {
        public RuntimeConfigurationSnapshot Current { get; private set; } = RuntimeConfigurationSnapshot.Defaults;

        public Task<RuntimeConfigurationSnapshot> RefreshAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(Current);

        public Task<RuntimeConfigurationChange> SetValueAsync(
            string key,
            string value,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new RuntimeConfigurationChange(key, string.Empty, value, true));
    }

    private sealed class CoreUiSigningPermissionAuthorizationService : ISigningPermissionAuthorizationService
    {
        public Func<Guid, SigningPermissionDecision> Resolver { get; set; } =
            _ => SigningPermissionDecision.Denied();

        public Task<SigningPermissionDecision> AuthorizeAsync(
            Guid assignmentId,
            Guid? userId,
            Guid? apiClientId,
            CancellationToken cancellationToken = default)
            => Task.FromResult(Resolver(assignmentId));

        public Task<SigningPermissionDecision> AuthorizeJobAsync(
            SigningJob job,
            CancellationToken cancellationToken = default)
            => Task.FromResult(SigningPermissionDecision.Denied());
    }

    private sealed class CoreUiSessionAuthorizationGuard : ISessionAuthorizationGuard
    {
        public Task<SessionGuardResult> AuthorizeAsync(
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new SessionGuardResult(true, null));

        public Task<SessionGuardResult> AuthorizeAsync(
            ClaimsPrincipal principal,
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new SessionGuardResult(true, null));
    }

    private sealed class CoreUiArtifactStorage : IArtifactStorage
    {
        public Task<string> StoreAsync(string sourcePath, string category, CancellationToken cancellationToken = default)
            => Task.FromResult("artifact-reference");

        public Task<string> StoreInputAsync(Stream stream, string fileName, CancellationToken cancellationToken = default)
            => Task.FromResult("artifact-reference");

        public Task<string> PrepareForProcessingAsync(string artifactReference, CancellationToken cancellationToken = default)
            => Task.FromResult(Path.GetTempFileName());

        public Task<Stream> RetrieveAsync(string artifactReference, CancellationToken cancellationToken = default)
            => Task.FromResult<Stream>(new MemoryStream());

        public Task DeleteAsync(string artifactReference, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task DeleteInputAsync(string inputPath, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task<long> GetAvailableFreeSpaceAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(long.MaxValue);
    }

    private sealed class CoreUiArtifactTypeDetector : IArtifactTypeDetector
    {
        public Task<ArtifactTypeDetectionResult> DetectAsync(
            string fileName,
            Stream contentStream,
            CancellationToken cancellationToken = default)
            => Task.FromResult(ArtifactTypeDetectionResult.Success(ArtifactType.Exe));
    }

    private sealed class CoreUiAuthenticationStateProvider : AuthenticationStateProvider
    {
        private readonly AuthenticationState _state;

        public CoreUiAuthenticationStateProvider(Guid userId)
            => _state = new AuthenticationState(new ClaimsPrincipal(new ClaimsIdentity(
                new[]
                {
                    new Claim(ClaimTypes.NameIdentifier, userId.ToString()),
                    new Claim(ClaimTypes.Name, "Interactive User")
                },
                "Test")));

        public override Task<AuthenticationState> GetAuthenticationStateAsync() => Task.FromResult(_state);
    }

    private sealed class CoreUiHttpMessageHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;

        public CoreUiHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage>? handler = null)
            => _handler = handler ?? (_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
            => Task.FromResult(_handler(request));
    }

    private static class CoreUiHttp
    {
        public static HttpClient Client(HttpMessageHandler? handler = null)
            => new(handler ?? new CoreUiHttpMessageHandler()) { BaseAddress = new Uri("http://localhost/") };

        public static HttpClient SlotsClient(Func<TokenSlotsResponse> responseFactory)
            => Client(new CoreUiHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(responseFactory())
            }));

        public static TokenSlotsResponse EmptySlots()
            => new([], [], DateTimeOffset.UtcNow, PcscDiagnosticStatus.Reachable);
    }
}
