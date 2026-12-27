using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;
using MudBlazor;
using MudBlazor.Extensions;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Components.Pages.Admin;
using SealForge.Web.Components.Pages.Admin.Health;
using SealForge.Web.HealthChecks;
using SealForge.Web.Services;
using SealForge.Web.Ui;
using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using HealthPage = SealForge.Web.Components.Pages.Admin.Health.Index;
using TokensPage = SealForge.Web.Components.Pages.Admin.Tokens.Index;

namespace SealForge.Tests;

public sealed class HardwareTokenStatusUiContractTests
{
    [Fact]
    public async Task HardwareTokenStatusCard_ContainsContract()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var tokenService = new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())));
        context.Services.Add(ServiceDescriptor.Singleton(tokenService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<HardwareTokenStatusCard>();
        cut.WaitForAssertion(() => Assert.Contains("Hardware Token Status", cut.Markup));

        Assert.Contains("Token label", cut.Markup);
        Assert.Contains("Serial number", cut.Markup);
        // The full certificate inventory is rendered; no single certificate is
        // selected or matched.
        Assert.Contains("Token certificate thumbprint", cut.Markup);
        Assert.Contains("ABC123", cut.Markup);
        Assert.Contains("Token PIN configuration", cut.Markup);
        Assert.Contains("Save encrypted PIN", cut.Markup);

        await using var unavailableContext = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(unavailableContext, isAdmin: true);
        var unavailableAdminAuth = new UiAdminAuthorizationService();
        unavailableContext.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(unavailableAdminAuth));
        unavailableContext.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        unavailableContext.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(HardwareTokenStatusResponse.Unavailable("No token found."))))));
        unavailableContext.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(
            CreateClient(), unavailableAdminAuth)));
        var unavailableCut = unavailableContext.Render<HardwareTokenStatusCard>();
        unavailableCut.WaitForAssertion(() => Assert.Contains("No token found.", unavailableCut.Markup));
    }

    [Fact]
    public async Task AdminHealthTokenModal_UsesStructuredStatesAndRequiredRows()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var rows = new List<DetailItem>
        {
            new("Signing readiness", "Ready"),
            new("Token", "Detected"),
            new("Token label", "Test token"),
            new("Token serial", "SERIAL-001"),
            new("Certificate thumbprint configuration", "Match"),
            new("PIN secret", "Configured"),
            new("Timestamp URL", "https://tsa.example"),
            new("Locked key access", "1 locked"),
            new("Last checked", "just now")
        };

        var provider = context.Render<MudDialogProvider>();
        var parameters = new DialogParameters<HealthCardDetailsDialog>
        {
            { component => component.CardType, "token" },
            { component => component.Title, "Token" },
            { component => component.StatusLabel, "Healthy" },
            { component => component.StatusColor, Color.Success },
            { component => component.DetailItems, rows },
            { component => component.LockedInstances, [new LockedInstanceDetail("worker-1", "just now")] }
        };
        await context.Services.GetRequiredService<IDialogService>()
            .ShowAsync<HealthCardDetailsDialog>("Token", parameters);
        provider.WaitForAssertion(() => Assert.Contains("Signing readiness", provider.Markup));

        foreach (var row in rows)
            Assert.Contains(row.Label, provider.Markup);
        Assert.DoesNotContain("PKCS#11 module", provider.Markup);
        Assert.DoesNotContain("Read-only", provider.Markup);
        Assert.Contains("sf-health-locked-list", provider.Markup);
        Assert.DoesNotContain("Jsign", provider.Markup);
        Assert.DoesNotContain("Signing certificate", provider.Markup);
    }

    [Fact]
    public async Task HealthDetailsDialog_RendersLockedInstances()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var provider = context.Render<MudDialogProvider>();
        var parameters = new DialogParameters<HealthCardDetailsDialog>
        {
            { component => component.CardType, "token" },
            { component => component.Title, "Token" },
            { component => component.StatusLabel, "Warning" },
            { component => component.StatusColor, Color.Warning },
            { component => component.DetailItems,
                [new DetailItem("PIN secret", "Unavailable")] },
            { component => component.LockedInstances,
                [new LockedInstanceDetail("worker-a", "2026-08-08 10:00 UTC")] }
        };
        await context.Services.GetRequiredService<IDialogService>()
            .ShowAsync<HealthCardDetailsDialog>("Token", parameters);
        provider.WaitForAssertion(() => Assert.Contains("Locked key access details", provider.Markup));

        Assert.Contains("PIN secret", provider.Markup);
        Assert.Contains("worker-a", provider.Markup);
        Assert.Contains("2026-08-08 10:00 UTC", provider.Markup);
    }

    [Fact]
    public async Task TokensPage_AlwaysRendersSingleTokenAddButtonAndThreeStepAutoScanWizard()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<TokensPage>();
        Assert.Single(cut.FindAll("button"), b => b.TextContent.Trim() == "Add");
        Assert.Contains("Add Token", cut.Markup);

        await cut.FindAll("button").Single(b => b.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-scan-status")));

        foreach (var step in new[] { "Scan &amp; Select", "PIN", "Verify &amp; Save" })
            Assert.Contains(step, cut.Markup);
        cut.WaitForAssertion(() => Assert.Contains("Listening...", cut.Markup));
        Assert.DoesNotContain("Last scan failed — retrying", cut.Markup);
        Assert.DoesNotContain("Preparing...", cut.Markup);
        Assert.DoesNotMatch(@"\d{2}:\d{2}:\d{2}", cut.Find(".sf-token-wizard-scan-status").TextContent);
    }

    [Fact]
    public async Task TokensPage_RendersTableRowWhenSelectionPersisted()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));

        var tokenConfig = TokenConfigurationWithRegistration(
            tokenLabel: "TestToken",
            certificateLabel: "TestCert",
            sourceLib: "/usr/lib/pkcs11/libtoken.so");
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(tokenConfig));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var tokenStatusService = new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())));
        context.Services.Add(ServiceDescriptor.Singleton(tokenStatusService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));

        var cut = context.Render<TokensPage>();

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-row")));

        await cut.Find(".sf-token-pin-state").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']")));
        Assert.Equal(1, cut.FindComponent<MudTabs>().Instance.GetState(state => state.ActivePanelIndex));
        await cut.Find("button[aria-label='Close token details']").ClickAsync(new MouseEventArgs());

        await cut.Find(".sf-token-key-access-state").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']")));
        Assert.Equal(2, cut.FindComponent<MudTabs>().Instance.GetState(state => state.ActivePanelIndex));
        await cut.Find("button[aria-label='Close token details']").ClickAsync(new MouseEventArgs());

        // Row content — two-line cell: token label + available certificate count
        Assert.Contains("TestToken", cut.Markup);
        Assert.Contains("1 certificate(s) available", cut.Markup);
        Assert.Contains("/usr/lib/pkcs11/libtoken.so", cut.Markup);

        // PIN chip — provisioned, opens Signing.
        var pinChip = cut.Find(".sf-token-pin-state");
        Assert.Contains("Provisioned", pinChip.TextContent);
        Assert.Equal("Open Signing details: Provisioned", pinChip.GetAttribute("aria-label"));

        // Key access chip — healthy (no locked states in DB), opens Security.
        var keyAccessChip = cut.Find(".sf-token-key-access-state");
        Assert.Contains("Healthy", keyAccessChip.TextContent);
        Assert.Equal("Open Security details: Healthy", keyAccessChip.GetAttribute("aria-label"));

        // Details button present
        Assert.Single(cut.FindAll(".sf-token-table button"), b => b.TextContent.Trim() == "Details");

        // Empty state NOT rendered when selection exists
        Assert.Empty(cut.FindAll(".sf-token-empty"));
    }

    [Fact]
    public async Task TokensPage_RendersTurkishStateLabelsWhenUiCultureIsTurkish()
    {
        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("tr");
        try
        {
            await using var context = UiRenderTestHelpers.CreateContext();
            UiRenderTestHelpers.SetUser(context, isAdmin: true);
            UiRenderTestHelpers.AddDatabase(context);
            var adminAuth = new UiAdminAuthorizationService();
            context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
            context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
            var tokenConfig = TokenConfigurationWithRegistration(
                tokenLabel: "TestToken",
                certificateLabel: "TestCert",
                sourceLib: "/usr/lib/pkcs11/libtoken.so");
            context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(tokenConfig));
            context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));
            var tokenStatusService = new WorkerTokenStatusService(
                CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())));
            context.Services.Add(ServiceDescriptor.Singleton(tokenStatusService));
            context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));
            context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));

            var cut = context.Render<TokensPage>();

            cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-row")));
            var pinChip = cut.Find(".sf-token-pin-state");
            Assert.Contains("Tanımlandı", pinChip.TextContent);
            Assert.Equal("İmzalama ayrıntılarını aç: Tanımlandı", pinChip.GetAttribute("aria-label"));
            var keyAccessChip = cut.Find(".sf-token-key-access-state");
            Assert.Contains("Sağlıklı", keyAccessChip.TextContent);
            Assert.Equal("Güvenlik ayrıntılarını aç: Sağlıklı", keyAccessChip.GetAttribute("aria-label"));
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public async Task TokensPage_RendersEmptyStateWhenNoSelection()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));

        var cut = context.Render<TokensPage>();

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-empty")));

        Assert.Equal(
            "No signing token is registered. Use Add Token to connect and enroll one.",
            cut.Find(".sf-token-empty .sf-empty-state").TextContent.Trim());
    }

    [Fact]
    public async Task TokensPage_DetailsOpensModalWithTabsAndGeneralContent()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));

        var tokenConfig = TokenConfigurationWithRegistration(
            tokenLabel: "TestToken",
            certificateLabel: "TestCert",
            sourceLib: "/usr/lib/pkcs11/libtoken.so");
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(tokenConfig));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var tokenStatusService = new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())));
        context.Services.Add(ServiceDescriptor.Singleton(tokenStatusService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));

        var cut = context.Render<TokensPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-table button"),
            b => b.TextContent.Trim() == "Details"));

        // Click Details → opens modal
        await cut.FindAll(".sf-token-table button").Single(b => b.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']")));

        // Modal tabs present
        Assert.Single(cut.FindAll(".sf-token-details-tabs"));
        Assert.Single(cut.FindAll("button[aria-label='Close token details']"));

        // General tab content — informational token metadata only.
        Assert.Contains("Token Details", cut.Markup);
        Assert.Contains("/usr/lib/pkcs11/libtoken.so", cut.Markup);
        Assert.Contains("Provisioned", cut.Find(".sf-token-details-general").TextContent);
        Assert.Empty(cut.FindAll(".sf-token-details-general .mud-chip"));

        // The compact certificate inventory is part of General; no separate tab or default-selection copy remains.
        var inventory = cut.Find(".sf-token-details-general .sf-token-inventory");
        Assert.Contains("Certificates (1)", inventory.TextContent);
        Assert.Contains("TestCert", inventory.TextContent);
        Assert.Contains(RegistrationThumbprintSha1, inventory.TextContent);
        Assert.DoesNotContain(cut.FindAll(".mud-tab"), tab => tab.TextContent.Contains("Certificates"));
        Assert.DoesNotContain("No certificate is selected by default", cut.Markup);

        // Security tab carries key access and token removal.
        Assert.Contains("Security", cut.Markup);

        // Switch to Security tab → shows empty state (no key states in DB)
        var keyAccessTab = cut.FindAll(".mud-tab").FirstOrDefault(t => t.TextContent.Contains("Security"));
        Assert.NotNull(keyAccessTab);
        await keyAccessTab!.ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains(
            "No token key access states found.",
            cut.Find(".sf-token-details-key-access").TextContent));
    }

    [Fact]
    public async Task TokensPage_KeyAccessTabShowsCompactStateAndDismissibleReEnableModal()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var dbOptions = UiRenderTestHelpers.AddDatabase(context);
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
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));

        var tokenConfig = TokenConfigurationWithRegistration(
            tokenLabel: "TestToken",
            certificateLabel: "TestCert",
            sourceLib: "/usr/lib/pkcs11/libtoken.so");

        // Key access states are keyed to the registered token identity
        // (token:<RegisteredTokenId:N>) — a foreign key never surfaces here.
        SeedLockedKeyState(dbOptions, tokenConfig.Registration!.Id);

        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(tokenConfig));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var tokenStatusService = new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())));
        context.Services.Add(ServiceDescriptor.Singleton(tokenStatusService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));

        var cut = context.Render<TokensPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-table button"),
            b => b.TextContent.Trim() == "Details"));

        // Key access chip should show Soft-locked (not Healthy) because of locked state in DB
        var keyAccessChip = cut.Find(".sf-token-key-access-state");
        Assert.Contains("Soft-locked", keyAccessChip.TextContent);
        Assert.DoesNotContain("1 locked", cut.Find(".sf-token-table tbody tr").TextContent);

        // Click Details → opens modal (default tab = Key access for soft-locked)
        await cut.FindAll(".sf-token-table button").Single(b => b.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']")));

        // Key access tab content — states table renders
        Assert.Single(cut.FindAll(".sf-token-key-states"));
        var keyStateCells = cut.Find(".sf-token-key-states tbody tr").QuerySelectorAll("td");
        Assert.Equal(5, keyStateCells.Length);
        Assert.Equal(
            new[] { "Key Instance", "Sanitized Summary", "Locked At", "Re-enabled By", "Action" },
            cut.FindAll(".sf-token-key-states thead th").Select(header => header.TextContent.Trim()));
        Assert.DoesNotContain("TestToken", cut.Find(".sf-token-key-states").TextContent);
        Assert.DoesNotContain("Can Sign", cut.Find(".sf-token-key-states").TextContent);
        Assert.DoesNotContain("Available", cut.Find(".sf-token-key-states").TextContent);
        Assert.Equal($"token:{tokenConfig.Registration!.Id:N}",
            cut.Find(".sf-key-instance").GetAttribute("title"));
        Assert.Contains("1 locked", cut.Find(".sf-token-key-summary").TextContent);
        Assert.DoesNotContain(cut.FindAll(".sf-token-table button"),
            button => button.TextContent.Trim() == "Review");

        // Review opens a dismissible re-enable modal without repeating the token label.
        Assert.Single(cut.FindAll(".sf-token-key-states button"),
            b => b.TextContent.Trim() == "Review");

        // Closing review without action leaves the key locked and creates no audit event.
        await cut.FindAll(".sf-token-key-states button").Single(b => b.TextContent.Trim() == "Review")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-reenable-card")));
        Assert.Contains("Re-enable Token", cut.Find(".sf-token-reenable-card").TextContent);
        Assert.DoesNotContain("TestToken", cut.Find(".sf-token-reenable-card").TextContent);
        Assert.DoesNotContain("MFA session is stale", cut.Find(".sf-token-reenable-card").TextContent);
        await cut.Find("button[aria-label='Close re-enable token dialog']").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll(".sf-token-reenable-card")));
        using (var db = new SealForgeDbContext(dbOptions))
            Assert.Empty(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));

        await cut.FindAll(".sf-token-key-states button").Single(b => b.TextContent.Trim() == "Review")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-reenable-card")));

        // Cancel also closes without mutating the key.
        Assert.Contains(KeyAccessState.ReEnableConfirmationPhrase, cut.Markup);
        await cut.Find(".sf-token-reenable-cancel").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll(".sf-token-reenable-card")));
        using (var db = new SealForgeDbContext(dbOptions))
            Assert.Empty(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));
    }

    [Fact]
    public async Task TokensPage_SecurityTabShowsPinAndRemoveTwoStep()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));

        var tokenConfig = TokenConfigurationWithRegistration(
            tokenLabel: "TestToken",
            certificateLabel: "TestCert",
            sourceLib: "/usr/lib/pkcs11/libtoken.so");
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(tokenConfig));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var tokenStatusService = new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())));
        context.Services.Add(ServiceDescriptor.Singleton(tokenStatusService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));

        var cut = context.Render<TokensPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-table button"),
            b => b.TextContent.Trim() == "Details"));

        // Open Details modal
        await cut.FindAll(".sf-token-table button").Single(b => b.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']")));

        // Switch to Security tab by clicking it
        var securityTab = cut.FindAll(".mud-tab").FirstOrDefault(t => t.TextContent.Contains("Security"));
        Assert.NotNull(securityTab);
        await securityTab!.ClickAsync(new MouseEventArgs());

        // Security tab content: key access state and token removal.
        Assert.Single(cut.FindAll(".sf-token-details-key-access"));
        Assert.Contains("Remove token", cut.Markup);

        // PIN replacement lives with the signing configuration.
        await cut.FindAll(".mud-tab").Single(tab => tab.TextContent.Contains("Signing"))
            .ClickAsync(new MouseEventArgs());
        var signingContent = cut.Find(".sf-token-details-signing");
        Assert.DoesNotContain("Signing configuration", signingContent.TextContent);
        Assert.DoesNotContain("(optional)", signingContent.TextContent);
        Assert.DoesNotContain("Replace token PIN", signingContent.TextContent);
        Assert.DoesNotContain("leave blank to block signing", signingContent.TextContent);
        Assert.Contains("Timestamp authority URL", signingContent.TextContent);
        Assert.True(signingContent.InnerHtml.IndexOf("token-pin-input", StringComparison.Ordinal) <
                    signingContent.InnerHtml.IndexOf("PIN lifetime", StringComparison.Ordinal));
        Assert.Single(signingContent.QuerySelectorAll("button[aria-label='Save timestamp authority']"));
        Assert.Single(signingContent.QuerySelectorAll("button[aria-label='Edit PIN']"));

        // PIN lifetime writes through immediately; no separate save step.
        var lifetime = cut.FindComponents<MudSelect<PinPersistenceMode>>()
            .Single(select => select.Instance.Label == "PIN lifetime");
        await cut.InvokeAsync(() =>
            lifetime.Instance.ValueChanged.InvokeAsync(PinPersistenceMode.AcrossRestarts));
        cut.WaitForAssertion(() => Assert.Single(tokenConfig.SettingsUpdates));
        Assert.True(tokenConfig.SettingsUpdates[0].PinPersist);

        // Click Remove → opens a separate confirmation dialog.
        await cut.FindAll(".mud-tab").Single(tab => tab.TextContent.Contains("Security"))
            .ClickAsync(new MouseEventArgs());
        await cut.FindAll(".sf-token-details-key-access button")
            .Single(b => b.TextContent.Trim() == "Remove token")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
            Assert.Single(cut.FindAll("[role='dialog'][aria-label='Remove Token']")));
        Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']"));

        // Click Cancel → confirmation closes, details stay open.
        await cut.Find("[role='dialog'][aria-label='Remove Token']")
            .QuerySelectorAll("button")
            .Single(b => b.TextContent.Trim() == "Cancel")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
            Assert.Empty(cut.FindAll("[role='dialog'][aria-label='Remove Token']")));
        Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']"));
    }

    [Fact]
    public async Task TokensPage_PinChipStatesReflectStatusPrecedence()
    {
        // Provisioned → Not provisioned → Unavailable
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));

        var tokenConfig = TokenConfigurationWithRegistration(
            tokenLabel: null,
            certificateLabel: "CertOnly",
            sourceLib: "/usr/lib/lib.so");
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(tokenConfig));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        // Status with NOT provisioned PIN
        var notProvisioned = new HardwareTokenStatusResponse(
            HardwareTokenStatus.Detected,
            ModuleConfigured: true,
            ModuleAvailable: true,
            ConfigurationComplete: true,
            TokenDetected: true,
            TokenLabel: "Test",
            TokenSerialNumber: "S1",
            TokenCertificateThumbprints: [],
            PinSecretFileConfigured: false,
            PinSecretFileExists: false,
            PinSecretFileReadable: false,
            PinSecretFileOwnerOnly: false,
            PinSecretFileHasContent: false,
            Message: null,
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PinConfigured: false,
            PinStorageMode: null,
            EncryptedPinBlobPresent: false,
            PinPersistenceEnabled: false,
            ToolsReady: true,
            TimestampReachable: true);

        var tokenStatusService = new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(notProvisioned)));
        context.Services.Add(ServiceDescriptor.Singleton(tokenStatusService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));

        var cut = context.Render<TokensPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-pin-state")));

        // Not provisioned chip
        var pinChip = cut.Find(".sf-token-pin-state");
        Assert.Contains("Not provisioned", pinChip.TextContent);

        // Key access chip — Healthy (detected token, no locked key states)
        var keyAccessChip = cut.Find(".sf-token-key-access-state");
        Assert.Contains("Healthy", keyAccessChip.TextContent);
    }

    private static void SeedLockedKeyState(
        DbContextOptions<SealForgeDbContext> dbOptions,
        Guid registeredTokenId)
    {
        using var db = new SealForgeDbContext(dbOptions);
        db.Database.EnsureCreated();
        var lockedKey = new KeyAccessState($"token:{registeredTokenId:N}", "Default key");
        lockedKey.SoftLock("PKCS#11 CKR_USER_PIN_LOCKED");
        db.KeyAccessStates.Add(lockedKey);
        db.SaveChanges();
    }

    // The old TokenSelection carried a 16-char placeholder thumbprint; the
    // registration model carries the certificate's real SHA-1 hex thumbprint.
    private const string RegistrationThumbprintSha1 = "ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234";

    private static UiTokenConfigurationService TokenConfigurationWithRegistration(
        string? tokenLabel,
        string? certificateLabel,
        string sourceLib)
        => new()
        {
            Registration = new TokenRegistration(
                Id: Guid.NewGuid(),
                SlotId: 0,
                // TokenRegistration.TokenLabel is non-nullable; the old selection
                // stored null labels, which DisplayValue renders as "—" either way.
                TokenLabel: tokenLabel ?? string.Empty,
                SourceLib: sourceLib,
                TokenSerial: "SERIAL-001",
                TokenManufacturer: "Test manufacturer",
                TimestampUrl: string.Empty,
                PinPersist: false,
                Certificates:
                [
                    new TokenCertificateInfo(
                        RegistrationThumbprintSha1,
                        certificateLabel,
                        Der: [0x30, 0x03, 0x02, 0x01, 0x01],
                        KeyId: "01")
                ])
        };

    private static HttpClient CreateClient(HttpMessageHandler? handler = null)
        => new(handler ?? new UiHttpMessageHandler()) { BaseAddress = new Uri("http://localhost/") };


    private static string FindRepoFile(params string[] parts)
    {
        var root = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory,
            "..", "..", "..", "..", ".."));
        return Path.Combine(new[] { root }.Concat(parts).ToArray());
    }

    [Fact]
    public async Task HealthTokenModal_NotConfigured_ShowsConfigurationGuidanceAndBlockedReadiness()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken() with
            {
                Status = HardwareTokenStatus.NotConfigured,
                ModuleConfigured = false,
                ModuleAvailable = false,
                ConfigurationComplete = false,
                TokenDetected = false,
                RegisteredTokenId = null,
                SigningReadiness = new SigningReadinessStatus(
                    SigningReadinessState.Blocked,
                    "TOKEN_NOT_CONFIGURED",
                    "No signing token is registered.")
            });

        await using var context = CreateHealthPageContext(snapshotService);
        var provider = context.Render<MudBlazor.MudDialogProvider>();
        var cut = context.Render<HealthPage>();
        cut.WaitForAssertion(() => Assert.NotEmpty(
            cut.FindAll("[role='region'][aria-label='Token']")));

        await cut.Find("[role='region'][aria-label='Token'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() => Assert.Contains(
            "Not registered — enroll a signing token in the token wizard.", provider.Markup));

        Assert.Contains("Configuration", provider.Markup);
        Assert.DoesNotContain("PKCS#11 module", provider.Markup);
        Assert.DoesNotContain("Loaded", provider.Markup);
        Assert.Contains("Signing readiness", provider.Markup);
        Assert.Contains("Blocked", provider.Markup);
        Assert.DoesNotContain("Token label", provider.Markup);
        Assert.DoesNotContain("Timestamp URL", provider.Markup);
    }

    [Fact]
    public async Task HealthTokenModal_Configured_ShowsConfiguredTokenRowsOnly()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());

        await using var context = CreateHealthPageContext(snapshotService);
        var provider = context.Render<MudBlazor.MudDialogProvider>();
        var cut = context.Render<HealthPage>();
        cut.WaitForAssertion(() => Assert.NotEmpty(
            cut.FindAll("[role='region'][aria-label='Token']")));

        await cut.Find("[role='region'][aria-label='Token'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() => Assert.Contains("Signing readiness", provider.Markup));

        Assert.Contains("Token label", provider.Markup);
        // Certificate choice is an explicit, per-permission signing action —
        // the health page never selects or matches a global certificate.
        Assert.Contains("Certificate selection", provider.Markup);
        Assert.Contains("Explicit signing permission", provider.Markup);
        // Signing readiness comes only from the structured component state.
        Assert.Contains("Ready", provider.Markup);
        Assert.Contains("Detected", provider.Markup);
        Assert.Contains("Timestamp URL", provider.Markup);
        Assert.Contains("Locked key access", provider.Markup);
        Assert.DoesNotContain("PKCS#11 module", provider.Markup);
        Assert.DoesNotContain("Read-only", provider.Markup);
        Assert.DoesNotContain("Certificate thumbprint match", provider.Markup);
    }

    private static BunitContext CreateHealthPageContext(HealthSnapshotService snapshotService)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.AddLogging();
        context.Services.AddSingleton(snapshotService);
        context.Services.AddSingleton<IHealthWarningService>(new UiHealthWarningService());
        return context;
    }

    private static async Task<HealthSnapshotService> CreateSnapshotServiceAsync(
        HardwareTokenStatusResponse status,
        TokenSlotsResponse? slots = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Worker:StatusApiUrl"] = "http://worker.test/"
            })
            .Build());
        services.AddHttpClient("WorkerTokenHealth")
            .ConfigurePrimaryHttpMessageHandler(() => new HealthPageTokenStatusHandler(status, slots));
        services.AddHealthChecks()
            .AddCheck<WorkerTokenHealthCheck>("token-health", failureStatus: HealthStatus.Degraded);

        var provider = services.BuildServiceProvider();
        var snapshotService = new HealthSnapshotService(
            provider.GetRequiredService<HealthCheckService>(),
            provider.GetRequiredService<ILogger<HealthSnapshotService>>());
        await snapshotService.RefreshNowAsync(CancellationToken.None);
        return snapshotService;
    }

    private sealed class HealthPageTokenStatusHandler : HttpMessageHandler
    {
        private readonly HardwareTokenStatusResponse _status;
        private readonly TokenSlotsResponse? _slots;

        public HealthPageTokenStatusHandler(
            HardwareTokenStatusResponse status,
            TokenSlotsResponse? slots = null)
        {
            _status = status;
            _slots = slots;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            if (request.RequestUri?.AbsolutePath == "/api/v1/token-slots")
            {
                if (_slots is null)
                {
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
                }

                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(_slots)
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(_status)
            });
        }
    }

    private sealed class UiHealthWarningService : IHealthWarningService
    {
        public Task<List<HealthWarning>> GetWarningsAsync() => Task.FromResult(new List<HealthWarning>());
    }
}

/// <summary>
/// Verifies the Tokens page wizard renders appropriate guidance
/// for each PcscDiagnostic enum value in the zero-token case.
/// </summary>
public sealed class TokenWizardPcscDiagnosticGuidanceTests
{
    [Fact]
    public async Task NotConfiguredOrSocketMissing_ShowsUsbOverrideGuidance()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var slotsResponse = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.NotConfigured);

        var slotsService = new WorkerTokenSlotsService(CreateSlotsClient(slotsResponse));
        context.Services.Add(ServiceDescriptor.Singleton(slotsService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<SealForge.Web.Components.Pages.Admin.Tokens.Index>();
        Assert.Single(cut.FindAll("button"), b => b.TextContent.Trim() == "Add");

        // Open wizard
        await cut.FindAll("button").Single(b => b.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-scan-status")));

        // Wait for guidance
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("docker-compose.usb.yml", cut.Markup);
            Assert.Contains("pcscd socket mount", cut.Markup);
        });

        // No raw enum values rendered
        Assert.DoesNotContain("NotConfigured", cut.Markup);
    }

    [Fact]
    public async Task SocketMissing_ShowsUsbOverrideGuidance()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var slotsResponse = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.SocketMissing);

        var slotsService = new WorkerTokenSlotsService(CreateSlotsClient(slotsResponse));
        context.Services.Add(ServiceDescriptor.Singleton(slotsService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<SealForge.Web.Components.Pages.Admin.Tokens.Index>();
        await cut.FindAll("button").Single(b => b.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-scan-status")));

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("docker-compose.usb.yml", cut.Markup);
            Assert.Contains("pcscd socket mount", cut.Markup);
        });

        Assert.DoesNotContain("SocketMissing", cut.Markup);
    }

    [Fact]
    public async Task ConnectionFailed_ShowsPcscdDownGuidance()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var slotsResponse = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.ConnectionFailed);

        var slotsService = new WorkerTokenSlotsService(CreateSlotsClient(slotsResponse));
        context.Services.Add(ServiceDescriptor.Singleton(slotsService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<SealForge.Web.Components.Pages.Admin.Tokens.Index>();
        await cut.FindAll("button").Single(b => b.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-scan-status")));

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("pcscd may be down", cut.Markup, StringComparison.OrdinalIgnoreCase);
        });

        Assert.DoesNotContain("ConnectionFailed", cut.Markup);
    }

    [Fact]
    public async Task ReachableWithZeroTokens_ShowsSlotOrCertificateGuidance()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var slotsResponse = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: new[]
            {
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/opensc-pkcs11.so",
                    Pkcs11LibraryLoadStatus.Loaded,
                    null, null)
            },
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable);

        var slotsService = new WorkerTokenSlotsService(CreateSlotsClient(slotsResponse));
        context.Services.Add(ServiceDescriptor.Singleton(slotsService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<SealForge.Web.Components.Pages.Admin.Tokens.Index>();
        await cut.FindAll("button").Single(b => b.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-scan-status")));

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("no usable token slot or certificate was found",
                cut.Markup, StringComparison.OrdinalIgnoreCase);
        });

        Assert.DoesNotContain("Reachable", cut.Markup);
    }

    [Fact]
    public async Task ReachableWithoutVisibleReaders_ShowsReaderVisibilityGuidance()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var slotsResponse = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: new[]
            {
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/opensc-pkcs11.so",
                    Pkcs11LibraryLoadStatus.Loaded,
                    null, null)
            },
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable,
            PcscReaderCount: 0);

        var slotsService = new WorkerTokenSlotsService(CreateSlotsClient(slotsResponse));
        context.Services.Add(ServiceDescriptor.Singleton(slotsService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<SealForge.Web.Components.Pages.Admin.Tokens.Index>();
        await cut.FindAll("button").Single(b => b.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-scan-status")));

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("no reader is visible", cut.Markup, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("USB passthrough", cut.Markup);
            Assert.Contains("host pcscd service may hold the reader", cut.Markup);
        });

        Assert.DoesNotContain("Reachable", cut.Markup);
    }

    [Fact]
    public async Task NotApplicable_ShowsGenericFallbackGuidance()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var slotsResponse = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.NotApplicable);

        var slotsService = new WorkerTokenSlotsService(CreateSlotsClient(slotsResponse));
        context.Services.Add(ServiceDescriptor.Singleton(slotsService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<SealForge.Web.Components.Pages.Admin.Tokens.Index>();
        await cut.FindAll("button").Single(b => b.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-scan-status")));

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("No token was detected", cut.Markup);
        });

        // No raw enum values rendered
        Assert.DoesNotContain("NotApplicable", cut.Markup);
        // No socket paths
        Assert.DoesNotContain("pcscd.comm", cut.Markup);
        Assert.DoesNotContain("/run/pcscd", cut.Markup);
    }

    [Fact]
    public async Task Unknown_ShowsGenericFallbackGuidance()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var slotsResponse = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Unknown);

        var slotsService = new WorkerTokenSlotsService(CreateSlotsClient(slotsResponse));
        context.Services.Add(ServiceDescriptor.Singleton(slotsService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<SealForge.Web.Components.Pages.Admin.Tokens.Index>();
        await cut.FindAll("button").Single(b => b.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-scan-status")));

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("No token was detected", cut.Markup);
        });

        // The no-token alert points to the module settings for vendor modules.
        Assert.Contains("Select its PKCS#11 module under", cut.Markup);
        var settingsLink = cut.Find("a[href='/admin/settings?section=modules']");
        Assert.Contains("Settings → PKCS#11 Modules", settingsLink.TextContent);

        // No raw enum values rendered
        Assert.DoesNotContain("Unknown", cut.Markup);
        // No socket paths
        Assert.DoesNotContain("pcscd.comm", cut.Markup);
        Assert.DoesNotContain("/run/pcscd", cut.Markup);
    }

    [Fact]
    public async Task ZeroTokenGuidance_NeverShowsRawEnumValuesOrPaths()
    {
        // For every diagnostic value, verify the wizard message never
        // contains raw enum names or socket paths.
        foreach (var diagnostic in Enum.GetValues<PcscDiagnosticStatus>())
            await AssertGuidanceSanitized(diagnostic);
    }

    private static async Task AssertGuidanceSanitized(PcscDiagnosticStatus diagnostic)
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(
            new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(
            new UiRuntimeConfigurationService()));

        var slotsResponse = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: diagnostic);

        var slotsService = new WorkerTokenSlotsService(CreateSlotsClient(slotsResponse));
        context.Services.Add(ServiceDescriptor.Singleton(slotsService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<SealForge.Web.Components.Pages.Admin.Tokens.Index>();
        await cut.FindAll("button").Single(b => b.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-wizard-scan-status")));

        // Wait for the guidance message to appear. Each diagnostic produces
        // a distinct message; wait for any of them.
        cut.WaitForAssertion(() =>
        {
            Assert.True(
                cut.Markup.Contains("docker-compose.usb.yml") ||
                cut.Markup.Contains("pcscd may be down") ||
                cut.Markup.Contains("no usable token slot") ||
                cut.Markup.Contains("not be loaded") ||
                cut.Markup.Contains("No token was detected"));
        }, timeout: TimeSpan.FromSeconds(5));

        // No raw enum names anywhere in the rendered output
        foreach (var name in Enum.GetNames<PcscDiagnosticStatus>())
            Assert.DoesNotContain(name, cut.Markup);

        // No raw socket paths
        Assert.DoesNotContain("/run/pcscd", cut.Markup);
        Assert.DoesNotContain("pcscd.comm", cut.Markup);
    }

    private static HttpClient CreateSlotsClient(TokenSlotsResponse response)
    {
        var handler = new UiHttpMessageHandler(_ =>
        {
            var content = JsonContent.Create(response);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = content
            };
        });
        return new HttpClient(handler) { BaseAddress = new Uri("http://localhost/") };
    }

    private static HttpClient CreateClient(HttpMessageHandler? handler = null)
        => new(handler ?? new UiHttpMessageHandler()) { BaseAddress = new Uri("http://localhost/") };
}
