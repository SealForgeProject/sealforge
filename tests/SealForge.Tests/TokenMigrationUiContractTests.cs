using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Web.Services;
using System.Globalization;
using TokensPage = SealForge.Web.Components.Pages.Admin.Tokens.Index;

namespace SealForge.Tests;

public sealed class TokenMigrationUiContractTests
{
    [Fact]
    public async Task Migrate_OpensEntryDialogWithBothPaths()
    {
        await using var context = CreateContext(Slots(SourceSlot()));
        var cut = context.Render<TokensPage>();

        await OpenMigrationAsync(cut);

        Assert.Single(cut.FindAll(".sf-token-migration-dialog"));
        Assert.Contains("Move to a new token", cut.Markup);
        Assert.Contains("Update certificates on the current token", cut.Markup);
    }

    [Fact]
    public async Task NewTokenPath_ListsSourceAndDifferentTarget()
    {
        await using var context = CreateContext(
            Slots(SourceSlot(), TargetSlot()));
        var cut = context.Render<TokensPage>();

        await OpenMigrationAsync(cut);
        await cut.Find(".sf-token-migration-new").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("Source (current registered)", cut.Markup);
            Assert.Contains("SOURCE-SERIAL", cut.Markup);
            var target = Assert.Single(cut.FindAll(".sf-token-migration-target"));
            Assert.Contains("New Token", target.TextContent);
            Assert.DoesNotContain("SOURCE-SERIAL", target.TextContent);
        });
    }

    [Fact]
    public async Task CurrentTokenPath_WhenSourceIsNotAttached_StopsWithReason()
    {
        var migration = new UiTokenMigrationService();
        await using var context = CreateContext(
            Slots(TargetSlot()),
            migration);
        var cut = context.Render<TokensPage>();

        await OpenMigrationAsync(cut);
        await cut.Find(".sf-token-migration-current").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains(
            "current token is not visible",
            cut.Markup,
            StringComparison.OrdinalIgnoreCase));
        Assert.Empty(cut.FindAll(".sf-token-migration-mapping"));
        Assert.Equal(0, migration.PreviewCurrentCalls);
    }

    [Fact]
    public async Task NewTokenPath_SelectingTargetShowsPinAndSettingsStep()
    {
        await using var context = CreateContext(
            Slots(SourceSlot(), TargetSlot()));
        var cut = context.Render<TokensPage>();

        await OpenMigrationAsync(cut);
        await cut.Find(".sf-token-migration-new").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-migration-target-select")));
        await cut.Find(".sf-token-migration-target-select").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            Assert.Single(cut.FindAll(".sf-token-wizard-selection"));
            Assert.Contains("Detected certificates", cut.Markup);
        });
        await cut.Find(".sf-token-migration-target-next").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            Assert.Single(cut.FindAll("#token-migration-pin-input"));
            Assert.Contains("New token PIN and settings", cut.Markup);
        });
    }

    [Fact]
    public async Task CurrentTokenPath_WithNoChanges_ShowsReasonAndNoEmptyMapping()
    {
        var migration = new UiTokenMigrationService
        {
            CurrentPreview = CurrentPreview() with
            {
                OldCertificates = [],
                NewCertificates = [],
                MissingFingerprints = [],
                BlockingReason = "No certificate change detected."
            }
        };
        await using var context = CreateContext(
            Slots(SourceSlot(), TargetSlot()),
            migration);
        var cut = context.Render<TokensPage>();

        await OpenMigrationAsync(cut);
        await cut.Find(".sf-token-migration-current").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("No certificate change detected", cut.Markup);
            Assert.Empty(cut.FindAll(".sf-token-migration-mapping"));
            Assert.Empty(cut.FindAll(".sf-token-migration-mapping-next"));
        });
    }

    [Fact]
    public async Task CurrentTokenPath_ShowsTurkishLabelsAndReasonWhenUiCultureIsTurkish()
    {
        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("tr");
        try
        {
            var migration = new UiTokenMigrationService
            {
                CurrentPreview = CurrentPreview() with
                {
                    OldCertificates = [],
                    NewCertificates = [],
                    MissingFingerprints = [],
                    BlockingReason = "No certificate change detected."
                }
            };
            await using var context = CreateContext(
                Slots(SourceSlot(), TargetSlot()),
                migration);
            var cut = context.Render<TokensPage>();

            cut.WaitForAssertion(() => Assert.Single(
                cut.FindAll("button"),
                button => button.TextContent.Trim() == "Taşı"));
            await cut.FindAll("button")
                .Single(button => button.TextContent.Trim() == "Taşı")
                .ClickAsync(new MouseEventArgs());
            cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-migration-dialog")));
            Assert.Equal("İncele", cut.Find(".sf-token-migration-current").TextContent.Trim());

            await cut.Find(".sf-token-migration-current").ClickAsync(new MouseEventArgs());

            cut.WaitForAssertion(() =>
            {
                Assert.Contains("Sertifika değişikliği algılanmadı.", cut.Markup);
                Assert.Empty(cut.FindAll(".sf-token-migration-mapping"));
            });
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public async Task CurrentTokenPath_WhenSourceIsAttached_ShowsRequiredMapping()
    {
        var migration = new UiTokenMigrationService
        {
            CurrentPreview = CurrentPreview()
        };
        await using var context = CreateContext(
            Slots(SourceSlot(), TargetSlot()),
            migration);
        var cut = context.Render<TokensPage>();

        await OpenMigrationAsync(cut);
        await cut.Find(".sf-token-migration-current").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            Assert.Single(cut.FindAll(".sf-token-migration-mapping"));
            Assert.Contains("Release", cut.Markup);
            Assert.Contains("1 enabled", cut.Markup);
            Assert.True(cut.Find(".sf-token-migration-mapping-next").HasAttribute("disabled"));
        });
        Assert.Equal(1, migration.PreviewCurrentCalls);
    }

    [Fact]
    public async Task CurrentTokenPath_MfaCancel_ReleasesEntryButtons()
    {
        await using var context = CreateContext(
            Slots(SourceSlot(), TargetSlot()),
            mfaFresh: false);
        var cut = context.Render<TokensPage>();

        await OpenMigrationAsync(cut);
        await cut.Find(".sf-token-migration-current").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(
            cut.FindAll("[role='dialog'][aria-label='MFA verification']")));

        var mfaDialog = cut.Find("[role='dialog'][aria-label='MFA verification']");
        await mfaDialog.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Cancel")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Empty(
            cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.False(cut.Find(".sf-token-migration-current").HasAttribute("disabled"));
        Assert.False(cut.Find(".sf-token-migration-new").HasAttribute("disabled"));
    }

    [Fact]
    public async Task CurrentTokenPath_CommitMfa_LocksDialogAndShowsMigrating()
    {
        var migration = new UiTokenMigrationService
        {
            CurrentPreview = CurrentPreview() with
            {
                OldCertificates = [],
                NewCertificates = [],
                MissingFingerprints = [],
                BlockingReason = null
            }
        };
        await using var context = CreateContext(
            Slots(SourceSlot(), TargetSlot()),
            migration,
            mfaFresh: true);
        var cut = context.Render<TokensPage>();

        await OpenMigrationAsync(cut);
        await cut.Find(".sf-token-migration-current").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-migration-commit")));

        var auth = (UiAdminAuthorizationService)context.Services
            .GetRequiredService<IAdminActionAuthorizationService>();
        auth.Current = new AdminActionAuthorization
        {
            IsAdmin = true,
            IsMfaAuthenticated = true,
            IsMfaFresh = false,
            AdminUserId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        };

        await cut.Find(".sf-token-migration-commit").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            Assert.Single(cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
            var commit = cut.Find(".sf-token-migration-commit");
            Assert.Equal("Migrating…", commit.TextContent.Trim());
            var dialog = cut.Find(".sf-token-migration-dialog");
            Assert.All(dialog.QuerySelectorAll("button"), button =>
                Assert.True(button.HasAttribute("disabled"), button.OuterHtml));
        });
    }

    private static async Task OpenMigrationAsync(IRenderedComponent<TokensPage> cut)
    {
        cut.WaitForAssertion(() => Assert.Single(
            cut.FindAll("button"),
            button => button.TextContent.Trim() == "Migrate"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Migrate")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-migration-dialog")));
    }

    private static BunitContext CreateContext(
        TokenSlotsResponse slots,
        UiTokenMigrationService? migration = null,
        bool mfaFresh = true)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);

        var adminAuth = new UiAdminAuthorizationService
        {
            Current = new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = mfaFresh,
                AdminUserId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
            }
        };
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(
            new UiTokenConfigurationService { Registration = SourceRegistration() }));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(
            new UiRuntimeConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenMigrationService>(
            migration ?? new UiTokenMigrationService()));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(
            CreateClient(new UiHttpMessageHandler(_ => new HttpResponseMessage(
                System.Net.HttpStatusCode.OK)
            {
                Content = System.Net.Http.Json.JsonContent.Create(slots)
            })))));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())))));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(
            CreateClient(new UiHttpMessageHandler()),
            adminAuth)));
        return context;
    }

    private static HttpClient CreateClient(HttpMessageHandler handler) =>
        new(handler) { BaseAddress = new Uri("http://localhost/") };

    private static TokenSlotsResponse Slots(params TokenSlotInfo[] tokens) =>
        new(tokens, Array.Empty<Pkcs11LibraryInventory>(), DateTimeOffset.UtcNow);

    private static TokenRegistration SourceRegistration() => new(
        Id: UiTestData.RegisteredTokenId,
        SlotId: 0,
        TokenLabel: "Test Token",
        SourceLib: "/usr/lib/pkcs11/libeToken.so",
        TokenSerial: "SOURCE-SERIAL",
        TokenManufacturer: "SafeNet",
        TimestampUrl: string.Empty,
        PinPersist: false,
        Certificates: []);

    private static TokenSlotInfo SourceSlot() => new(
        0,
        "Test Token",
        "SOURCE-SERIAL",
        "SafeNet",
        "/usr/lib/pkcs11/libeToken.so",
        TokenSlotStatus.Operable);

    private static TokenSlotInfo TargetSlot() => new(
        1,
        "New Token",
        "NEW-SERIAL",
        "SafeNet",
        "/usr/lib/pkcs11/libeToken.so",
        TokenSlotStatus.Operable);

    private static TokenMigrationPreview CurrentPreview()
    {
        var source = new TokenMigrationSource(
            UiTestData.RegisteredTokenId,
            0,
            "Test Token",
            "SOURCE-SERIAL",
            "SafeNet",
            "/usr/lib/pkcs11/libeToken.so",
            string.Empty,
            false,
            Attached: true);
        var target = new TokenMigrationTarget(
            0,
            "Test Token",
            "SOURCE-SERIAL",
            "SafeNet",
            "/usr/lib/pkcs11/libeToken.so");
        var oldCertificate = new TokenMigrationOldCertificate(
            Guid.NewGuid(),
            "Release",
            "AABB",
            "BBBB",
            "01",
            IsRetired: false,
            new TokenMigrationAssignmentSummary(
                1,
                0,
                ["Alice"],
                []));
        var newCertificate = new TokenMigrationNewCertificate(
            "Release 2027",
            "CCDD",
            "DDDD",
            "01",
            Eligible: true,
            IneligibleReason: null);
        var snapshot = new TokenMigrationSnapshot(
            UiTestData.RegisteredTokenId,
            ["BBBB"],
            Array.Empty<TokenMigrationAssignmentRevision>(),
            ["DDDD"],
            target);
        return new TokenMigrationPreview(
            TokenMigrationMode.CurrentTokenCertificates,
            source,
            target,
            [oldCertificate],
            [newCertificate],
            UnchangedFingerprints: [],
            MissingFingerprints: ["BBBB"],
            ReactivatableFingerprints: [],
            snapshot,
            BlockingReason: null);
    }
}

internal sealed class UiTokenMigrationService : ITokenMigrationService
{
    public TokenMigrationPreview? CurrentPreview { get; set; }
    public int PreviewCurrentCalls { get; private set; }

    public Task<TokenMigrationPreviewResult> PreviewCurrentTokenAsync(
        Guid sourceRegistrationId,
        CancellationToken cancellationToken = default)
    {
        PreviewCurrentCalls++;
        return Task.FromResult(CurrentPreview is null
            ? TokenMigrationPreviewResult.Failure("No current preview configured.")
            : TokenMigrationPreviewResult.Success(CurrentPreview));
    }

    public Task<TokenMigrationPreviewResult> PreviewNewTokenAsync(
        Guid sourceRegistrationId,
        TokenMigrationTarget target,
        EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default)
        => Task.FromResult(TokenMigrationPreviewResult.Failure("not used"));

    public Task<TokenConfigurationResult> CommitCurrentTokenAsync(
        TokenCurrentCertificateCommitRequest request,
        CancellationToken cancellationToken = default)
        => Task.FromResult(TokenConfigurationResult.Success());

    public Task<TokenConfigurationResult> CommitNewTokenAsync(
        TokenNewTokenCommitRequest request,
        CancellationToken cancellationToken = default)
        => Task.FromResult(TokenConfigurationResult.Success());
}
