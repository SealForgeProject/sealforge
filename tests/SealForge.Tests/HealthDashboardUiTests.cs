using System.Collections;
using System.Globalization;
using System.Linq.Expressions;
using AngleSharp.Dom;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using Bunit;
using Bunit.TestDoubles;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Query;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using MudBlazor;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;
using SealForge.Web.Auth;
using SealForge.Web.HealthChecks;
using SealForge.Web.Localization;
using SealForge.Web.Services;
using HealthPage = SealForge.Web.Components.Pages.Admin.Health.Index;
using DashboardPage = SealForge.Web.Components.Pages.Dashboard;

namespace SealForge.Tests;

/// <summary>
/// Health dashboard UI contracts: warning loading/error states, per-card
/// descriptions, the responsive equal-height card layout, and the Dashboard's
/// fixed number of statistics queries.
/// </summary>
public sealed class HealthDashboardUiTests
{
    private static readonly Guid CurrentUserId =
        Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");

    // ── Health warnings: loading and failure states ───────────

    [Fact]
    public async Task HealthWarnings_ShowsLoadingPlaceholderUntilServiceCompletes()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        var warningService = new ControlledHealthWarningService();

        await using var context = CreateHealthPageContext(snapshotService, warningService);
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
        {
            Assert.NotEmpty(cut.FindAll(".sf-health-warnings [role='status']"));
            Assert.Contains("Loading health warnings", cut.Markup);
            Assert.NotEmpty(cut.FindAll(".mud-progress-linear"));
        });

        warningService.Complete(new HealthWarning
        {
            Code = "TOKEN_STATUS_UNAVAILABLE",
            Message = "Token status could not be read.",
            Severity = HealthWarningSeverity.Warning
        });

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("TOKEN_STATUS_UNAVAILABLE", cut.Markup);
            Assert.Empty(cut.FindAll(".sf-health-warnings [role='status']"));
        });
    }

    [Fact]
    public async Task HealthWarnings_FailureShowsErrorAndRetryReloads()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        var warningService = new FlakyHealthWarningService();

        await using var context = CreateHealthPageContext(snapshotService, warningService);
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
        {
            Assert.Contains(cut.FindAll("[role='alert']"), _ => true);
            Assert.Contains("Health warnings could not be loaded", cut.Markup);
            Assert.Contains(cut.FindAll("button"), button => button.TextContent.Trim() == "Retry");
        });

        cut.FindAll("button").First(button => button.TextContent.Trim() == "Retry").Click();

        cut.WaitForAssertion(() =>
        {
            Assert.Equal(2, warningService.Calls);
            Assert.Contains("TOKEN_STATUS_UNAVAILABLE", cut.Markup);
            Assert.Empty(cut.FindAll("[role='alert']"));
        });
    }

    // ── Per-card descriptions ────────────────────────────────

    [Fact]
    public async Task HealthPage_RendersTurkishCardDescriptionsAndWarnings()
    {
        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("tr");
        try
        {
            var snapshotService = await CreateSnapshotServiceAsync(
                ("postgres", new FixedHealthCheck(
                    HealthStatus.Healthy,
                    "PostgreSQL connection is healthy.",
                    new Dictionary<string, object>
                    {
                        [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.PostgresHealthy
                    })),
                ("worker", new FixedHealthCheck(
                    HealthStatus.Degraded,
                    "One or more worker leases have expired; worker may be unresponsive.",
                    new Dictionary<string, object>
                    {
                        [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.WorkerLeasesExpired
                    })),
                ("trust-bundle", new FixedHealthCheck(
                    HealthStatus.Healthy,
                    "Trust bundle is available (2 CA(s)).",
                    new Dictionary<string, object>
                    {
                        [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.TrustBundleAvailable,
                        [HealthTextCatalog.DescriptionArgumentsKey] = new object[] { 2 }
                    })),
                ("token-health", new FixedHealthCheck(
                    HealthStatus.Healthy,
                    "Token is not registered. Signing readiness remains blocked.",
                    new Dictionary<string, object>
                    {
                        [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.TokenNotRegistered
                    })));
            var warningService = new StaticHealthWarningService(
                new HealthWarning
                {
                    Code = "API_CLIENT_IP_ALLOWLIST_MISSING",
                    Message = "One or more clients have no IP allowlist configured. Consider restricting their access by source IP.",
                    Severity = HealthWarningSeverity.Warning
                },
                new HealthWarning
                {
                    Code = "PIN_REQUIRED_REENTRY",
                    Message = "PIN zeroized — re-enter it in the token review panel.",
                    Severity = HealthWarningSeverity.Critical
                });
            await using var context = CreateHealthPageContext(snapshotService, warningService);
            var cut = context.Render<HealthPage>();

            cut.WaitForAssertion(() =>
                Assert.NotEmpty(cut.FindAll(".sf-health-card__description")));

            var descriptions = cut.FindAll(".sf-health-card__description")
                .Select(node => node.TextContent.Trim())
                .ToArray();
            Assert.Equal(
                new[]
                {
                    "PostgreSQL bağlantısı sağlıklı.",
                    "Bir veya daha fazla worker kiralamasının süresi doldu; worker yanıt vermiyor olabilir.",
                    "Artefakt depolama kapasitesi.",
                    "Güven paketi kullanılabilir (2 CA).",
                    "Token kayıtlı değil. İmzalama hazırlığı engellenmiş olarak kalır."
                },
                descriptions.Take(5).ToArray());

            // Warning codes stay English; the message is localized.
            cut.WaitForAssertion(() =>
                Assert.Contains("API_CLIENT_IP_ALLOWLIST_MISSING", cut.Markup));
            Assert.Contains("PIN_REQUIRED_REENTRY", cut.Markup);
            Assert.Contains(
                "Bir veya daha fazla istemcinin IP izin listesi yapılandırılmamış. Erişimlerini kaynak IP ile kısıtlamayı düşünün.",
                cut.Markup);
            Assert.Contains(
                "PIN sıfırlandı — token inceleme panelinde yeniden girin.",
                cut.Markup);
            Assert.DoesNotContain(
                "One or more clients have no IP allowlist configured",
                cut.Markup);
            Assert.DoesNotContain("PostgreSQL connection is healthy.", cut.Markup);
            Assert.DoesNotContain("Signing readiness remains blocked", cut.Markup);
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public async Task HealthCards_DescribeTheirOwnSubsystemNotTheToken()
    {
        var status = UiTestData.DetectedToken() with
        {
            Status = HardwareTokenStatus.NotDetected,
            TokenDetected = false,
            TokenLabel = null,
            TokenSerialNumber = null,
            Message = "No token present",
            ToolsReady = true,
            Tools = new ToolsStatus(JsignAvailable: true, VerificationAvailable: true),
            TimestampReachable = true,
            TimestampUrl = "https://tsa.example.test",
            Pkcs11Module = new Pkcs11ModuleStatus(Pkcs11ModuleState.Loaded, null, null),
            Token = new HardwareTokenDetails(
                HardwareTokenState.NoTokenPresent, null, null, "No token present"),
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked, "TOKEN_MISSING", "No token present")
        };
        var slots = new TokenSlotsResponse(
            Tokens: [],
            LoadedLibraries:
            [
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/opensc-pkcs11.so",
                    Pkcs11LibraryLoadStatus.Loaded,
                    null,
                    null),
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/broken.so",
                    Pkcs11LibraryLoadStatus.LoadFailed,
                    Pkcs11ModuleFailureCode.UnknownLoadFailure,
                    "PKCS#11 module initialization failed.")
            ],
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable);

        var snapshotService = await CreateSnapshotServiceAsync(status, slots);
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));

        const string tokenNote = "Signing token is not available.";
        var tokenCard = Description(cut, "Token");
        var modulesCard = Description(cut, "PKCS#11 modules");

        // The token card keeps the composite token-health description.
        Assert.Contains(tokenNote, tokenCard);

        // The module card derives its note from its own inventory.
        Assert.Contains("1 of 2 modules loaded", modulesCard);
        Assert.Contains("1 failed", modulesCard);
        Assert.Contains("UnknownLoadFailure", modulesCard);
        Assert.DoesNotContain(tokenNote, modulesCard);
    }

    // ── Every health subsystem gets a card ──────────────────

    [Fact]
    public async Task HealthPage_RendersExactlySixCardsWithoutCertificateCard()
    {
        var status = UiTestData.DetectedToken();
        var snapshotService = await CreateSnapshotServiceAsync(
            status,
            new TokenSlotsResponse(
                Tokens: [],
                LoadedLibraries:
                [
                    new Pkcs11LibraryInventory(
                        "/usr/lib/pkcs11/opensc-pkcs11.so",
                        Pkcs11LibraryLoadStatus.Loaded,
                        null,
                        null)
                ],
                CheckedAtUtc: DateTimeOffset.UtcNow,
                PcscDiagnostic: PcscDiagnosticStatus.Reachable));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Trust bundle']")));

        var cards = cut.FindAll("[role='region'][aria-label]");
        Assert.Equal(6, cards.Count);
        Assert.Equal(6, cut.FindAll(".sf-health-card__body").Count);
        Assert.Empty(cut.FindAll("[role='region'][aria-label='Signing certificates']"));
        Assert.DoesNotContain(null, cards.Select(card => card.GetAttribute("aria-label")));
    }

    // ── Section grouping and header timestamp ────────────────

    [Fact]
    public async Task HealthPage_RendersSixCardsWithoutSectionHeadings()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Trust bundle']")));

        Assert.Equal(
            new[]
            {
                "PostgreSQL", "Worker", "Disk", "Trust bundle", "Token", "PKCS#11 modules"
            },
            cut.FindAll("[role='region'][aria-label]")
                .Select(card => card.GetAttribute("aria-label")!)
                .ToArray());
        Assert.DoesNotContain("Platform health", cut.Markup);
        Assert.DoesNotContain("Signing readiness", cut.Markup);
    }

    [Fact]
    public async Task HealthPage_SummaryShowsOnlyWarningAndUnhealthyCardStates()
    {
        var healthySnapshot = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken() with
            {
                TimestampUrl = "https://tsa.example.test"
            });
        await using var healthyContext = CreateHealthPageContext(
            healthySnapshot,
            new UiHealthWarningService());
        var healthyCut = healthyContext.Render<HealthPage>();

        healthyCut.WaitForAssertion(() =>
            Assert.NotEmpty(healthyCut.FindAll("[role='region'][aria-label='Token']")));

        Assert.Empty(healthyCut.FindAll(".sf-health-summary"));
        Assert.DoesNotContain("pending", healthyCut.Markup, StringComparison.OrdinalIgnoreCase);

        var snapshotService = await CreateSnapshotServiceAsync(
            ("postgres", new FixedHealthCheck(HealthStatus.Degraded, "Database needs attention.")),
            ("worker", new FixedHealthCheck(HealthStatus.Healthy, "Worker is active.")),
            ("disk-space", new FixedHealthCheck(HealthStatus.Unhealthy, "Storage is unavailable.")));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Disk']")));

        var summary = cut.Find(".sf-health-summary");
        Assert.Equal("1 warning · 1 unhealthy component", summary.TextContent.Trim());
        Assert.Contains("sf-health-summary--error", summary.ClassName);
        Assert.DoesNotContain("pending", summary.TextContent, StringComparison.OrdinalIgnoreCase);

        var warningSnapshot = await CreateSnapshotServiceAsync(
            ("worker", new FixedHealthCheck(HealthStatus.Degraded, "Worker needs attention.")));
        await using var warningContext = CreateHealthPageContext(
            warningSnapshot,
            new UiHealthWarningService());
        var warningCut = warningContext.Render<HealthPage>();

        warningCut.WaitForAssertion(() =>
            Assert.NotEmpty(warningCut.FindAll("[role='region'][aria-label='Worker']")));

        var warningSummary = warningCut.Find(".sf-health-summary");
        Assert.Equal("1 warning", warningSummary.TextContent.Trim());
        Assert.Contains("sf-health-summary--warning", warningSummary.ClassName);
    }

    [Fact]
    public async Task HealthCards_ShowStatusInFooterAndDiskUsageAsProgress()
    {
        var diskData = new Dictionary<string, object>
        {
            ["volumes"] = new Dictionary<string, object>
            {
                ["artifactStorage"] = new Dictionary<string, object>
                {
                    ["usedPercentage"] = 72.5d
                }
            }
        };
        var snapshotService = await CreateSnapshotServiceAsync(
            ("disk-space", new FixedHealthCheck(HealthStatus.Healthy, "Storage is available.", diskData)));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Disk']")));

        var cards = cut.FindAll("[role='region'][aria-label]");
        Assert.Equal(6, cards.Count);
        Assert.Equal(6, cut.FindAll(".sf-health-card__status").Count);
        Assert.Empty(cut.FindAll(".sf-health-card .mud-chip"));
        Assert.All(cards, card =>
        {
            Assert.Equal("button", card.QuerySelector(".sf-health-card__body")?.GetAttribute("role"));
            Assert.NotNull(card.QuerySelector(".sf-health-card__status-dot"));
            Assert.NotNull(card.QuerySelector(".sf-health-card__chevron"));
        });

        var progress = cut.Find("[aria-label='Disk'] .sf-health-card__progress");
        Assert.Equal("72.5", progress.GetAttribute("aria-valuenow"));
        Assert.Equal("width:72.5%", progress.QuerySelector("span")?.GetAttribute("style"));
    }

    [Fact]
    public async Task HealthPage_LastCheckedAppearsInDescriptionOnly()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PostgreSQL']")));

        var header = cut.Find(".sf-health-header");
        Assert.Equal(1, header.TextContent.Split("Last checked").Length - 1);

        // The label alone is not enough: the header must render an actual
        // timestamp value, not an empty or placeholder one.
        var description = header.QuerySelector(".sf-health-description")
            ?? throw new InvalidOperationException("The health page description was not found.");
        var lastChecked = header.QuerySelector(".sf-health-last-checked")
            ?? throw new InvalidOperationException(
                "The header last-checked element was not found.");
        Assert.Same(description.ParentElement, lastChecked.ParentElement);
        Assert.Same(description, lastChecked.ParentElement!.Children[0]);
        Assert.Same(lastChecked, lastChecked.ParentElement.Children[1]);
        var label = lastChecked.TextContent.Trim();
        Assert.StartsWith("Last checked ", label);
        var timestamp = label["Last checked ".Length..].Trim();
        Assert.NotEmpty(timestamp);
        Assert.NotEqual("—", timestamp);
        var time = lastChecked.QuerySelector(".sf-health-last-checked__time")
            ?? throw new InvalidOperationException("The bold last-checked time was not found.");
        Assert.Matches(@"^\d{2}:\d{2}:\d{2}$", time.TextContent.Trim());
        Assert.Equal($"Last checked {time.TextContent.Trim()}", label);

        var cards = cut.FindAll("[role='region'][aria-label]");
        foreach (var card in cards)
        {
            Assert.DoesNotContain("Last checked", card.TextContent);
        }
    }

    [Fact]
    public async Task HealthPage_LastCheckedUpdatesForUnchangedHealthResults()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("postgres", new FixedHealthCheck(HealthStatus.Healthy, "PostgreSQL is reachable.")));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PostgreSQL']")));

        var refreshed = await snapshotService.RefreshNowAsync(CancellationToken.None);
        var refreshPolling = typeof(HealthPage).GetMethod(
            "RefreshPollingDataAsync",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var changed = await (Task<bool>)refreshPolling.Invoke(
            cut.Instance,
            [CancellationToken.None])!;
        var lastUpdatedAt = typeof(HealthPage).GetField(
            "_lastUpdatedAt",
            BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(cut.Instance);

        Assert.True(changed);
        Assert.Equal(refreshed.CheckedAtUtc, lastUpdatedAt);
    }

    // ── Card status correctness ──────────────────────────────

    [Theory]
    [InlineData("Disk", "Disk")]
    [InlineData("Worker", "Worker")]
    [InlineData("PKCS#11 modules", "PKCS#11 Modules")]
    public async Task HealthDetailsDialogs_UseStandardTitleAndStatusDetailRow(
        string cardLabel,
        string dialogTitle)
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll($"[role='region'][aria-label='{cardLabel}']")));
        await cut.Find($"[role='region'][aria-label='{cardLabel}'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() =>
            Assert.NotEmpty(provider.FindAll(".sf-health-details-dialog")));
        var dialog = provider.Find(".sf-health-details-dialog");

        // Standard dialog heading, and the status is a detail row instead of a chip.
        Assert.Equal(dialogTitle, dialog.QuerySelector("h5")!.TextContent.Trim());
        Assert.Null(dialog.QuerySelector("h6"));
        Assert.Empty(dialog.QuerySelectorAll(".mud-chip"));
        Assert.Equal(CardBadge(cut, cardLabel), DetailFieldValue(dialog, "Status"));

        if (cardLabel == "Worker")
        {
            Assert.Contains(dialog.QuerySelectorAll(".sf-health-detail-grid > div"),
                row => row.QuerySelector("span")?.TextContent.Trim() == "Last heartbeat");
            Assert.Contains(dialog.QuerySelectorAll(".sf-health-detail-grid > div"),
                row => row.QuerySelector("span")?.TextContent.Trim() == "Active leases");
        }
    }

    [Fact]
    public async Task HealthCards_UnavailableWorkerShowsUnknownStates()
    {
        var snapshotService = await CreateUnavailableSnapshotServiceAsync();
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Token']")));

        // Worker unavailability is degraded; missing module inventory stays neutral.
        Assert.Equal("Unavailable", CardValue(cut, "Token"));
        Assert.Equal("Warning", CardBadge(cut, "Token"));
        AssertCardBadgeColor(cut, "Token", "warning");
        Assert.Equal("Not reported", CardBadge(cut, "PKCS#11 modules"));
        AssertCardBadgeColor(cut, "PKCS#11 modules", "default");
        Assert.Contains(
            "Module discovery was not reported",
            cut.Find("[role='region'][aria-label='PKCS#11 modules']").TextContent);
    }

    // ── Warning load lifecycle and ordering ──────────────────

    [Fact]
    public async Task HealthPage_StartsPollingWhileWarningsArePending()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        var warningService = new ControlledHealthWarningService();

        await using var context = CreateHealthPageContext(snapshotService, warningService);
        var timers = context.Services.GetRequiredService<ManualPagePollingTimerFactory>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
        {
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PostgreSQL']"));
            Assert.NotEmpty(cut.FindAll(".sf-health-warnings [role='status']"));

            var refresh = cut.FindAll("button")
                .First(button => button.TextContent.TrimStart().StartsWith("Refresh"));
            Assert.False(refresh.HasAttribute("disabled"));
            Assert.DoesNotContain("Refreshing", refresh.TextContent);
        });

        var descriptionRow = cut.Find(".sf-health-header .sf-health-section-header");
        Assert.Contains("Live status of the system's core services", descriptionRow.TextContent);
        Assert.Contains("Refresh", descriptionRow.TextContent);
        Assert.NotNull(descriptionRow.QuerySelector(".mud-typography-body2"));
        var refreshButton = cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Refresh");
        Assert.Equal(Color.Default, refreshButton.Instance.Color);

        Assert.Single(timers.Timers);
    }

    [Fact]
    public async Task HealthPage_HealthFailureSurvivesWarningSuccess()
    {
        var snapshotService = new HealthSnapshotService(
            new FailingHealthCheckService(),
            NullLogger<HealthSnapshotService>.Instance);

        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("Health data could not be loaded", cut.Markup);
            Assert.Contains("No health warnings", cut.Markup);
        });
    }

    [Fact]
    public async Task HealthPage_RetryClearsErrorBeforeWarningReload()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        var warningService = new FailThenControlledWarningService();

        await using var context = CreateHealthPageContext(snapshotService, warningService);
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='alert']")));

        cut.FindAll("button").First(button => button.TextContent.Trim() == "Retry").Click();

        cut.WaitForAssertion(() =>
        {
            Assert.Empty(cut.FindAll("[role='alert']"));
            Assert.NotEmpty(cut.FindAll(".sf-health-warnings [role='status']"));
        });

        warningService.CompleteRetry(new HealthWarning
        {
            Code = "TOKEN_STATUS_UNAVAILABLE",
            Message = "Token status could not be read.",
            Severity = HealthWarningSeverity.Warning
        });

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("TOKEN_STATUS_UNAVAILABLE", cut.Markup);
            Assert.Empty(cut.FindAll(".sf-health-warnings [role='status']"));
        });
    }

    [Fact]
    public async Task HealthPage_OverlappingWarningLoadsKeepNewestResult()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        var warningService = new SequencedHealthWarningService();

        await using var context = CreateHealthPageContext(snapshotService, warningService);
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() => Assert.Contains("No health warnings", cut.Markup));

        // Two refresh-triggered loads overlap. The newer request completes first;
        // the older response must not overwrite it when it arrives late.
        var loadWarnings = typeof(HealthPage).GetMethod(
            "LoadWarningsAsync",
            BindingFlags.NonPublic | BindingFlags.Instance)
            ?? throw new InvalidOperationException("LoadWarningsAsync was not found.");
        var older = (Task<bool>)loadWarnings.Invoke(cut.Instance, null)!;
        var newer = (Task<bool>)loadWarnings.Invoke(cut.Instance, null)!;

        warningService.CompleteControlled(3, Warning("NEWEST_WARNING"));
        warningService.CompleteControlled(2, Warning("STALE_WARNING"));

        await Task.WhenAll(older, newer);
        cut.Render();

        Assert.Contains("NEWEST_WARNING", cut.Markup);
        Assert.DoesNotContain("STALE_WARNING", cut.Markup);
        Assert.Equal(1, warningService.MaxActiveLoads);
    }

    // ── Dashboard statistics ─────────────────────────────────

    [Fact]
    public async Task DashboardStatistics_CountersMatchPreviousSemanticsWithOneAggregatePerScope()
    {
        var options = NewDatabaseOptions();
        await SeedStatisticsJobsAsync(options);

        using var db = new SealForgeDbContext(options);
        var cutoff = DateTimeOffset.UtcNow.AddHours(-24);
        var (personal, personalCounter) = await LoadScopeStatisticsAsync(
            db.SigningJobs.AsNoTracking().Where(job => job.UserId == CurrentUserId),
            cutoff);

        Assert.Equal(8, Read(personal, "TotalJobs"));
        Assert.Equal(1, Read(personal, "ReadyJobs"));
        Assert.Equal(2, Read(personal, "InProgressJobs"));
        Assert.Equal(3, Read(personal, "FailedJobs"));
        Assert.Equal(2, Read(personal, "ExpiredCancelledJobs"));
        Assert.Equal(8, Read(personal, "Last24HourJobs"));
        Assert.Equal(1, personalCounter.Executions);
        AssertSingleConstantGroupBy(personalCounter.Expressions);

        var (systemWide, systemCounter) = await LoadScopeStatisticsAsync(
            db.SigningJobs.AsNoTracking(),
            cutoff);

        Assert.Equal(10, Read(systemWide, "TotalJobs"));
        Assert.Equal(2, Read(systemWide, "ReadyJobs"));
        Assert.Equal(3, Read(systemWide, "InProgressJobs"));
        Assert.Equal(3, Read(systemWide, "FailedJobs"));
        Assert.Equal(2, Read(systemWide, "ExpiredCancelledJobs"));
        Assert.Equal(9, Read(systemWide, "Last24HourJobs"));
        Assert.Equal(1, systemCounter.Executions);
        AssertSingleConstantGroupBy(systemCounter.Expressions);
        Assert.Equal(2, personalCounter.Executions + systemCounter.Executions);
    }

    [Fact]
    public async Task DashboardStatistics_UnknownLegacyStatusCountsOnlyInTotal()
    {
        var options = NewDatabaseOptions();
        await using (var seed = new SealForgeDbContext(options))
        {
            var job = ReadyJob("legacy-status", CurrentUserId);
            SetStatus(job, (SigningJobStatus)999);
            seed.SigningJobs.Add(job);
            await seed.SaveChangesAsync();
        }

        await using var db = new SealForgeDbContext(options);
        var (statistics, counter) = await LoadScopeStatisticsAsync(
            db.SigningJobs.AsNoTracking(),
            DateTimeOffset.UtcNow.AddHours(-24));

        // Unknown/NULL legacy status values must never be parsed into the enum;
        // they contribute to Total and to nothing else, matching the old CountAsync
        // predicates.
        Assert.Equal(1, Read(statistics, "TotalJobs"));
        Assert.Equal(0, Read(statistics, "ReadyJobs"));
        Assert.Equal(0, Read(statistics, "InProgressJobs"));
        Assert.Equal(0, Read(statistics, "FailedJobs"));
        Assert.Equal(0, Read(statistics, "ExpiredCancelledJobs"));
        Assert.Equal(1, Read(statistics, "Last24HourJobs"));
        Assert.Equal(1, counter.Executions);
        AssertSingleConstantGroupBy(counter.Expressions);
    }

    [Fact]
    public async Task DashboardStatistics_EmptyScopeReturnsZeroCountersInOneQuery()
    {
        var options = NewDatabaseOptions();
        await using var db = new SealForgeDbContext(options);
        var (statistics, counter) = await LoadScopeStatisticsAsync(
            db.SigningJobs.AsNoTracking(),
            DateTimeOffset.UtcNow.AddHours(-24));

        Assert.Equal(0, Read(statistics, "TotalJobs"));
        Assert.Equal(0, Read(statistics, "ReadyJobs"));
        Assert.Equal(0, Read(statistics, "InProgressJobs"));
        Assert.Equal(0, Read(statistics, "FailedJobs"));
        Assert.Equal(0, Read(statistics, "ExpiredCancelledJobs"));
        Assert.Equal(0, Read(statistics, "Last24HourJobs"));
        Assert.Equal(1, counter.Executions);
        AssertSingleConstantGroupBy(counter.Expressions);
    }

    [Fact]
    public async Task DashboardStatistics_RendersPersonalAndSystemCounters()
    {
        await using var context = CreateDashboardContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        await SeedStatisticsJobsAsync(options);
        RegisterDashboardServices(context);

        var cut = context.Render<DashboardPage>();
        cut.WaitForAssertion(() =>
            Assert.Contains("aria-label=\"All users — Total jobs\"", cut.Markup));

        Assert.Equal("8", Value(cut, "Total jobs"));
        Assert.Equal("2", Value(cut, "In progress"));
        Assert.Equal("1", Value(cut, "Ready"));
        Assert.Equal("3", Value(cut, "Failed"));
        Assert.Equal("2", Value(cut, "Expired"));
        Assert.Equal("10", Value(cut, "All users — Total jobs"));
        Assert.Equal("3", Value(cut, "All users — In progress"));
        Assert.Equal("2", Value(cut, "All users — Ready"));
    }

    [Fact]
    public async Task DashboardHealth_ShowsWorstLiveStatusWithoutAdminWarnings()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("database", new FixedHealthCheck(HealthStatus.Healthy, "Database is reachable.")),
            ("worker", new FixedHealthCheck(HealthStatus.Degraded, "Worker needs attention.")),
            ("storage", new FixedHealthCheck(HealthStatus.Unhealthy, "Storage is unavailable.")));
        await using var context = CreateDashboardContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        await SeedStatisticsJobsAsync(options);
        RegisterDashboardServices(context, snapshotService);
        context.Services.AddSingleton<IHealthWarningService>(
            new StaticHealthWarningService(Warning("ADMIN_ONLY_WARNING")));

        var cut = context.Render<DashboardPage>();
        cut.WaitForAssertion(() => Assert.Contains("aria-label=\"System health\"", cut.Markup));

        var healthCard = cut.Find("[aria-label='System health']");
        Assert.Contains("Unhealthy", healthCard.TextContent);
        Assert.Contains("2 checks need attention.", healthCard.TextContent);
        Assert.DoesNotContain("ADMIN_ONLY_WARNING", cut.Markup);
    }

    [Fact]
    public async Task DashboardStatistics_FailedLoadShowsTheErrorState()
    {
        // A principal without a user id makes the statistics load fail; the
        // error alert must still render instead of a stale or empty success view.
        await using var context = CreateDashboardContext();
        UiRenderTestHelpers.AddDatabase(context);
        RegisterDashboardServices(context);
        var authorization = context.AddAuthorization();
        authorization.SetAuthorized("Interactive User");
        authorization.SetPolicies(AuthConstants.InteractiveUserPolicy);

        var cut = context.Render<DashboardPage>();
        cut.WaitForAssertion(() =>
            Assert.Contains("Dashboard statistics are currently unavailable", cut.Markup));
    }

    // ── Badge label and color assertions ─────────────────────

    [Fact]
    public async Task HealthCards_HealthyEntryShowsHealthySuccess()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("postgres", new FixedHealthCheck(HealthStatus.Healthy, "PostgreSQL is reachable.")));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PostgreSQL']")));

        var card = cut.Find("[role='region'][aria-label='PostgreSQL']");
        Assert.Equal("Healthy", CardBadge(cut, "PostgreSQL"));
        AssertCardBadgeColor(cut, "PostgreSQL", "success");
        Assert.Contains("sf-health-card--healthy", card.ClassName);
    }

    [Fact]
    public async Task HealthCards_DegradedEntryShowsNeedsAttentionWarning()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("worker", new FixedHealthCheck(HealthStatus.Degraded, "Heartbeat is stale.")));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Worker']")));

        var card = cut.Find("[role='region'][aria-label='Worker']");
        Assert.Equal("Warning", CardBadge(cut, "Worker"));
        AssertCardBadgeColor(cut, "Worker", "warning");
        Assert.Contains("sf-health-card--degraded", card.ClassName);
    }

    [Fact]
    public async Task HealthCards_UnhealthyEntryShowsUnavailableError()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("postgres", new FixedHealthCheck(HealthStatus.Unhealthy, "PostgreSQL is down.")));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PostgreSQL']")));

        var card = cut.Find("[role='region'][aria-label='PostgreSQL']");
        Assert.Equal("Unhealthy", CardBadge(cut, "PostgreSQL"));
        AssertCardBadgeColor(cut, "PostgreSQL", "error");
        Assert.Contains("sf-health-card--unhealthy", card.ClassName);
    }

    [Fact]
    public async Task HealthCards_MissingEntryShowsNotReportedNeutral()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("postgres", new FixedHealthCheck(HealthStatus.Healthy, "PostgreSQL is reachable.")));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Worker']")));

        var card = cut.Find("[role='region'][aria-label='Worker']");
        Assert.Equal("Not reported", CardBadge(cut, "Worker"));
        AssertCardBadgeColor(cut, "Worker", "default");
        Assert.Contains("sf-health-card--neutral", card.ClassName);
    }

    [Fact]
    public async Task HealthCards_MissingPostgresEntryShowsNotReportedNeutral()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("worker", new FixedHealthCheck(HealthStatus.Healthy, "Worker is active.")));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PostgreSQL']")));

        var card = cut.Find("[role='region'][aria-label='PostgreSQL']");
        Assert.Equal("Not reported", CardValue(cut, "PostgreSQL"));
        Assert.Equal("Not reported", CardBadge(cut, "PostgreSQL"));
        AssertCardBadgeColor(cut, "PostgreSQL", "default");
        Assert.Contains("sf-health-card--neutral", card.ClassName);
    }

    // ── TSA state on Token health ────────────────────────────

    [Fact]
    public async Task HealthCards_RegisteredTokenTsaReachableKeepsHealthyToken()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken() with
            {
                TimestampReachable = true,
                TimestampUrl = "https://tsa.example.test"
            });
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Token']")));

        var token = cut.Find("[role='region'][aria-label='Token']");
        Assert.Equal("Healthy", CardBadge(cut, "Token"));
        AssertCardBadgeColor(cut, "Token", "success");
        Assert.Contains("sf-health-card--healthy", token.ClassName);
        Assert.DoesNotContain("TSA", token.TextContent);

        await token.QuerySelector(".sf-health-card__body")!
            .ClickAsync(new MouseEventArgs());
        provider.WaitForAssertion(() =>
            Assert.NotEmpty(provider.FindAll(".sf-health-details-dialog")));
        var dialog = provider.Find(".sf-health-details-dialog");
        Assert.Equal("Reachable", DetailFieldValue(dialog, "Timestamp authority"));
        Assert.Equal("https://tsa.example.test", DetailFieldValue(dialog, "Timestamp URL"));
    }

    [Fact]
    public async Task HealthCards_RegisteredTokenTsaMissingShowsWarningNote()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken() with
            {
                TimestampUrl = "",
                TimestampReachable = false
            });
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Token']")));

        var token = cut.Find("[role='region'][aria-label='Token']");
        Assert.Equal("Warning", CardBadge(cut, "Token"));
        AssertCardBadgeColor(cut, "Token", "warning");
        Assert.Contains("sf-health-card--degraded", token.ClassName);
        Assert.Contains("TSA not configured", token.TextContent);

        await token.QuerySelector(".sf-health-card__body")!
            .ClickAsync(new MouseEventArgs());
        provider.WaitForAssertion(() =>
            Assert.NotEmpty(provider.FindAll(".sf-health-details-dialog")));
        Assert.Equal("Not configured",
            DetailFieldValue(provider.Find(".sf-health-details-dialog"), "Timestamp authority"));
    }

    [Fact]
    public async Task HealthCards_RegisteredTokenTsaUnreachableShowsWarningNote()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken() with
            {
                TimestampReachable = false,
                TimestampUrl = "https://tsa.example.test"
            });
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Token']")));

        var token = cut.Find("[role='region'][aria-label='Token']");
        Assert.Equal("Warning", CardBadge(cut, "Token"));
        AssertCardBadgeColor(cut, "Token", "warning");
        Assert.Contains("sf-health-card--degraded", token.ClassName);
        Assert.Contains("TSA unreachable", token.TextContent);
    }

    [Fact]
    public async Task HealthCards_TsaBeforeRegistrationIsNotRequired()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken() with
            {
                RegisteredTokenId = null,
                TimestampUrl = "",
                TimestampReachable = false
            });
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Token']")));

        var token = cut.Find("[role='region'][aria-label='Token']");
        Assert.DoesNotContain("TSA", token.TextContent);

        await token.QuerySelector(".sf-health-card__body")!
            .ClickAsync(new MouseEventArgs());
        provider.WaitForAssertion(() =>
            Assert.NotEmpty(provider.FindAll(".sf-health-details-dialog")));
        Assert.Equal("Not required",
            DetailFieldValue(provider.Find(".sf-health-details-dialog"), "Timestamp authority"));
    }

    [Fact]
    public async Task HealthCards_UnregisteredTokenShowsNotConfiguredNeutralAndSigningBlocked()
    {
        var status = UiTestData.DetectedToken() with
        {
            RegisteredTokenId = null,
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "TOKEN_NOT_CONFIGURED",
                "No signing token is registered.")
        };
        var snapshotService = await CreateSnapshotServiceAsync(status);
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Token']")));

        var token = cut.Find("[role='region'][aria-label='Token']");
        Assert.Equal("Not configured", CardBadge(cut, "Token"));
        AssertCardBadgeColor(cut, "Token", "default");
        Assert.Contains("sf-health-card--neutral", token.ClassName);
        Assert.Equal("Not configured", CardValue(cut, "Token"));

        await token.QuerySelector(".sf-health-card__body")!
            .ClickAsync(new MouseEventArgs());
        provider.WaitForAssertion(() =>
            Assert.NotEmpty(provider.FindAll(".sf-health-details-dialog")));
        var dialog = provider.Find(".sf-health-details-dialog");
        Assert.Equal("Blocked", DetailFieldValue(dialog, "Signing readiness"));
        Assert.Equal("Not required", DetailFieldValue(dialog, "Timestamp authority"));
    }

    // ── Worker tool details ──────────────────────────────────

    [Fact]
    public async Task HealthDetailsDialog_WorkerShowsJsignAndVerificationReady()
    {
        var status = UiTestData.DetectedToken() with
        {
            ToolsReady = true,
            Tools = new ToolsStatus(JsignAvailable: true, VerificationAvailable: true)
        };
        var snapshotService = await CreateSnapshotServiceAsync(status);
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Worker']")));
        await cut.Find("[role='region'][aria-label='Worker'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() =>
            Assert.NotEmpty(provider.FindAll(".sf-health-details-dialog")));
        var dialog = provider.Find(".sf-health-details-dialog");
        Assert.Equal("Ready", DetailFieldValue(dialog, "Jsign"));
        Assert.Equal("Ready", DetailFieldValue(dialog, "Verification"));
    }

    [Fact]
    public async Task HealthDetailsDialog_WorkerShowsMissingTools()
    {
        var status = UiTestData.DetectedToken() with
        {
            ToolsReady = false,
            Tools = new ToolsStatus(JsignAvailable: false, VerificationAvailable: false)
        };
        var snapshotService = await CreateSnapshotServiceAsync(status);
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Worker']")));
        await cut.Find("[role='region'][aria-label='Worker'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() =>
            Assert.NotEmpty(provider.FindAll(".sf-health-details-dialog")));
        var dialog = provider.Find(".sf-health-details-dialog");
        Assert.Equal("Missing", DetailFieldValue(dialog, "Jsign"));
        Assert.Equal("Missing", DetailFieldValue(dialog, "Verification"));
    }

    [Fact]
    public async Task HealthDetailsDialog_WorkerToolReadinessUnknownStaysNeutral()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("token-health", new FixedHealthCheck(
                HealthStatus.Degraded,
                "Worker omitted tool readiness.",
                new Dictionary<string, object>())));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='Worker']")));
        await cut.Find("[role='region'][aria-label='Worker'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() =>
            Assert.NotEmpty(provider.FindAll(".sf-health-details-dialog")));
        var dialog = provider.Find(".sf-health-details-dialog");
        Assert.Equal("Not reported", DetailFieldValue(dialog, "Jsign"));
        Assert.Equal("Not reported", DetailFieldValue(dialog, "Verification"));
    }

    // ── PKCS#11 modules status ───────────────────────────────

    [Fact]
    public async Task HealthCards_ModulesAllLoadedShowsHealthyBadge()
    {
        var slots = new TokenSlotsResponse(
            Tokens: [],
            LoadedLibraries:
            [
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/opensc-pkcs11.so",
                    Pkcs11LibraryLoadStatus.Loaded,
                    null,
                    null),
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/another.so",
                    Pkcs11LibraryLoadStatus.Loaded,
                    null,
                    null)
            ],
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable);
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken(), slots);
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));

        var card = cut.Find("[role='region'][aria-label='PKCS#11 modules']");
        Assert.Equal("Healthy", CardBadge(cut, "PKCS#11 modules"));
        AssertCardBadgeColor(cut, "PKCS#11 modules", "success");
        Assert.Contains("sf-health-card--healthy", card.ClassName);
        Assert.Contains("2 of 2 modules loaded", card.TextContent);
    }

    [Fact]
    public async Task HealthCards_ModulesPartialFailureShowsNeedsAttentionWarning()
    {
        var slots = new TokenSlotsResponse(
            Tokens: [],
            LoadedLibraries:
            [
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/opensc-pkcs11.so",
                    Pkcs11LibraryLoadStatus.Loaded,
                    null,
                    null),
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/broken.so",
                    Pkcs11LibraryLoadStatus.LoadFailed,
                    Pkcs11ModuleFailureCode.UnknownLoadFailure,
                    "PKCS#11 module initialization failed.")
            ],
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable);
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken(), slots);
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));

        var card = cut.Find("[role='region'][aria-label='PKCS#11 modules']");
        Assert.Equal("Warning", CardBadge(cut, "PKCS#11 modules"));
        AssertCardBadgeColor(cut, "PKCS#11 modules", "warning");
        Assert.Contains("sf-health-card--degraded", card.ClassName);
        Assert.Contains("1 of 2", card.TextContent);
        Assert.Contains("1 failed", card.TextContent);
    }

    [Fact]
    public async Task HealthCards_ModulesAllFailedShowsUnavailableError()
    {
        var slots = new TokenSlotsResponse(
            Tokens: [],
            LoadedLibraries:
            [
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/broken1.so",
                    Pkcs11LibraryLoadStatus.LoadFailed,
                    Pkcs11ModuleFailureCode.UnknownLoadFailure,
                    "Failed to load."),
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/broken2.so",
                    Pkcs11LibraryLoadStatus.LoadFailed,
                    Pkcs11ModuleFailureCode.UnknownLoadFailure,
                    "Failed to load.")
            ],
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable);
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken(), slots);
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));

        var card = cut.Find("[role='region'][aria-label='PKCS#11 modules']");
        Assert.Equal("Unhealthy", CardBadge(cut, "PKCS#11 modules"));
        AssertCardBadgeColor(cut, "PKCS#11 modules", "error");
        Assert.Contains("sf-health-card--unhealthy", card.ClassName);
        Assert.Contains("0 of 2", card.TextContent);
    }

    [Fact]
    public async Task HealthCards_ModulesUnreportedShowsNotReportedNeutral()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("token-health", new FixedHealthCheck(
                HealthStatus.Degraded,
                "Module inventory was not reported.",
                new Dictionary<string, object>())));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));

        var card = cut.Find("[role='region'][aria-label='PKCS#11 modules']");
        Assert.Equal("Not reported", CardBadge(cut, "PKCS#11 modules"));
        AssertCardBadgeColor(cut, "PKCS#11 modules", "default");
        Assert.Contains("sf-health-card--neutral", card.ClassName);
        Assert.Contains("Module discovery was not reported", card.TextContent);
    }

    [Fact]
    public async Task HealthCards_ModulesExplicitlyEmptyShowsUnavailableError()
    {
        // An explicit empty list is a reported inventory with no modules loaded,
        // unlike a missing loadedLibraries key, which means "not reported".
        var slots = new TokenSlotsResponse(
            Tokens: [],
            LoadedLibraries: [],
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable);
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken(), slots);
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));

        var card = cut.Find("[role='region'][aria-label='PKCS#11 modules']");
        Assert.Equal("Unhealthy", CardBadge(cut, "PKCS#11 modules"));
        AssertCardBadgeColor(cut, "PKCS#11 modules", "error");
        Assert.Contains("sf-health-card--unhealthy", card.ClassName);
        Assert.Contains("sf-health-card__status--unhealthy", card.InnerHtml);
        Assert.Contains("No PKCS#11 modules were discovered", card.TextContent);
    }

    // ── Warnings-count chip color ────────────────────────────

    [Fact]
    public async Task HealthPage_WarningsChipShowsSuccessColorWhenNone()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.Equal("0 notices",
                cut.Find(".sf-health-warnings .mud-chip").TextContent.Trim()));

        Assert.Equal(Color.Success, WarningsChipColor(cut));
    }

    [Theory]
    [InlineData(HealthWarningSeverity.Critical, Color.Error)]
    [InlineData(HealthWarningSeverity.Warning, Color.Warning)]
    [InlineData(HealthWarningSeverity.Info, Color.Info)]
    public async Task HealthPage_WarningsChipUsesSeverityColor(
        HealthWarningSeverity severity,
        Color expected)
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        await using var context = CreateHealthPageContext(
            snapshotService,
            new StaticHealthWarningService(Warning("TEST_WARNING", severity)));
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.Equal("1 notice",
                cut.Find(".sf-health-warnings .mud-chip").TextContent.Trim()));

        Assert.Equal(expected, WarningsChipColor(cut));
    }

    [Fact]
    public async Task HealthPage_WarningsChipUsesHighestSeverity()
    {
        var snapshotService = await CreateSnapshotServiceAsync(UiTestData.DetectedToken());
        await using var context = CreateHealthPageContext(
            snapshotService,
            new StaticHealthWarningService(
                Warning("INFO_NOTICE", HealthWarningSeverity.Info),
                Warning("WARNING_NOTICE", HealthWarningSeverity.Warning),
                Warning("CRITICAL_NOTICE", HealthWarningSeverity.Critical)));
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.Equal("3 notices",
                cut.Find(".sf-health-warnings .mud-chip").TextContent.Trim()));

        Assert.Equal(Color.Error, WarningsChipColor(cut));
    }

    // ── PostgreSQL rate-limit detail ─────────────────────────

    [Theory]
    [InlineData(false, "Healthy", "sf-health-detail-value--success")]
    [InlineData(true, "Unhealthy", "sf-health-detail-value--error")]
    public async Task HealthDetailsDialog_PostgresShowsRateLimitPersistenceStatus(
        bool failing,
        string expectedLabel,
        string expectedValueClass)
    {
        var state = new RateLimitPersistenceHealthState();
        if (failing)
            state.MarkFailed(new InvalidOperationException("write failed"));

        var snapshotService = await CreateSnapshotServiceAsync(
            ("postgres", new FixedHealthCheck(HealthStatus.Healthy, "PostgreSQL is reachable.")),
            ("rate-limit-persistence", new RateLimitPersistenceHealthCheck(state)));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PostgreSQL']")));

        await cut.Find("[role='region'][aria-label='PostgreSQL'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() => Assert.Contains("PostgreSQL", provider.Markup));
        var dialog = provider.Find(".sf-health-details-dialog");

        Assert.Equal("PostgreSQL", dialog.QuerySelector("h5")!.TextContent.Trim());
        Assert.Equal(expectedLabel, DetailFieldValue(dialog, "Rate-limit persistence"));
        Assert.Contains(expectedValueClass, DetailFieldClass(dialog, "Rate-limit persistence"));
        Assert.Equal("Healthy", CardBadge(cut, "PostgreSQL"));
    }

    [Fact]
    public async Task HealthDetailsDialog_PostgresShowsMissingRateLimitPersistenceAsNotReported()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            ("postgres", new FixedHealthCheck(HealthStatus.Healthy, "PostgreSQL is reachable.")));
        await using var context = CreateHealthPageContext(
            snapshotService,
            new UiHealthWarningService());
        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() =>
            Assert.NotEmpty(cut.FindAll("[role='region'][aria-label='PostgreSQL']")));

        await cut.Find("[role='region'][aria-label='PostgreSQL'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() => Assert.Contains("PostgreSQL", provider.Markup));
        var dialog = provider.Find(".sf-health-details-dialog");

        Assert.Equal("Not reported", DetailFieldValue(dialog, "Rate-limit persistence"));
        Assert.Equal(string.Empty, DetailFieldClass(dialog, "Rate-limit persistence"));
        Assert.Equal("Healthy", CardBadge(cut, "PostgreSQL"));
    }

    // ── Helpers ──────────────────────────────────────────────

    private static BunitContext CreateHealthPageContext(
        HealthSnapshotService snapshotService,
        IHealthWarningService warningService)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.AddLogging();
        context.Services.AddSingleton(snapshotService);
        context.Services.AddSingleton(warningService);
        return context;
    }

    private static BunitContext CreateDashboardContext()
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        return context;
    }

    private static void RegisterDashboardServices(
        BunitContext context,
        HealthSnapshotService? snapshotService = null)
    {
        if (snapshotService is null)
            UiRenderTestHelpers.AddHealthSnapshot(context);
        else
            context.Services.AddSingleton(snapshotService);
        context.Services.AddSingleton<ILogger<DashboardPage>>(
            NullLogger<DashboardPage>.Instance);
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
            .ConfigurePrimaryHttpMessageHandler(() => new StatusSlotsHandler(status, slots));
        services.AddHealthChecks()
            .AddCheck<WorkerTokenHealthCheck>("token-health", failureStatus: HealthStatus.Degraded);

        var provider = services.BuildServiceProvider();
        var snapshotService = new HealthSnapshotService(
            provider.GetRequiredService<HealthCheckService>(),
            provider.GetRequiredService<ILogger<HealthSnapshotService>>());
        await snapshotService.RefreshNowAsync(CancellationToken.None);
        return snapshotService;
    }

    private static async Task<HealthSnapshotService> CreateSnapshotServiceAsync(
        params (string Name, IHealthCheck Check)[] checks)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        var builder = services.AddHealthChecks();
        foreach (var (name, check) in checks)
            builder.AddCheck(name, check);

        var provider = services.BuildServiceProvider();
        var snapshotService = new HealthSnapshotService(
            provider.GetRequiredService<HealthCheckService>(),
            provider.GetRequiredService<ILogger<HealthSnapshotService>>());
        await snapshotService.RefreshNowAsync(CancellationToken.None);
        return snapshotService;
    }

    private static async Task<HealthSnapshotService> CreateUnavailableSnapshotServiceAsync()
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
            .ConfigurePrimaryHttpMessageHandler(() => new UnavailableStatusHandler());
        services.AddHealthChecks()
            .AddCheck<WorkerTokenHealthCheck>("token-health", failureStatus: HealthStatus.Degraded);

        var provider = services.BuildServiceProvider();
        var snapshotService = new HealthSnapshotService(
            provider.GetRequiredService<HealthCheckService>(),
            provider.GetRequiredService<ILogger<HealthSnapshotService>>());
        await snapshotService.RefreshNowAsync(CancellationToken.None);
        return snapshotService;
    }

    private static DbContextOptions<SealForgeDbContext> NewDatabaseOptions() =>
        new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseInMemoryDatabase($"health-dashboard-ui-{Guid.NewGuid():N}")
            .Options;

    private static async Task SeedStatisticsJobsAsync(
        DbContextOptions<SealForgeDbContext> options)
    {
        var otherUserId = Guid.NewGuid();
        var recent = new[]
        {
            Job("queued", CurrentUserId, job => job.Enqueue()),
            Job("processing", CurrentUserId, job =>
            {
                job.Enqueue();
                job.StartProcessing();
            }),
            Job("awaiting", CurrentUserId, job =>
            {
                job.Enqueue();
                job.AwaitPin("PIN required.");
            }),
            ReadyJob("ready", CurrentUserId),
            Job("failed", CurrentUserId, job =>
            {
                job.Enqueue();
                job.StartProcessing();
                job.RecordSignFailure("signing failed");
            }),
            Job("blocked", CurrentUserId, job =>
            {
                job.Enqueue();
                job.BlockByTokenState();
            }),
            Job("cancelled", CurrentUserId, job => job.Cancel()),
            ExpiredJob("expired", CurrentUserId),
            Job("other-created", otherUserId, null)
        };
        var old = ReadyJob("other-ready-old", otherUserId);
        SetCreatedAt(old, DateTimeOffset.UtcNow.AddHours(-25));

        await using var db = new SealForgeDbContext(options);
        db.SigningJobs.AddRange(recent);
        db.SigningJobs.Add(old);
        await db.SaveChangesAsync();
    }

    private static SigningJob Job(
        string id,
        Guid? userId,
        Action<SigningJob>? transition)
    {
        var job = new SigningJob($"{id}.exe", ArtifactType.Exe);
        if (userId.HasValue)
            job.AssignToUser(userId.Value);
        transition?.Invoke(job);
        return job;
    }

    private static SigningJob ReadyJob(string id, Guid? userId) => Job(id, userId, job =>
    {
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload($"{id}-artifact");
    });

    private static SigningJob ExpiredJob(string id, Guid? userId)
    {
        var job = ReadyJob(id, userId);
        job.Expire();
        return job;
    }

    private static void SetCreatedAt(SigningJob job, DateTimeOffset createdAt) =>
        typeof(SigningJob).GetProperty(nameof(SigningJob.CreatedAt))!
            .GetSetMethod(nonPublic: true)!
            .Invoke(job, [createdAt]);

    private static void SetStatus(SigningJob job, SigningJobStatus status) =>
        typeof(SigningJob).GetProperty(nameof(SigningJob.Status))!
            .GetSetMethod(nonPublic: true)!
            .Invoke(job, [status]);

    private static async Task<(object Statistics, QueryExecutionCounter Counter)> LoadScopeStatisticsAsync(
        IQueryable<SigningJob> jobs,
        DateTimeOffset cutoff)
    {
        var counter = new QueryExecutionCounter();
        var counted = new CountingQueryable<SigningJob>(jobs, counter);
        var method = typeof(DashboardPage).GetMethod(
            "LoadScopeStatisticsAsync",
            BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException("LoadScopeStatisticsAsync was not found.");
        var task = (Task)method.Invoke(null, [counted, cutoff])!;
        await task;
        var statistics = task.GetType().GetProperty("Result")!.GetValue(task)!;
        return (statistics, counter);
    }

    private static void AssertSingleConstantGroupBy(IReadOnlyList<Expression> expressions)
    {
        var collector = new GroupByCollector();
        foreach (var expression in expressions)
            collector.Visit(expression);

        var groupBy = Assert.Single(collector.GroupBys);
        var keySelector = (LambdaExpression)StripQuotes(groupBy.Arguments[1]);
        var constant = Assert.IsType<ConstantExpression>(keySelector.Body);
        Assert.Equal(1, constant.Value);
    }

    private static Expression StripQuotes(Expression expression) =>
        expression is UnaryExpression { NodeType: ExpressionType.Quote } quote
            ? quote.Operand
            : expression;

    private static int Read(object statistics, string property) =>
        (int)statistics.GetType().GetProperty(property)!.GetValue(statistics)!;

    private static string Value(IRenderedComponent<DashboardPage> cut, string label) =>
        cut.Find($"[role='region'][aria-label='{label}'] .sf-stat-card__value").TextContent.Trim();

    private static string CardValue(IRenderedComponent<HealthPage> cut, string label) =>
        cut.Find($"[role='region'][aria-label='{label}'] .sf-health-card__value").TextContent.Trim();

    private static string CardBadge(IRenderedComponent<HealthPage> cut, string label) =>
        cut.Find($"[role='region'][aria-label='{label}'] .sf-health-card__status-label").TextContent.Trim();

    private static void AssertCardBadgeColor(
        IRenderedComponent<HealthPage> cut,
        string label,
        string expectedColor)
    {
        var status = expectedColor switch
        {
            "success" => "healthy",
            "warning" => "warning",
            "error" => "unhealthy",
            _ => "neutral"
        };
        Assert.Contains(
            $"sf-health-card__status--{status}",
            cut.Find($"[role='region'][aria-label='{label}'] .sf-health-card__status").ClassName);
    }

    private static string DetailFieldValue(IElement dialog, string label) =>
        DetailFieldRow(dialog, label).QuerySelector("strong")?.TextContent.Trim() ?? "";

    private static string DetailFieldClass(IElement dialog, string label) =>
        DetailFieldRow(dialog, label).QuerySelector("strong")?.ClassName ?? "";

    private static IElement DetailFieldRow(IElement dialog, string label) =>
        dialog.QuerySelectorAll(".sf-health-detail-grid > div")
            .Single(row => row.QuerySelector("span")?.TextContent.Trim() == label);

    private static Color WarningsChipColor(IRenderedComponent<HealthPage> cut) =>
        cut.FindComponents<MudChip<string>>()
            .Single(chip => chip.Markup.Contains("notice", StringComparison.Ordinal))
            .Instance.Color ?? throw new InvalidOperationException(
                "The health warnings count chip must have an explicit color.");

    private static HealthWarning Warning(
        string code,
        HealthWarningSeverity severity = HealthWarningSeverity.Warning) => new()
    {
        Code = code,
        Message = $"{code} message.",
        Severity = severity
    };

    private static string Description(IRenderedComponent<HealthPage> cut, string label) =>
        cut.Find($"[role='region'][aria-label='{label}'] .sf-health-card__description")
            .TextContent.Trim();

    private sealed class ControlledHealthWarningService : IHealthWarningService
    {
        private readonly TaskCompletionSource<List<HealthWarning>> _completion =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<List<HealthWarning>> GetWarningsAsync() => _completion.Task;

        public void Complete(params HealthWarning[] warnings) =>
            _completion.TrySetResult([.. warnings]);
    }

    private sealed class StaticHealthWarningService(params HealthWarning[] warnings)
        : IHealthWarningService
    {
        public Task<List<HealthWarning>> GetWarningsAsync() =>
            Task.FromResult(new List<HealthWarning>(warnings));
    }

    private sealed class FlakyHealthWarningService : IHealthWarningService
    {
        public int Calls { get; private set; }

        public Task<List<HealthWarning>> GetWarningsAsync()
        {
            Calls++;
            if (Calls == 1)
                throw new InvalidOperationException("Warning service unavailable.");

            return Task.FromResult(new List<HealthWarning>
            {
                new()
                {
                    Code = "TOKEN_STATUS_UNAVAILABLE",
                    Message = "Token status could not be read.",
                    Severity = HealthWarningSeverity.Warning
                }
            });
        }
    }

    private sealed class FailThenControlledWarningService : IHealthWarningService
    {
        private readonly TaskCompletionSource<List<HealthWarning>> _retry =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int Calls { get; private set; }

        public Task<List<HealthWarning>> GetWarningsAsync()
        {
            Calls++;
            if (Calls == 1)
                throw new InvalidOperationException("Warning service unavailable.");

            return _retry.Task;
        }

        public void CompleteRetry(params HealthWarning[] warnings) =>
            _retry.TrySetResult([.. warnings]);
    }

    private sealed class SequencedHealthWarningService : IHealthWarningService
    {
        private readonly object _gate = new();
        private readonly Dictionary<int, TaskCompletionSource<List<HealthWarning>>> _controlled = [];
        private readonly Dictionary<int, List<HealthWarning>> _completed = [];
        private int _calls;
        private int _active;
        private int _maxActive;

        public int Calls
        {
            get
            {
                lock (_gate)
                    return _calls;
            }
        }

        public int MaxActiveLoads
        {
            get
            {
                lock (_gate)
                    return _maxActive;
            }
        }

        public Task<List<HealthWarning>> GetWarningsAsync()
        {
            Task<List<HealthWarning>> task;
            lock (_gate)
            {
                _calls++;
                if (_calls == 1)
                    return Task.FromResult(new List<HealthWarning>());

                var completion = new TaskCompletionSource<List<HealthWarning>>(
                    TaskCreationOptions.RunContinuationsAsynchronously);
                _controlled[_calls] = completion;
                if (_completed.Remove(_calls, out var completed))
                    completion.TrySetResult(completed);

                task = completion.Task;
                _active++;
                _maxActive = Math.Max(_maxActive, _active);
            }

            return TrackAsync(task);
        }

        private async Task<List<HealthWarning>> TrackAsync(Task<List<HealthWarning>> task)
        {
            try
            {
                return await task;
            }
            finally
            {
                lock (_gate)
                    _active--;
            }
        }

        public void CompleteControlled(int callNumber, params HealthWarning[] warnings)
        {
            lock (_gate)
            {
                if (_controlled.TryGetValue(callNumber, out var completion))
                    completion.TrySetResult([.. warnings]);
                else
                    _completed[callNumber] = [.. warnings];
            }
        }
    }

    private sealed class FixedHealthCheck(
        HealthStatus status,
        string? description = null,
        IReadOnlyDictionary<string, object>? data = null) : IHealthCheck
    {
        public Task<HealthCheckResult> CheckHealthAsync(
            HealthCheckContext context,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new HealthCheckResult(status, description, data: data));
    }

    private sealed class FailingHealthCheckService : HealthCheckService
    {
        public override Task<HealthReport> CheckHealthAsync(
            Func<HealthCheckRegistration, bool>? predicate,
            CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Health checks are unavailable.");
    }

    private sealed class UnavailableStatusHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
    }

    private sealed class StatusSlotsHandler : HttpMessageHandler
    {
        private readonly HardwareTokenStatusResponse _status;
        private readonly TokenSlotsResponse? _slots;

        public StatusSlotsHandler(HardwareTokenStatusResponse status, TokenSlotsResponse? slots)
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
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));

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

    private sealed class QueryExecutionCounter
    {
        public int Executions { get; set; }

        public List<Expression> Expressions { get; } = [];
    }

    private sealed class GroupByCollector : ExpressionVisitor
    {
        public List<MethodCallExpression> GroupBys { get; } = [];

        protected override Expression VisitMethodCall(MethodCallExpression node)
        {
            if (node.Method.DeclaringType == typeof(Queryable) &&
                node.Method.Name == nameof(Queryable.GroupBy))
            {
                GroupBys.Add(node);
            }

            return base.VisitMethodCall(node);
        }
    }

    /// <summary>
    /// Wraps an EF query so every terminal execution is counted without requiring
    /// a relational provider. Counts query executions, not physical SQL statements.
    /// </summary>
    private sealed class CountingQueryable<T> : IOrderedQueryable<T>, IAsyncEnumerable<T>
    {
        private readonly IQueryable<T> _inner;
        private readonly QueryExecutionCounter _counter;

        public CountingQueryable(IQueryable<T> inner, QueryExecutionCounter counter)
        {
            _inner = inner;
            _counter = counter;
            Provider = new CountingQueryProvider(inner.Provider, counter);
            Expression = inner.Expression;
        }

        public Type ElementType => typeof(T);
        public Expression Expression { get; }
        public IQueryProvider Provider { get; }

        public IEnumerator<T> GetEnumerator() => _inner.GetEnumerator();
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

        public async IAsyncEnumerator<T> GetAsyncEnumerator(
            CancellationToken cancellationToken = default)
        {
            // EF's ToDictionaryAsync enumerates through IAsyncEnumerable.
            _counter.Executions++;
            await foreach (var item in ((IAsyncEnumerable<T>)_inner)
                               .WithCancellation(cancellationToken))
                yield return item;
        }
    }

    private sealed class CountingQueryProvider : IAsyncQueryProvider
    {
        private readonly IQueryProvider _inner;
        private readonly QueryExecutionCounter _counter;

        public CountingQueryProvider(IQueryProvider inner, QueryExecutionCounter counter)
        {
            _inner = inner;
            _counter = counter;
        }

        public IQueryable CreateQuery(Expression expression) =>
            _inner.CreateQuery(expression);

        public IQueryable<TElement> CreateQuery<TElement>(Expression expression) =>
            new CountingQueryable<TElement>(
                _inner.CreateQuery<TElement>(expression), _counter);

        public object? Execute(Expression expression)
        {
            _counter.Executions++;
            _counter.Expressions.Add(expression);
            return _inner.Execute(expression);
        }

        public TResult Execute<TResult>(Expression expression)
        {
            _counter.Executions++;
            _counter.Expressions.Add(expression);
            return _inner.Execute<TResult>(expression);
        }

        public TResult ExecuteAsync<TResult>(
            Expression expression,
            CancellationToken cancellationToken = default)
        {
            _counter.Executions++;
            _counter.Expressions.Add(expression);
            return ((IAsyncQueryProvider)_inner).ExecuteAsync<TResult>(
                expression, cancellationToken);
        }
    }
}
