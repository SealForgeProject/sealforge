using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Web.HealthChecks;
using SealForge.Web.Services;
using System.Net;
using System.Net.Http.Json;
using HealthPage = SealForge.Web.Components.Pages.Admin.Health.Index;

namespace SealForge.Tests;

/// <summary>
/// UI contract for the Health page "PKCS#11 modules" card — value, status
/// label/color, and card class derived from the worker token-slots inventory.
/// </summary>
public sealed class HealthPkcs11ModulesUiContractTests
{
    [Fact]
    public async Task Pkcs11ModulesCard_TwoLoaded_ShowsGreenHealthy()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken(),
            new TokenSlotsResponse(
                Tokens: [],
                LoadedLibraries:
                [
                    new Pkcs11LibraryInventory(
                        "/usr/lib/pkcs11/opensc-pkcs11.so",
                        Pkcs11LibraryLoadStatus.Loaded,
                        null,
                        null),
                    new Pkcs11LibraryInventory(
                        "/usr/lib/pkcs11/softhsm2.so",
                        Pkcs11LibraryLoadStatus.Loaded,
                        null,
                        null)
                ],
                CheckedAtUtc: DateTimeOffset.UtcNow,
                PcscDiagnostic: PcscDiagnosticStatus.Reachable));

        await using var context = CreateHealthPageContext(snapshotService);
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() => Assert.NotEmpty(
            cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));
        var card = cut.Find("[role='region'][aria-label='PKCS#11 modules']");

        Assert.Contains("2 loaded", card.TextContent);
        Assert.Contains("Healthy", card.TextContent);
        Assert.Contains("sf-health-card__status--healthy", card.InnerHtml);
        Assert.Contains("sf-health-card--healthy", card.ClassName);
    }

    [Fact]
    public async Task Pkcs11ModulesCard_OneLoadedOneFailed_ShowsWarningFailed()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken(),
            new TokenSlotsResponse(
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
                PcscDiagnostic: PcscDiagnosticStatus.Reachable));

        await using var context = CreateHealthPageContext(snapshotService);
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() => Assert.NotEmpty(
            cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));
        var card = cut.Find("[role='region'][aria-label='PKCS#11 modules']");

        Assert.Contains("1 loaded", card.TextContent);
        Assert.Contains("1 failed", card.TextContent);
        Assert.Contains("sf-health-card__status--warning", card.InnerHtml);
        Assert.Contains("sf-health-card--degraded", card.ClassName);
    }

    [Fact]
    public async Task Pkcs11ModulesCard_AllFailed_ShowsErrorFailed()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken(),
            new TokenSlotsResponse(
                Tokens: [],
                LoadedLibraries:
                [
                    new Pkcs11LibraryInventory(
                        "/usr/lib/pkcs11/broken.so",
                        Pkcs11LibraryLoadStatus.LoadFailed,
                        Pkcs11ModuleFailureCode.UnknownLoadFailure,
                        "PKCS#11 module initialization failed."),
                    new Pkcs11LibraryInventory(
                        "/usr/lib/pkcs11/missing.so",
                        Pkcs11LibraryLoadStatus.Missing,
                        Pkcs11ModuleFailureCode.FileNotFound,
                        "PKCS#11 module not found.")
                ],
                CheckedAtUtc: DateTimeOffset.UtcNow,
                PcscDiagnostic: PcscDiagnosticStatus.NotConfigured));

        await using var context = CreateHealthPageContext(snapshotService);
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() => Assert.NotEmpty(
            cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));
        var card = cut.Find("[role='region'][aria-label='PKCS#11 modules']");

        Assert.Contains("None loaded", card.TextContent);
        Assert.Contains("2 failed", card.TextContent);
        Assert.Contains("sf-health-card__status--unhealthy", card.InnerHtml);
        Assert.Contains("sf-health-card--unhealthy", card.ClassName);
    }

    [Fact]
    public async Task Pkcs11ModulesCard_TokenSlotsUnavailable_ShowsNotReportedNeutral()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken(),
            slots: null,
            slotsStatus: HttpStatusCode.ServiceUnavailable);

        await using var context = CreateHealthPageContext(snapshotService);
        var cut = context.Render<HealthPage>();

        cut.WaitForAssertion(() => Assert.NotEmpty(
            cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));
        var card = cut.Find("[role='region'][aria-label='PKCS#11 modules']");

        Assert.Contains("Not reported", card.TextContent);
        Assert.Contains("Module discovery was not reported", card.TextContent);
        Assert.Contains("sf-health-card__status--neutral", card.InnerHtml);
        Assert.Contains("sf-health-card--neutral", card.ClassName);
    }

    [Fact]
    public async Task Pkcs11ModulesCard_DialogListsEveryModuleAndPcscDiagnostic()
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken(),
            new TokenSlotsResponse(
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
                PcscDiagnostic: PcscDiagnosticStatus.Reachable,
                PcscReaderCount: 1));

        await using var context = CreateHealthPageContext(snapshotService);
        var provider = context.Render<MudBlazor.MudDialogProvider>();
        var cut = context.Render<HealthPage>();
        cut.WaitForAssertion(() => Assert.NotEmpty(
            cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));

        await cut.Find("[role='region'][aria-label='PKCS#11 modules'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());

        provider.WaitForAssertion(() => Assert.Contains("PKCS#11 Modules", provider.Markup));

        // Every module is listed with path and status.
        Assert.Contains("/usr/lib/pkcs11/opensc-pkcs11.so", provider.Markup);
        Assert.Contains("Loaded", provider.Markup);
        Assert.Contains("/usr/lib/pkcs11/broken.so", provider.Markup);
        Assert.Contains("Load failed", provider.Markup);

        // The failure code and reason are delivered through the warning tooltip.
        var failureTooltip = Assert.Single(provider.FindComponents<MudBlazor.MudTooltip>());
        Assert.Equal(
            "UnknownLoadFailure: PKCS#11 module initialization failed.",
            failureTooltip.Instance.Text);

        // PC/SC diagnostic row from the same response.
        Assert.Contains("PC/SC diagnostic", provider.Markup);
        Assert.Contains("Reachable (1 reader)", provider.Markup);

        // Modules render as a stable fixed-layout table (paths wrap in-cell).
        // A failed module shows a warning icon instead of a third column; the
        // failure code and reason live in that icon's tooltip.
        Assert.Contains("health-modules-table", provider.Markup);
        Assert.Contains(">Module<", provider.Markup);
        Assert.Contains(">Status<", provider.Markup);
        Assert.DoesNotContain(">Failure detail<", provider.Markup);
        Assert.Single(provider.FindAll(".sf-health-modules-table__failure-icon"));
    }

    [Fact]
    public async Task Pkcs11ModulesCard_DialogShowsNoReadersForReachableZeroReaders()
    {
        var markup = await RenderPcscDiagnosticAsync(readerCount: 0);

        Assert.Contains("Reachable (no readers)", markup);
    }

    [Fact]
    public async Task Pkcs11ModulesCard_DialogShowsReaderCountUnavailableForOldWorker()
    {
        var markup = await RenderPcscDiagnosticAsync(readerCount: null);

        Assert.Contains("Reachable (reader count unavailable)", markup);
    }

    private static async Task<string> RenderPcscDiagnosticAsync(int? readerCount)
    {
        var snapshotService = await CreateSnapshotServiceAsync(
            UiTestData.DetectedToken(),
            new TokenSlotsResponse(
                Tokens: [],
                LoadedLibraries: [],
                CheckedAtUtc: DateTimeOffset.UtcNow,
                PcscDiagnostic: PcscDiagnosticStatus.Reachable,
                PcscReaderCount: readerCount));

        await using var context = CreateHealthPageContext(snapshotService);
        var provider = context.Render<MudBlazor.MudDialogProvider>();
        var cut = context.Render<HealthPage>();
        cut.WaitForAssertion(() => Assert.NotEmpty(
            cut.FindAll("[role='region'][aria-label='PKCS#11 modules']")));

        await cut.Find("[role='region'][aria-label='PKCS#11 modules'] .sf-health-card__body")
            .ClickAsync(new MouseEventArgs());
        provider.WaitForAssertion(() => Assert.Contains("PC/SC diagnostic", provider.Markup));
        return provider.Markup;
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
        TokenSlotsResponse? slots,
        HttpStatusCode slotsStatus = HttpStatusCode.OK)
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
            .ConfigurePrimaryHttpMessageHandler(() => new StatusSlotsHandler(status, slots, slotsStatus));
        services.AddHealthChecks()
            .AddCheck<WorkerTokenHealthCheck>("token-health", failureStatus: HealthStatus.Degraded);

        var provider = services.BuildServiceProvider();
        var snapshotService = new HealthSnapshotService(
            provider.GetRequiredService<HealthCheckService>(),
            provider.GetRequiredService<ILogger<HealthSnapshotService>>());
        await snapshotService.RefreshNowAsync(CancellationToken.None);
        return snapshotService;
    }

    private sealed class StatusSlotsHandler : HttpMessageHandler
    {
        private readonly HardwareTokenStatusResponse _status;
        private readonly TokenSlotsResponse? _slots;
        private readonly HttpStatusCode _slotsStatus;

        public StatusSlotsHandler(
            HardwareTokenStatusResponse status,
            TokenSlotsResponse? slots,
            HttpStatusCode slotsStatus = HttpStatusCode.OK)
        {
            _status = status;
            _slots = slots;
            _slotsStatus = slotsStatus;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            if (request.RequestUri?.AbsolutePath == "/api/v1/token-slots")
            {
                if (_slots is null)
                {
                    return Task.FromResult(new HttpResponseMessage(_slotsStatus));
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
