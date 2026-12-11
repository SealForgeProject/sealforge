using System.Collections.Concurrent;
using Bunit;
using Bunit.TestDoubles;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using AuditPage = SealForge.Web.Components.Pages.Admin.Audit.Index;

namespace SealForge.Tests;

/// <summary>
/// Interactive contract for the admin audit log: one Filter-then-Export header,
/// export format chosen in a confirmation modal, realtime latest-wins filters,
/// and row details behind an Actions dialog instead of an inline payload column.
/// </summary>
public sealed class AuditLogUiTests
{
    [Fact]
    public async Task ExportModal_OwnsFormatChoice_AndBuildsSelectedUrl()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options, Event("LoginSucceeded", "Success", "AdminUser", "admin-login"));
        var navigation = Assert.IsType<BunitNavigationManager>(
            context.Services.GetRequiredService<NavigationManager>());

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));

        // Header keeps the shared list order — Filter, Refresh, then the primary action.
        var headerActions = cut.FindAll("button")
            .Where(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal)
                || button.TextContent.Trim() is "Refresh" or "Export")
            .ToList();
        Assert.Equal(3, headerActions.Count);
        Assert.StartsWith("Filter", headerActions[0].TextContent.Trim(), StringComparison.Ordinal);
        Assert.Equal("Refresh", headerActions[1].TextContent.Trim());
        Assert.Equal("Export", headerActions[2].TextContent.Trim());

        // No header format select and no record-count/export caption on the list surface.
        Assert.Empty(cut.FindAll("#audit-format"));
        Assert.DoesNotContain("Export format", cut.Markup);
        Assert.DoesNotContain("limited to the latest", cut.Markup);
        Assert.DoesNotContain("Showing the latest", cut.Markup);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Export", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        Assert.Single(cut.FindAll(".mud-overlay-scrim.mud-overlay-dark"));
        var modal = cut.Find("[role='dialog'][aria-label='Export audit log']");
        Assert.Contains("10,000", modal.TextContent);
        Assert.Contains("application time zone", modal.TextContent, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("include offsets", modal.TextContent, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("redacted", modal.TextContent);

        var format = cut.FindComponents<MudSelect<string>>()
            .Single(select => select.Instance.Label == "Export format");
        await cut.InvokeAsync(() => format.Instance.ValueChanged.InvokeAsync("json"));
        await cut.FindAll("[role='dialog'][aria-label='Export audit log'] button")
            .Single(button => button.TextContent.Trim() == "Export")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='Export audit log']")));
        var exported = Assert.Single(navigation.History).Uri;
        Assert.Contains(AuditLogExportUrlBuilder.Endpoint, exported, StringComparison.Ordinal);
        Assert.Contains("format=json", exported, StringComparison.Ordinal);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Export", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        var reopenedFormat = cut.FindComponents<MudSelect<string>>()
            .Single(select => select.Instance.Label == "Export format");
        await cut.InvokeAsync(() => reopenedFormat.Instance.ValueChanged.InvokeAsync("csv"));
        await cut.FindAll("[role='dialog'][aria-label='Export audit log'] button")
            .Single(button => button.TextContent.Trim() == "Export")
            .ClickAsync(new MouseEventArgs());
        Assert.Contains("format=csv", navigation.History.First().Uri, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Export_WithStaleMfa_OpensVerificationInsteadOfNavigating()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options, Event("LoginSucceeded", "Success", "AdminUser", "admin-login"));
        var authorization = Assert.IsType<UiAdminAuthorizationService>(
            context.Services.GetRequiredService<IAdminActionAuthorizationService>());
        authorization.Current = new AdminActionAuthorization
        {
            IsAdmin = true,
            IsMfaAuthenticated = true,
            IsMfaFresh = false,
            AdminUserId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        };
        var navigation = Assert.IsType<BunitNavigationManager>(
            context.Services.GetRequiredService<NavigationManager>());

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Export", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        await cut.FindAll("[role='dialog'][aria-label='Export audit log'] button")
            .Single(button => button.TextContent.Trim() == "Export")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains(
            "aria-label=\"MFA verification\"", cut.Markup, StringComparison.Ordinal));
        Assert.Contains("exporting the audit log", cut.Markup, StringComparison.Ordinal);
        Assert.Empty(navigation.History);
    }

    [Fact]
    public async Task Filters_ApplyImmediately_AndClearReloadsAllRows()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options,
            Event("LoginSucceeded", "Success", "AdminUser", "admin-login"),
            Event("LoginSucceeded", "Failure", "ApiClient", "api-login"),
            Event("LoginFailed", "Failure", "AdminUser", "admin-failure"));

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Equal(3, cut.FindAll("tbody tr").Count));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        Assert.Equal("true", cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .GetAttribute("aria-expanded"));
        Assert.Contains(cut.FindComponents<MudAutocomplete<string>>(), select => select.Instance.Label == "Event Type");
        Assert.DoesNotContain("Apply", cut.Markup);

        var eventType = cut.FindComponents<MudAutocomplete<string>>().Single(select => select.Instance.Label == "Event Type");
        await cut.InvokeAsync(() => eventType.Instance.ValueChanged.InvokeAsync("LoginSucceeded"));
        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindAll("tbody tr").Count));
        Assert.DoesNotContain("LoginFailed", cut.Markup);

        var outcome = cut.FindComponents<MudSelect<string>>().Single(select => select.Instance.Label == "Outcome");
        await cut.InvokeAsync(() => outcome.Instance.ValueChanged.InvokeAsync("Failure"));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("tbody tr")));
        Assert.Contains("Client", cut.Find("tbody tr").TextContent);
        Assert.DoesNotContain("ApiClient", cut.Find("tbody tr").TextContent);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Clear")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Equal(3, cut.FindAll("tbody tr").Count));
        Assert.Contains("LoginFailed", cut.Markup);
    }

    [Fact]
    public async Task ActorFilter_MatchesDisplayNamesAndTypes_AndClearReloadsAllRows()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);

        var user = new User("Alice Admin");
        var client = new ApiClient("CI Runner", "sf_test", "hash");
        using (var db = new SealForgeDbContext(options))
        {
            db.Users.Add(user);
            db.ApiClients.Add(client);
            db.SaveChanges();
        }

        Seed(options,
            Event("UserAction", "Success", "AdminUser", "user-event", actorUserId: user.Id),
            Event("ClientAction", "Success", "ApiClient", "client-event", actorApiClientId: client.Id),
            Event("SystemAction", "Success", "System", "system-event"));

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Equal(3, cut.FindAll("tbody tr").Count));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());

        var actor = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Actor");

        await cut.InvokeAsync(() => actor.Instance.ValueChanged.InvokeAsync("Alice"));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("tbody tr")));
        Assert.Contains("Alice Admin", cut.Find("tbody tr").TextContent);
        Assert.Contains("User ·", cut.Find("tbody tr").TextContent);
        Assert.Contains("Filter (1)", cut.Markup);

        await cut.InvokeAsync(() => actor.Instance.ValueChanged.InvokeAsync("Runner"));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("tbody tr")));
        Assert.Contains("CI Runner", cut.Find("tbody tr").TextContent);
        Assert.Contains("Client", cut.Find("tbody tr").TextContent);

        await cut.InvokeAsync(() => actor.Instance.ValueChanged.InvokeAsync("system"));
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("tbody tr")));
        Assert.Contains("System", cut.Find("tbody tr").TextContent);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Clear")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Equal(3, cut.FindAll("tbody tr").Count));
    }

    [Fact]
    public async Task EventTypeAutocomplete_SearchesDistinctValuesAndHonorsCancellation()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options,
            Event("LoginSucceeded", "Success", "AdminUser", "first"),
            Event("LoginSucceeded", "Failure", "ApiClient", "second"),
            Event("LoginFailed", "Failure", "AdminUser", "third"));

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Equal(3, cut.FindAll("tbody tr").Count));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());

        var autocomplete = cut.FindComponents<MudAutocomplete<string>>()
            .Single(select => select.Instance.Label == "Event Type");
        Assert.True(autocomplete.Instance.OpenOnFocus);

        Func<string, CancellationToken, Task<IEnumerable<string>>> search =
            autocomplete.Instance.SearchFunc!;
        Assert.Equal(
            new[] { "LoginFailed", "LoginSucceeded" },
            await search(string.Empty, CancellationToken.None));

        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => search(string.Empty, canceled.Token));
    }

    [Fact]
    public async Task OverlappingFilterLoads_OlderCompletionNeverOverwritesNewer()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options, Event("LoginSucceeded", "Success", "AdminUser", "seed"));

        var cut = context.Render<GatedAuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());

        var eventType = cut.FindComponents<MudAutocomplete<string>>().Single(select => select.Instance.Label == "Event Type");
        var outcome = cut.FindComponents<MudSelect<string>>().Single(select => select.Instance.Label == "Outcome");

        // Hold both filter loads open, then finish the older one last.
        var staleLoad = cut.InvokeAsync(() => eventType.Instance.ValueChanged.InvokeAsync("LoginSucceeded"));
        await cut.Instance.WaitForQueryCallAsync(2);
        var freshLoad = cut.InvokeAsync(() => outcome.Instance.ValueChanged.InvokeAsync("Failure"));

        // Loads are serialized: the newer query cannot start while the older one
        // is still awaiting PostgreSQL, so one DbContext operation runs at a time.
        cut.Instance.Release(0, Event("StaleResult", "Success", "AdminUser", "stale"));
        await cut.Instance.WaitForQueryCallAsync(3);
        cut.Instance.Release(1, Event("FreshResult", "Failure", "AdminUser", "fresh"));

        await staleLoad.WaitAsync(TimeSpan.FromSeconds(5));
        await freshLoad.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, cut.Instance.MaxConcurrentQueries);
        Assert.Contains("FreshResult", cut.Markup);
        Assert.DoesNotContain("StaleResult", cut.Markup);
    }

    [Fact]
    public async Task OverlappingFilterLoads_DoNotRunDbContextQueriesConcurrently()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options, Event("LoginSucceeded", "Success", "AdminUser", "seed"));

        var cut = context.Render<GatedAuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());

        var eventType = cut.FindComponents<MudAutocomplete<string>>().Single(select => select.Instance.Label == "Event Type");
        var outcome = cut.FindComponents<MudSelect<string>>().Single(select => select.Instance.Label == "Outcome");

        // Hold the first load open. A second filter change queues behind it, so
        // the shared scoped DbContext never runs two commands at the same time.
        var firstLoad = cut.InvokeAsync(() => eventType.Instance.ValueChanged.InvokeAsync("LoginSucceeded"));
        await cut.Instance.WaitForQueryCallAsync(2);

        var secondLoad = cut.InvokeAsync(() => outcome.Instance.ValueChanged.InvokeAsync("Failure"));
        // Flush the dispatcher so the second filter change has definitely started.
        await cut.InvokeAsync(() => Task.CompletedTask);
        Assert.Equal(2, cut.Instance.QueryCalls);
        Assert.Equal(1, cut.Instance.MaxConcurrentQueries);

        cut.Instance.Release(0, Event("FirstResult", "Success", "AdminUser", "first"));
        await cut.Instance.WaitForQueryCallAsync(3);
        Assert.Equal(1, cut.Instance.MaxConcurrentQueries);

        cut.Instance.Release(1, Event("SecondResult", "Failure", "AdminUser", "second"));
        await firstLoad.WaitAsync(TimeSpan.FromSeconds(5));
        await secondLoad.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(1, cut.Instance.MaxConcurrentQueries);
        Assert.Contains("SecondResult", cut.Markup);
        Assert.DoesNotContain("FirstResult", cut.Markup);
    }

    [Fact]
    public async Task Header_ShowsRefreshAndCompactExportAction()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options, Event("LoginSucceeded", "Success", "AdminUser", "admin-login"));

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));

        var headerActions = cut.FindAll("button")
            .Where(button => button.TextContent.Trim() is "Filter" or "Refresh" or "Export")
            .ToList();
        Assert.Equal(["Filter", "Refresh", "Export"], headerActions.Select(button => button.TextContent.Trim()));

        var export = cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Export");
        Assert.Equal(Icons.Material.Filled.Download, export.Instance.StartIcon);

        var refresh = cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Refresh");
        Assert.Equal(Icons.Material.Filled.Refresh, refresh.Instance.StartIcon);
    }

    [Fact]
    public async Task Refresh_ReloadsNewlyRecordedEvents()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options, Event("LoginSucceeded", "Success", "AdminUser", "first-event"));

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));
        Assert.DoesNotContain("AuditRefreshed", cut.Markup);

        Seed(options, Event("AuditRefreshed", "Success", "AdminUser", "second-event"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Refresh")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("AuditRefreshed", cut.Find("tbody").TextContent));
    }

    [Fact]
    public async Task InvalidDateRange_ShowsWarning_AndDoesNotExport()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options, Event("LoginSucceeded", "Success", "AdminUser", "admin-login"));
        var navigation = Assert.IsType<BunitNavigationManager>(
            context.Services.GetRequiredService<NavigationManager>());

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());

        var from = cut.FindComponents<MudDatePicker>().Single(picker => picker.Instance.Label == "From");
        var to = cut.FindComponents<MudDatePicker>().Single(picker => picker.Instance.Label == "To");
        await cut.InvokeAsync(() => from.Instance.DateChanged.InvokeAsync(new DateTime(2026, 5, 2)));
        await cut.InvokeAsync(() => to.Instance.DateChanged.InvokeAsync(new DateTime(2026, 5, 1)));

        cut.WaitForAssertion(() => Assert.Contains("From date cannot be later than To date.", cut.Markup));
        Assert.Single(cut.FindAll("tbody tr"));

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Export", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        await cut.FindAll("[role='dialog'][aria-label='Export audit log'] button")
            .Single(button => button.TextContent.Trim() == "Export")
            .ClickAsync(new MouseEventArgs());
        Assert.Empty(navigation.History);
        var dialog = cut.Find("[role='dialog'][aria-label='Export audit log']");
        Assert.Contains("From date cannot be later than To date.", dialog.TextContent);
        Assert.Single(cut.FindAll(".mud-alert"),
            alert => alert.TextContent.Contains("From date cannot be later than To date.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task DetailsModal_ShowsSanitizedPayload_AndTableHasNoInlinePayload()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options, Event("LoginSucceeded", "Success", "AdminUser", "audit-payload-sentinel"));

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));
        Assert.DoesNotContain("audit-payload-sentinel", cut.Markup);
        Assert.DoesNotContain("Sanitized Data", cut.Markup);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        Assert.Single(cut.FindAll(".mud-overlay-scrim.mud-overlay-dark"));
        var modal = cut.Find("[role='dialog'][aria-label='Audit event details']");
        var tabbedBody = modal.QuerySelector(".sf-modal__body--tabs");
        Assert.NotNull(tabbedBody);
        Assert.NotNull(tabbedBody!.QuerySelector(".mud-tabs .mud-tabs-tabbar"));

        // Info tab is active first and carries the event fields.
        Assert.Contains("Event ID", modal.TextContent);
        Assert.Contains("Actor type", modal.TextContent);
        Assert.Contains("LoginSucceeded", modal.TextContent);
        Assert.DoesNotContain("HTTP method", modal.TextContent);
        Assert.DoesNotContain("HTTP status", modal.TextContent);
        Assert.DoesNotContain("Endpoint", modal.TextContent);

        // The payload lives in the Data tab, which MudTabs renders only once activated.
        var dataTab = cut.FindAll(".mud-tab").Single(tab => tab.TextContent.Trim() == "Data");
        await dataTab.ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains(
            "audit-payload-sentinel",
            cut.Find("[role='dialog'][aria-label='Audit event details']").TextContent));

        modal = cut.Find("[role='dialog'][aria-label='Audit event details']");
        Assert.Single(modal.QuerySelectorAll("pre code"));
        Assert.DoesNotContain("audit-payload-sentinel", cut.Find("tbody").TextContent);

        await cut.Find("[role='dialog'][aria-label='Audit event details'] button[aria-label='Close event details']")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='Audit event details']")));
    }

    [Fact]
    public async Task AuditTimestamps_UseConfiguredDisplayTimeZoneInRowsAndDetails()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var auditEvent = Event("LoginSucceeded", "Success", "AdminUser", "timezone-event");
        typeof(AuditEvent)
            .GetProperty(nameof(AuditEvent.OccurredAt))!
            .SetValue(auditEvent, new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero));
        Seed(options, auditEvent);
        context.Services.AddSingleton<IRuntimeConfigurationService>(
            new AuditTimeZoneRuntimeConfiguration("Europe/Berlin"));
        context.Services.AddSingleton<SealForge.Web.Services.DisplayTimeZoneFormatter>();

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("01/07/2026 12:00:00", cut.Markup));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains(
            "01/07/2026 12:00:00",
            cut.Find("[role='dialog'][aria-label='Audit event details']").TextContent));
    }

    [Fact]
    public async Task DetailsAction_UsesStandardCompactListButton()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        Seed(options, Event("LoginSucceeded", "Success", "AdminUser", "details-button"));

        var cut = context.Render<AuditPage>();
        cut.WaitForAssertion(() => Assert.Contains("LoginSucceeded", cut.Markup));

        var details = cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Details");
        Assert.Equal(Variant.Outlined, details.Instance.Variant);
        Assert.Equal(Size.Small, details.Instance.Size);
        Assert.Equal(Color.Primary, details.Instance.Color);
        Assert.Equal(Icons.Material.Filled.Visibility, details.Instance.StartIcon);

        var actionsCell = cut.Find("td.sf-table-actions-cell");
        Assert.Single(actionsCell.QuerySelectorAll("button"),
            button => button.TextContent.Trim() == "Details");
    }

    private static AuditEvent Event(
        string eventType,
        string outcome,
        string actorType,
        string data,
        Guid? actorUserId = null,
        Guid? actorApiClientId = null)
        => new(
            "Authentication",
            eventType: eventType,
            outcome: outcome,
            actorType: actorType,
            actorUserId: actorUserId,
            actorApiClientId: actorApiClientId,
            data: data);

    private static void Seed(DbContextOptions<SealForgeDbContext> options, params AuditEvent[] events)
    {
        using var db = new SealForgeDbContext(options);
        db.AuditEvents.AddRange(events);
        db.SaveChanges();
    }

    private sealed class AuditTimeZoneRuntimeConfiguration(string displayTimeZone)
        : IRuntimeConfigurationService
    {
        public RuntimeConfigurationSnapshot Current { get; } =
            RuntimeConfigurationSnapshot.Defaults with { DisplayTimeZone = displayTimeZone };

        public Task<RuntimeConfigurationSnapshot> RefreshAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(Current);

        public Task<RuntimeConfigurationChange> SetValueAsync(
            string key,
            string value,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    private sealed class GatedAuditPage : AuditPage
    {
        private readonly ConcurrentQueue<TaskCompletionSource<List<AuditEvent>>> _gates = new();
        private readonly ConcurrentDictionary<int, TaskCompletionSource> _queryStarted = new();
        private int _queryCalls;
        private int _activeQueries;
        private int _maxConcurrentQueries;

        public int QueryCalls => Volatile.Read(ref _queryCalls);

        public int MaxConcurrentQueries => Volatile.Read(ref _maxConcurrentQueries);

        public Task WaitForQueryCallAsync(int call)
        {
            if (QueryCalls >= call)
                return Task.CompletedTask;
            return _queryStarted.GetOrAdd(call, _ => NewSignal()).Task.WaitAsync(TimeSpan.FromSeconds(5));
        }

        private static TaskCompletionSource NewSignal()
            => new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<List<AuditEvent>> QueryEventsAsync(IQueryable<AuditEvent> query)
        {
            var active = Interlocked.Increment(ref _activeQueries);
            UpdateMaxConcurrent(active);
            try
            {
                var call = Interlocked.Increment(ref _queryCalls);
                _queryStarted.GetOrAdd(call, _ => NewSignal()).TrySetResult();
                if (call == 1)
                    return await base.QueryEventsAsync(query);

                var gate = new TaskCompletionSource<List<AuditEvent>>(TaskCreationOptions.RunContinuationsAsynchronously);
                _gates.Enqueue(gate);
                return await gate.Task;
            }
            finally
            {
                Interlocked.Decrement(ref _activeQueries);
            }
        }

        private void UpdateMaxConcurrent(int active)
        {
            var current = Volatile.Read(ref _maxConcurrentQueries);
            while (active > current)
            {
                var observed = Interlocked.CompareExchange(ref _maxConcurrentQueries, active, current);
                if (observed == current)
                    return;
                current = observed;
            }
        }

        public void Release(int index, params AuditEvent[] events)
            => _gates.ElementAt(index).SetResult(events.ToList());
    }
}
