using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using MudBlazor.Extensions;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Web.Services;
using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using SettingsPage = SealForge.Web.Components.Pages.Admin.Settings.Index;

namespace SealForge.Tests;

public sealed class AdminSettingsUiContractTests
{
    [Fact]
    public async Task ModuleSettings_RenderAndPersistThroughRuntimeConfigurationService()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var runtime = new RecordingRuntimeConfigurationService();
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(runtime));
        AddWorkerModuleCandidates(context, "/usr/lib/pkcs11/vendor-one.so");

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));

        // The internal category sidebar renders one settings section at a time.
        var modulesCategory = cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "PKCS#11 Modules");
        await modulesCategory.ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-module-candidate")));

        // The raw list stays collapsed until the advanced editor is opened.
        Assert.Empty(TextFields(cut, "PKCS#11 modules (one absolute .so path per line)"));

        ToggleModule(cut, "vendor-one.so", selected: true);
        SaveButton(cut).Click();

        cut.WaitForAssertion(() =>
        {
            Assert.Contains(
                (RuntimeConfigurationDefaults.Pkcs11ModulesKey, "/usr/lib/pkcs11/vendor-one.so"),
                runtime.Writes);
            Assert.Contains("Runtime settings saved", cut.Markup);
        });
    }

    [Fact]
    public async Task CategorySidebar_PreservesUnsavedEdits_WhenSwitchingSections()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var runtime = new RecordingRuntimeConfigurationService();
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(runtime));
        AddWorkerModuleCandidates(context);

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));

        // Settings sections remain internal categories, each with its icon.
        var categories = cut.FindAll(".sf-settings-nav__item");
        Assert.Equal(
            new[] { "Artifact Retention", "PKCS#11 Modules", "Authentication & MFA", "Display", "Limits" },
            categories.Select(item => item.TextContent.Trim()));
        Assert.All(categories, item => Assert.NotNull(item.QuerySelector(".mud-icon-root")));
        Assert.Empty(cut.FindAll(".mud-tab"));
        Assert.Single(NumericFields(cut, "Never-downloaded artifact TTL (hours)"));

        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "PKCS#11 Modules")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"),
            button => button.TextContent.Trim() == "Advanced: edit raw list"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Advanced: edit raw list")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(TextFields(cut, "PKCS#11 modules (one absolute .so path per line)")));

        Input(cut, "PKCS#11 modules (one absolute .so path per line)", "/opt/vendor/custom.so");
        Assert.False(SaveButton(cut).HasAttribute("disabled"));

        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "Authentication & MFA")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(NumericFields(cut, "MFA freshness window (minutes)")));

        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "PKCS#11 Modules")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(TextFields(cut, "PKCS#11 modules (one absolute .so path per line)")));

        var modules = cut.FindComponents<MudTextField<string>>()
            .Single(component => component.Instance.Label == "PKCS#11 modules (one absolute .so path per line)");
        Assert.Equal("/opt/vendor/custom.so", modules.Instance.GetState(x => x.Value));
        Assert.False(SaveButton(cut).HasAttribute("disabled"));
    }

    [Fact]
    public async Task DisplayTimeZoneSettings_SaveSelectedZone()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var runtime = new RecordingRuntimeConfigurationService();
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(runtime));
        AddWorkerModuleCandidates(context);

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));
        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "Display")
            .ClickAsync(new MouseEventArgs());

        var timeZone = cut.FindComponents<MudAutocomplete<string>>()
            .Single(component => component.Instance.Label == "Application time zone");
        await cut.InvokeAsync(() => timeZone.Instance.ValueChanged.InvokeAsync("Europe/Istanbul"));
        SaveButton(cut).Click();

        cut.WaitForAssertion(() =>
        {
            Assert.Contains((RuntimeConfigurationDefaults.DisplayTimeZoneKey, "Europe/Istanbul"), runtime.Writes);
            Assert.Equal("Europe/Istanbul", runtime.Current.DisplayTimeZone);
            Assert.Contains("Runtime settings saved", cut.Markup);
        });
    }

    [Fact]
    public async Task ModuleSettings_ListsMountedModuleCandidates_FiltersAndTogglesCheckboxes()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var runtime = new RecordingRuntimeConfigurationService();
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(runtime));
        AddWorkerModuleCandidates(context,
            "/usr/lib/pkcs11/vendor-one.so",
            "/usr/lib/pkcs11/vendor-two.so");

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));

        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "PKCS#11 Modules")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindAll(".sf-module-candidate").Count));
        Assert.Contains("vendor-one.so", cut.Markup);
        Assert.DoesNotContain("/usr/lib/pkcs11/vendor-one.so", cut.Markup);
        Assert.DoesNotContain("Save changes, then open Tokens", cut.Markup);

        ToggleModule(cut, "vendor-one.so", selected: true);
        cut.WaitForAssertion(() => Assert.True(ModuleCheckBox(cut, "vendor-one.so").Instance.GetState(x => x.Value)));

        Input(cut, "Filter modules", "two");
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-module-candidate")));
        Assert.Contains("vendor-two.so", cut.Markup);

        Input(cut, "Filter modules", "no-such-module");
        cut.WaitForAssertion(() => Assert.Contains("No modules match the filter.", cut.Markup));

        Input(cut, "Filter modules", "");
        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindAll(".sf-module-candidate").Count));

        ToggleModule(cut, "vendor-one.so", selected: false);
        cut.WaitForAssertion(() => Assert.False(ModuleCheckBox(cut, "vendor-one.so").Instance.GetState(x => x.Value)));
    }

    [Fact]
    public async Task ModuleSettings_ShowsSelectedUndiscoveredModules_AndKeepsRawListEscapeHatch()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var runtime = new RecordingRuntimeConfigurationService();
        runtime.SeedPkcs11Modules("/opt/vendor/custom.so");
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(runtime));
        AddWorkerModuleCandidates(context, "/usr/lib/pkcs11/vendor-one.so");

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));

        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "PKCS#11 Modules")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindAll(".sf-module-candidate").Count));

        var customRow = cut.FindAll(".sf-module-candidate")
            .Single(row => row.TextContent.Contains("custom.so", StringComparison.Ordinal));
        Assert.Contains("not found under /usr/lib/pkcs11", customRow.TextContent);
        Assert.True(ModuleCheckBox(cut, "custom.so").Instance.GetState(x => x.Value));

        var candidateRow = cut.FindAll(".sf-module-candidate")
            .Single(row => row.TextContent.Contains("vendor-one.so", StringComparison.Ordinal));
        Assert.DoesNotContain("not found under /usr/lib/pkcs11", candidateRow.TextContent);

        // The collapsed raw list stays available and edits the same value.
        Assert.Empty(TextFields(cut, "PKCS#11 modules (one absolute .so path per line)"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Advanced: edit raw list")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(TextFields(cut, "PKCS#11 modules (one absolute .so path per line)")));
        Input(cut, "PKCS#11 modules (one absolute .so path per line)", "/opt/vendor/custom.so\n/usr/lib/pkcs11/vendor-one.so");

        SaveButton(cut).Click();
        cut.WaitForAssertion(() => Assert.Contains(
            (RuntimeConfigurationDefaults.Pkcs11ModulesKey, "/opt/vendor/custom.so\n/usr/lib/pkcs11/vendor-one.so"),
            runtime.Writes));
    }

    [Fact]
    public async Task ResetToRecommended_IsScopedToActiveSection()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(
            new RecordingRuntimeConfigurationService()));
        AddWorkerModuleCandidates(context);

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));

        InputNumeric(cut, "Never-downloaded artifact TTL (hours)", "48");
        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "Authentication & MFA")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(NumericFields(cut, "MFA freshness window (minutes)")));
        InputNumeric(cut, "MFA freshness window (minutes)", "30");

        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "Artifact Retention")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(NumericFields(cut, "Never-downloaded artifact TTL (hours)")));
        await ResetButton(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            Assert.Equal(
                RuntimeConfigurationDefaults.NeverDownloadedTtlDefaultMinutes / 60,
                NumericFields(cut, "Never-downloaded artifact TTL (hours)").Single().Instance.GetState(x => x.Value));
        });

        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "Authentication & MFA")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Equal(
            30,
            NumericFields(cut, "MFA freshness window (minutes)").Single().Instance.GetState(x => x.Value)));

        await ResetButton(cut).ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Equal(
            RuntimeConfigurationDefaults.MfaFreshnessWindowDefaultMinutes,
            NumericFields(cut, "MFA freshness window (minutes)").Single().Instance.GetState(x => x.Value)));
    }

    [Fact]
    public async Task ModulesSectionQueryParameter_OpensModulesCategory()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(
            new RecordingRuntimeConfigurationService()));
        AddWorkerModuleCandidates(context, "/usr/lib/pkcs11/vendor-one.so");

        var navigation = context.Services.GetRequiredService<NavigationManager>();
        navigation.NavigateTo(navigation.GetUriWithQueryParameter("section", "modules"));

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-module-candidate")));
    }

    [Fact]
    public async Task ModuleSettings_BundledOpenScCheckbox_PersistsIncludeFlag()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var runtime = new RecordingRuntimeConfigurationService();
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(runtime));
        AddWorkerModuleCandidates(
            context,
            ["/usr/lib/pkcs11/vendor-one.so"],
            ["/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"]);

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));

        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "PKCS#11 Modules")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Equal(2, cut.FindAll(".sf-module-candidate").Count));
        var bundledRow = cut.FindAll(".sf-module-candidate")
            .Single(row => row.TextContent.Contains("(bundled)", StringComparison.Ordinal));
        Assert.Contains("opensc-pkcs11.so", bundledRow.TextContent);
        Assert.True(ModuleCheckBox(cut, "opensc-pkcs11.so").Instance.GetState(x => x.Value));

        ToggleModule(cut, "opensc-pkcs11.so", selected: false);
        SaveButton(cut).Click();

        cut.WaitForAssertion(() => Assert.Contains(
            (RuntimeConfigurationDefaults.IncludeOpenScKey, "false"),
            runtime.Writes));
    }

    [Fact]
    public async Task LimitsSection_SeparatesApiTrafficFromNuGetAndPersistsChangedLimit()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var runtime = new RecordingRuntimeConfigurationService();
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(runtime));
        AddWorkerModuleCandidates(context);

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));
        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "Limits")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("API traffic", cut.Markup);
            Assert.Contains("NuGet package inner signing", cut.Markup);
            Assert.Single(NumericFields(cut, "API traffic limit (requests/minute)"));
            Assert.Single(NumericFields(cut, "NUPKG inner file limit (files)"));
        });

        InputNumeric(cut, "API traffic limit (requests/minute)", "150");
        SaveButton(cut).Click();

        cut.WaitForAssertion(() =>
        {
            Assert.Contains(
                (RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey, "150"),
                runtime.Writes);
            Assert.Equal(150, runtime.Current.ApiRateLimitRequestsPerMinute);
            Assert.Equal(64, runtime.Current.NupkgInnerMaxTargets);
            Assert.Contains("Runtime settings saved", cut.Markup);
        });
    }

    [Fact]
    public async Task LimitsSection_ReloadsAndReportsStaleSaveConflict()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(new UiAdminAuthorizationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var runtime = new RecordingRuntimeConfigurationService { ConflictOnNextSave = true };
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(runtime));
        AddWorkerModuleCandidates(context);

        var cut = context.Render<SettingsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Runtime Settings", cut.Markup));
        await cut.FindAll(".sf-settings-nav__item")
            .Single(item => item.TextContent.Trim() == "Limits")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(NumericFields(cut, "API traffic limit (requests/minute)")));
        InputNumeric(cut, "API traffic limit (requests/minute)", "160");
        SaveButton(cut).Click();

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("changed by another administrator", cut.Markup);
            Assert.Equal(170, NumericFields(cut, "API traffic limit (requests/minute)")
                .Single().Instance.GetState(x => x.Value));
        });
        Assert.Empty(runtime.Writes);
    }

    private static IEnumerable<IRenderedComponent<MudTextField<string>>> TextFields(
        IRenderedComponent<SettingsPage> cut,
        string label)
        => cut.FindComponents<MudTextField<string>>()
            .Where(component => component.Instance.Label == label);

    private static IEnumerable<IRenderedComponent<MudNumericField<int>>> NumericFields(
        IRenderedComponent<SettingsPage> cut,
        string label)
        => cut.FindComponents<MudNumericField<int>>()
            .Where(component => component.Instance.Label == label);

    private static AngleSharp.Dom.IElement SaveButton(IRenderedComponent<SettingsPage> cut)
        => cut.FindAll("button").Single(button => button.TextContent.TrimStart().StartsWith("Save", StringComparison.Ordinal));

    private static void Input(IRenderedComponent<SettingsPage> cut, string label, string value)
        => TextFields(cut, label).Single().Find("input, textarea").Input(value);

    private static void InputNumeric(IRenderedComponent<SettingsPage> cut, string label, string value)
        => NumericFields(cut, label).Single().Find("input").Input(value);

    private static IRenderedComponent<MudCheckBox<bool>> ModuleCheckBox(
        IRenderedComponent<SettingsPage> cut,
        string pathFragment)
        => cut.FindComponents<MudCheckBox<bool>>()
            .Single(component => component.Instance.Label?.Contains(pathFragment, StringComparison.Ordinal) == true);

    private static void ToggleModule(IRenderedComponent<SettingsPage> cut, string pathFragment, bool selected)
        => cut.FindAll(".sf-module-candidate")
            .Single(row => row.TextContent.Contains(pathFragment, StringComparison.Ordinal))
            .QuerySelector("input")!
            .Change(selected);

    private static AngleSharp.Dom.IElement ResetButton(IRenderedComponent<SettingsPage> cut)
        => cut.FindAll("button").Single(button => button.TextContent.Trim() == "Reset to recommended");

    private static void AddWorkerModuleCandidates(BunitContext context, params string[] candidates)
        => AddWorkerModuleCandidates(context, candidates, []);

    private static void AddWorkerModuleCandidates(
        BunitContext context,
        string[] candidates,
        string[] bundled)
    {
        var handler = new UiHttpMessageHandler(request =>
            request.RequestUri?.AbsolutePath == "/api/v1/pkcs11-module-candidates"
                ? new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new Pkcs11ModuleCandidatesResponse(
                        candidates,
                        DateTimeOffset.UtcNow,
                        bundled))
                }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(
            new HttpClient(handler)
            {
                BaseAddress = new Uri("http://worker.test/")
            })));
    }

    private sealed class RecordingRuntimeConfigurationService : IRuntimeConfigurationService
    {
        public RuntimeConfigurationSnapshot Current { get; private set; } = RuntimeConfigurationSnapshot.Defaults;

        public List<(string Key, string Value)> Writes { get; } = [];

        public bool ConflictOnNextSave { get; set; }

        public void SeedPkcs11Modules(string value)
            => Current = Current with { Pkcs11Modules = value };

        public Task<RuntimeConfigurationSnapshot> RefreshAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(Current);

        public Task<RuntimeConfigurationChange> SetValueAsync(
            string key,
            string value,
            CancellationToken cancellationToken = default)
        {
            Writes.Add((key, value));
            Current = Apply(Current, key, value);
            return Task.FromResult(new RuntimeConfigurationChange(key, string.Empty, value, true));
        }

        public Task<RuntimeConfigurationBatchSaveResult> SetValuesAsync(
            IReadOnlyList<RuntimeConfigurationValueEdit> edits,
            Guid? actorUserId,
            CancellationToken cancellationToken = default)
        {
            if (ConflictOnNextSave)
            {
                ConflictOnNextSave = false;
                Current = Current with { ApiRateLimitRequestsPerMinute = 170 };
                return Task.FromResult(new RuntimeConfigurationBatchSaveResult(
                    false, true, [], "Runtime configuration changed since it was loaded."));
            }

            var changes = new List<RuntimeConfigurationChange>();
            foreach (var edit in edits)
            {
                var expected = RuntimeConfigurationSnapshotValues.Format(Current, edit.Key);
                if (!string.Equals(expected, edit.ExpectedValue, StringComparison.Ordinal))
                    return Task.FromResult(new RuntimeConfigurationBatchSaveResult(false, true, [], "stale"));
                if (string.Equals(expected, edit.Value, StringComparison.Ordinal))
                    continue;
                Writes.Add((edit.Key, edit.Value));
                Current = Apply(Current, edit.Key, edit.Value);
                changes.Add(new RuntimeConfigurationChange(edit.Key, expected, edit.Value, true));
            }
            return Task.FromResult(new RuntimeConfigurationBatchSaveResult(true, false, changes, null));
        }

        private static RuntimeConfigurationSnapshot Apply(
            RuntimeConfigurationSnapshot current, string key, string value) => key switch
        {
            RuntimeConfigurationDefaults.Pkcs11ModulesKey => current with { Pkcs11Modules = value },
            RuntimeConfigurationDefaults.DisplayTimeZoneKey => current with { DisplayTimeZone = value },
            RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey => current with
            {
                ApiRateLimitRequestsPerMinute = int.Parse(value, CultureInfo.InvariantCulture)
            },
            _ => current
        };
    }
}
