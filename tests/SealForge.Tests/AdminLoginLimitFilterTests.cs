using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using SealForge.Application.Interfaces;
using SealForge.Web.Ui;
using LoginLimitPage = SealForge.Web.Components.Pages.Admin.LoginLimit.Index;

namespace SealForge.Tests;

/// <summary>
/// The unified rate-limit list filters on the type and limit kind of each
/// entry without splitting the single table into separate lists.
/// </summary>
public sealed class AdminLoginLimitFilterTests
{
    private static readonly IReadOnlyList<BlockedEntry> LoginEntries =
    [
        new("ip-login", BlockedEntryType.Ip, DateTimeOffset.UtcNow.AddMinutes(10), 5),
        new("username-login", BlockedEntryType.Username, DateTimeOffset.UtcNow.AddMinutes(20), 3),
    ];

    private static readonly IReadOnlyList<PasswordResetBlockedEntry> PasswordResetEntries =
    [
        new("reset-consume", PasswordResetLimitType.Consume, DateTimeOffset.UtcNow.AddMinutes(30), 7),
        new("reset-generate", PasswordResetLimitType.Generate, DateTimeOffset.UtcNow.AddMinutes(40), 2),
    ];

    private static readonly Guid ApiClientEntryId = Guid.Parse("11111111-1111-1111-1111-111111111111");
    private static readonly BlockedApiClientRateLimit ApiClientEntry =
        new(ApiClientEntryId, "ci-runner", 100, 100, DateTimeOffset.UtcNow.AddMinutes(1));

    [Fact]
    public async Task TypeFilter_NarrowsToLoginOrPasswordResetEntries()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        await SetTypeFilterAsync(cut, "Login");
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("ip-login", cut.Markup);
            Assert.Contains("username-login", cut.Markup);
            Assert.DoesNotContain("reset-consume", cut.Markup);
            Assert.DoesNotContain("reset-generate", cut.Markup);
        });

        await SetTypeFilterAsync(cut, "Password Reset");
        cut.WaitForAssertion(() =>
        {
            Assert.DoesNotContain("ip-login", cut.Markup);
            Assert.DoesNotContain("username-login", cut.Markup);
            Assert.Contains("reset-consume", cut.Markup);
            Assert.Contains("reset-generate", cut.Markup);
        });
    }

    [Theory]
    [InlineData(RateLimitKind.LoginIp, "ip-login")]
    [InlineData(RateLimitKind.LoginUsername, "username-login")]
    [InlineData(RateLimitKind.PasswordResetConsume, "reset-consume")]
    [InlineData(RateLimitKind.PasswordResetGenerate, "reset-generate")]
    public async Task LimitKindFilter_NarrowsToOneKind(RateLimitKind kind, string expectedKey)
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        await SetKindFilterAsync(cut, kind);

        cut.WaitForAssertion(() =>
        {
            Assert.Contains(expectedKey, cut.Markup);
            foreach (var other in AllKeys.Where(key => key != expectedKey))
                Assert.DoesNotContain(other, cut.Markup);
        });
    }

    [Fact]
    public async Task LimitKindAutocomplete_OpensOnFocus_AndOffersEveryKind()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        var autocomplete = KindAutocomplete(cut);
        Assert.True(autocomplete.Instance.OpenOnFocus);

        var options = await SearchKindsAsync(cut, string.Empty);
        Assert.Equal(
            ["All kinds", "Login · IP", "Login · Username", "Password Reset · Code use", "Password Reset · Code creation", "API Client · Requests"],
            options.Select(option => option.Label));
    }

    [Theory]
    [InlineData("LOGIN", "Login · IP", "Login · Username")]
    [InlineData("password reset", "Password Reset · Code use", "Password Reset · Code creation")]
    [InlineData("USERNAME", "Login · Username")]
    public async Task LimitKindSearch_IsCaseInsensitiveAsTheUserTypes(
        string search, params string[] expectedLabels)
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        var options = await SearchKindsAsync(cut, search);

        Assert.Equal(expectedLabels, options.Select(option => option.Label));
    }

    [Fact]
    public async Task SelectingAllKinds_RestoresEveryEntry()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        await SetKindFilterAsync(cut, RateLimitKind.LoginIp);
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("ip-login", cut.Markup);
            Assert.DoesNotContain("username-login", cut.Markup);
        });

        await SetKindFilterAsync(cut, kind: null);

        cut.WaitForAssertion(() =>
        {
            foreach (var key in AllKeys)
                Assert.Contains(key, cut.Markup);
            Assert.DoesNotContain("Filter (", FilterToggle(cut).TextContent);
        });
    }

    [Fact]
    public async Task ClearingTheLimitKind_ReturnsToAllKinds()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        await SetKindFilterAsync(cut, RateLimitKind.PasswordResetGenerate);
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("reset-generate", cut.Markup);
            Assert.DoesNotContain("reset-consume", cut.Markup);
        });

        await cut.InvokeAsync(() => KindAutocomplete(cut).Instance.ValueChanged.InvokeAsync(null));

        cut.WaitForAssertion(() =>
        {
            foreach (var key in AllKeys)
                Assert.Contains(key, cut.Markup);
            Assert.DoesNotContain("Filter (", FilterToggle(cut).TextContent);
        });
    }

    [Fact]
    public async Task SearchStillNarrowsEntriesAlongsideTheDropdowns()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        var search = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync("username"));

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("username-login", cut.Markup);
            Assert.DoesNotContain("ip-login", cut.Markup);
            Assert.DoesNotContain("reset-consume", cut.Markup);
            Assert.DoesNotContain("reset-generate", cut.Markup);
        });

        // Both dropdowns and search are non-empty criteria: three active filters.
        await SetTypeFilterAsync(cut, "Login");
        await SetKindFilterAsync(cut, RateLimitKind.LoginUsername);
        cut.WaitForAssertion(() => Assert.Contains("Filter (3)", FilterToggle(cut).TextContent));
    }

    [Fact]
    public async Task ClearResetsSearchTypeAndKindTogether()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        var search = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync("reset"));
        await SetTypeFilterAsync(cut, "Password Reset");
        await SetKindFilterAsync(cut, RateLimitKind.PasswordResetConsume);

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("reset-consume", cut.Markup);
            Assert.DoesNotContain("reset-generate", cut.Markup);
            Assert.DoesNotContain("ip-login", cut.Markup);
        });

        await FindButton(cut, "Clear").ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            foreach (var key in AllKeys)
                Assert.Contains(key, cut.Markup);
            Assert.DoesNotContain("Filter (", FilterToggle(cut).TextContent);
        });
    }

    [Fact]
    public async Task ChangingTypeToLogin_ClearsIncompatibleKind_AndShowsOnlyLoginEntries()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        await SetTypeFilterAsync(cut, "Password Reset");
        await SetKindFilterAsync(cut, RateLimitKind.PasswordResetConsume);
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("reset-consume", cut.Markup);
            Assert.DoesNotContain("ip-login", cut.Markup);
        });

        await SetTypeFilterAsync(cut, "Login");

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("ip-login", cut.Markup);
            Assert.Contains("username-login", cut.Markup);
            Assert.DoesNotContain("reset-consume", cut.Markup);
            Assert.DoesNotContain("reset-generate", cut.Markup);
            Assert.Contains("Filter (1)", FilterToggle(cut).TextContent);
        });
    }

    [Fact]
    public async Task LimitKindAutocomplete_OffersOnlyKindsOfSelectedType()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        Assert.Equal(
            ["All kinds", "Login · IP", "Login · Username", "Password Reset · Code use", "Password Reset · Code creation", "API Client · Requests"],
            (await SearchKindsAsync(cut, string.Empty)).Select(option => option.Label));

        await SetTypeFilterAsync(cut, "Login");
        Assert.Equal(
            ["All kinds", "Login · IP", "Login · Username"],
            (await SearchKindsAsync(cut, string.Empty)).Select(option => option.Label));
        Assert.Equal(
            ["Login · Username"],
            (await SearchKindsAsync(cut, "USERNAME")).Select(option => option.Label));

        await SetTypeFilterAsync(cut, "Password Reset");
        Assert.Equal(
            ["All kinds", "Password Reset · Code use", "Password Reset · Code creation"],
            (await SearchKindsAsync(cut, string.Empty)).Select(option => option.Label));
        Assert.Empty(await SearchKindsAsync(cut, "login"));

        await SetTypeFilterAsync(cut, "API Client");
        Assert.Equal(
            ["All kinds", "API Client · Requests"],
            (await SearchKindsAsync(cut, string.Empty)).Select(option => option.Label));

        await SetTypeFilterAsync(cut, string.Empty);
        Assert.Equal(
            ["All kinds", "Login · IP", "Login · Username", "Password Reset · Code use", "Password Reset · Code creation", "API Client · Requests"],
            (await SearchKindsAsync(cut, string.Empty)).Select(option => option.Label));
    }

    [Fact]
    public async Task NoEntriesAtAll_KeepsTheEmptyListMessage()
    {
        await using var context = CreateContext([], []);
        var cut = RenderPage(context);
        cut.WaitForAssertion(() => Assert.Contains("No IPs, users, or API clients are currently blocked.", cut.Markup));

        await OpenFiltersAsync(cut);
        await SetTypeFilterAsync(cut, "Login");

        cut.WaitForAssertion(() =>
        {
            Assert.Contains("No IPs, users, or API clients are currently blocked.", cut.Markup);
            Assert.DoesNotContain("No blocked entries match the filter.", cut.Markup);
        });
    }

    [Fact]
    public async Task TypeAndKindFiltersAndSearch_IncludeApiClientTrafficEntries()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries, [ApiClientEntry]);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);

        await SetTypeFilterAsync(cut, "API Client");
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("ci-runner", cut.Markup);
            Assert.Contains(ApiClientEntryId.ToString(), cut.Markup);
            Assert.DoesNotContain("ip-login", cut.Markup);
            Assert.DoesNotContain("reset-consume", cut.Markup);
        });

        await SetKindFilterAsync(cut, RateLimitKind.ApiClientTraffic);
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("ci-runner", cut.Markup);
            Assert.Contains("API Client · Requests", cut.Markup);
        });

        await SetTypeFilterAsync(cut, string.Empty);
        await SetKindFilterAsync(cut, kind: null);
        var search = cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync(ApiClientEntryId.ToString()));
        cut.WaitForAssertion(() =>
        {
            Assert.Contains("ci-runner", cut.Markup);
            Assert.DoesNotContain("ip-login", cut.Markup);
        });
    }

    [Fact]
    public async Task ApiClientUnlock_ClearsTheClientWindowAndReloadsTheList()
    {
        await using var context = CreateContext(LoginEntries, PasswordResetEntries);
        var apiAdmin = new UiApiClientRateLimitAdministration([ApiClientEntry]);
        context.Services.AddSingleton<IApiClientRateLimitAdministration>(apiAdmin);
        var cut = RenderPage(context);
        await OpenFiltersAsync(cut);
        await SetTypeFilterAsync(cut, "API Client");
        cut.WaitForAssertion(() => Assert.Contains("ci-runner", cut.Markup));

        var row = cut.FindAll("tr").Single(tr => tr.TextContent.Contains("ci-runner", StringComparison.Ordinal));
        await row.QuerySelector("button")!.ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            var unlock = Assert.Single(apiAdmin.Unlocks);
            Assert.Equal(ApiClientEntryId, unlock.ApiClientId);
            Assert.Equal(AuditEventTypes.ApiClientRateLimitUnlocked, unlock.Audit.EventType);
            Assert.Equal(AuditActorTypes.AdminUser, unlock.Audit.ActorType);
            Assert.Equal(ApiClientEntryId.ToString(), unlock.Audit.Metadata!["ApiClientId"]);
            Assert.DoesNotContain(cut.FindAll("tr"),
                row => row.TextContent.Contains("ci-runner", StringComparison.Ordinal));
        });
    }

    private static readonly string[] AllKeys =
        ["ip-login", "username-login", "reset-consume", "reset-generate"];

    private static BunitContext CreateContext(
        IReadOnlyList<BlockedEntry> loginEntries,
        IReadOnlyList<PasswordResetBlockedEntry> passwordResetEntries,
        IReadOnlyList<BlockedApiClientRateLimit>? apiClientEntries = null)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        context.Services.Add(ServiceDescriptor.Singleton<IInteractiveLoginRateLimiter>(
            new FilterLoginRateLimiter(loginEntries)));
        context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(
            new FilterPasswordResetRateLimiter(passwordResetEntries)));
        UiRenderTestHelpers.AddRateLimitAdmin(context, apiClientEntries);
        return context;
    }

    private static IRenderedComponent<LoginLimitPage> RenderPage(BunitContext context)
    {
        var cut = context.Render<LoginLimitPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"),
            button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal)));
        return cut;
    }

    private static Task OpenFiltersAsync(IRenderedComponent<LoginLimitPage> cut) =>
        FilterToggle(cut).ClickAsync(new MouseEventArgs());

    private static Task SetTypeFilterAsync(IRenderedComponent<LoginLimitPage> cut, string value) =>
        cut.InvokeAsync(() => TypeSelect(cut).Instance.ValueChanged.InvokeAsync(value));

    private static Task SetKindFilterAsync(IRenderedComponent<LoginLimitPage> cut, RateLimitKind? kind) =>
        cut.InvokeAsync(() => KindAutocomplete(cut).Instance.ValueChanged.InvokeAsync(
            LimitKindOption.Options.Single(option => option.Kind == kind)));

    private static async Task<IReadOnlyList<LimitKindOption>> SearchKindsAsync(
        IRenderedComponent<LoginLimitPage> cut, string value)
    {
        Func<string, CancellationToken, Task<IEnumerable<LimitKindOption>>> search =
            KindAutocomplete(cut).Instance.SearchFunc!;
        var results = await search(value, CancellationToken.None);
        return results!.ToList();
    }

    private static IRenderedComponent<MudSelect<string>> TypeSelect(
        IRenderedComponent<LoginLimitPage> cut) =>
        cut.FindComponents<MudSelect<string>>().Single(select => select.Instance.Label == "Rate Limit Type");

    private static IRenderedComponent<MudAutocomplete<LimitKindOption>> KindAutocomplete(
        IRenderedComponent<LoginLimitPage> cut) =>
        cut.FindComponents<MudAutocomplete<LimitKindOption>>()
            .Single(select => select.Instance.Label == "Limit Kind");

    private static AngleSharp.Dom.IElement FilterToggle(IRenderedComponent<LoginLimitPage> cut) =>
        cut.FindAll("button").Single(button =>
            button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal));

    private static AngleSharp.Dom.IElement FindButton(IRenderedComponent<LoginLimitPage> cut, string text) =>
        cut.FindAll("button").Single(button => button.TextContent.Trim() == text);

    private sealed class FilterLoginRateLimiter(IReadOnlyList<BlockedEntry> entries) : IInteractiveLoginRateLimiter
    {
        public int IncrementIpFailure(string ip) => 1;
        public int IncrementUsernameFailure(string username) => 1;
        public TimeSpan GetRemainingIpBlockTime(string ip) => TimeSpan.Zero;
        public TimeSpan GetRemainingUsernameBlockTime(string username) => TimeSpan.Zero;
        public void Reset(string ip, string username) { }
        public void Unlock(string key, BlockedEntryType type) { }
        public IReadOnlyList<BlockedEntry> GetAllBlockedEntries() => entries;
    }

    private sealed class FilterPasswordResetRateLimiter(IReadOnlyList<PasswordResetBlockedEntry> entries)
        : IPasswordResetRateLimiter
    {
        public bool IsConsumeAllowed(string ip) => true;
        public PasswordResetRateLimitStatus RecordFailedConsume(string ip) => new(false, TimeSpan.Zero, 1, false);
        public void RecordSuccessfulConsume(string ip) { }
        public bool IsGenerateAllowed(string ip) => true;
        public PasswordResetRateLimitStatus RecordCodeGeneration(string ip) => new(false, TimeSpan.Zero, 1, false);
        public IReadOnlyList<PasswordResetBlockedEntry> GetAllEntries() => entries;
        public void Unlock(string ip, PasswordResetLimitType type) { }
    }
}
