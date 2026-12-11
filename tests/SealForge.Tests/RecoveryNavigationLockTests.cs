using System.Reflection;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging.Abstractions;
using MudBlazor;
using SealForge.Web.Components.Pages;
using SealForge.Web.Components.Pages.Admin;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class RecoveryNavigationLockTests
{
    [Fact]
    public async Task DatabaseRetry_HealthyResultKeepsRetryLockedWithoutAnUnavailableMessage()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var state = new HealthState();
        var navigation = AddHealth(context, state);
        await context.Services.GetRequiredService<HealthSnapshotService>().RefreshNowAsync(CancellationToken.None);
        var cut = context.Render<DatabaseUnavailable>();
        state.Healthy = true;
        var retry = cut.FindComponent<MudButton>().Instance;
        await cut.InvokeAsync(() => retry.OnClick.InvokeAsync());

        Assert.Single(navigation.Requests);
        Assert.True(cut.FindComponent<MudButton>().Instance.Disabled);
        Assert.DoesNotContain("Database is still unreachable.", cut.Markup);
        var checks = state.Checks;
        await cut.InvokeAsync(() => retry.OnClick.InvokeAsync());
        Assert.Equal(checks, state.Checks);
        Assert.Single(navigation.Requests);
    }

    [Fact]
    public async Task DatabaseRetry_UnhealthyResultAndNavigationFailureRemainRetryable()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var state = new HealthState();
        var navigation = AddHealth(context, state);
        await context.Services.GetRequiredService<HealthSnapshotService>().RefreshNowAsync(CancellationToken.None);
        var cut = context.Render<DatabaseUnavailable>();
        await cut.InvokeAsync(() => cut.FindComponent<MudButton>().Instance.OnClick.InvokeAsync());
        Assert.Contains("Database is still unreachable.", cut.Markup);
        Assert.False(cut.FindComponent<MudButton>().Instance.Disabled);

        state.Healthy = true;
        navigation.Fail = true;
        await cut.InvokeAsync(() => cut.FindComponent<MudButton>().Instance.OnClick.InvokeAsync());
        Assert.False(cut.FindComponent<MudButton>().Instance.Disabled);
        navigation.Fail = false;
        await cut.InvokeAsync(() => cut.FindComponent<MudButton>().Instance.OnClick.InvokeAsync());
        Assert.Single(navigation.Requests);
        Assert.True(cut.FindComponent<MudButton>().Instance.Disabled);
    }

    [Fact]
    public async Task MfaModal_TerminatedSessionKeepsAllActionsLockedThroughNavigation()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var navigation = new PendingNavigation();
        context.Services.AddSingleton<NavigationManager>(navigation);
        context.JSInterop.Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new(false, true, 3, 0, "Session terminated."));
        var cut = context.Render<MfaReVerificationModal>(parameters => parameters.Add(modal => modal.Visible, true));
        SetCode(cut);
        var verify = cut.FindComponents<MudButton>().Last().Instance;
        await cut.InvokeAsync(() => verify.OnClick.InvokeAsync());

        Assert.All(cut.FindComponents<MudButton>(), button => Assert.True(button.Instance.Disabled));
        await cut.InvokeAsync(() => verify.OnClick.InvokeAsync());
        await cut.InvokeAsync(() => cut.FindComponents<MudButton>().First().Instance.OnClick.InvokeAsync());
        Assert.Equal(new[] { "/login?error=session-terminated" }, navigation.Requests);
        Assert.Single(context.JSInterop.Invocations, invocation => invocation.Identifier == "SealForge.mfaReverify");
    }

    [Fact]
    public async Task MfaModal_SuccessfulCloseRejectsAQueuedOldVerification()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        context.JSInterop.Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new(true, false, 0, 3, "Verified."));
        var verified = 0;
        var cut = context.Render<MfaReVerificationModal>(parameters => parameters
            .Add(modal => modal.Visible, true).Add(modal => modal.OnVerified, () => verified++));
        SetCode(cut);
        var verify = cut.FindComponents<MudButton>().Last().Instance;
        await cut.InvokeAsync(() => verify.OnClick.InvokeAsync());
        Assert.Empty(cut.FindComponents<MudButton>());
        await cut.InvokeAsync(() => verify.OnClick.InvokeAsync());
        Assert.Equal(1, verified);
    }

    [Fact]
    public async Task MfaModal_FailedVerificationUnlocksForAnotherCode()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        context.JSInterop.Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new(false, false, 1, 2, "Invalid code."));
        var cut = context.Render<MfaReVerificationModal>(parameters => parameters.Add(modal => modal.Visible, true));
        SetCode(cut);
        await cut.InvokeAsync(() => cut.FindComponents<MudButton>().Last().Instance.OnClick.InvokeAsync());
        Assert.Contains("Invalid code.", cut.Markup);
        Assert.False(cut.FindComponents<MudButton>().First().Instance.Disabled);
        SetCode(cut);
        await cut.InvokeAsync(() => cut.FindComponents<MudButton>().Last().Instance.OnClick.InvokeAsync());
        Assert.Equal(2, context.JSInterop.Invocations.Count(invocation => invocation.Identifier == "SealForge.mfaReverify"));
    }

    private static void SetCode(IRenderedComponent<MfaReVerificationModal> cut)
        => typeof(MfaReVerificationModal).GetProperty("Code", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(cut.Instance, "123456");

    private static PendingNavigation AddHealth(BunitContext context, HealthState state)
    {
        var navigation = new PendingNavigation();
        context.Services.AddSingleton<NavigationManager>(navigation);
        context.Services.AddHealthChecks().AddCheck("postgres", () =>
        {
            state.Checks++;
            return state.Healthy ? HealthCheckResult.Healthy() : HealthCheckResult.Unhealthy();
        });
        context.Services.AddSingleton(sp => new HealthSnapshotService(
            sp.GetRequiredService<HealthCheckService>(), NullLogger<HealthSnapshotService>.Instance));
        return navigation;
    }

    private sealed class HealthState
    {
        public bool Healthy { get; set; }
        public int Checks { get; set; }
    }

    private sealed class PendingNavigation : NavigationManager
    {
        public List<string> Requests { get; } = [];
        public bool Fail { get; set; }
        public PendingNavigation() => Initialize("http://localhost/", "http://localhost/database-unavailable");
        protected override void NavigateToCore(string uri, bool forceLoad)
        {
            if (Fail)
                throw new InvalidOperationException("Navigation could not be started");
            Requests.Add(uri);
        }
    }
}
