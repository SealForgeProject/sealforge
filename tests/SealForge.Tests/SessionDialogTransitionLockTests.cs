using Bunit;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using SealForge.Web.Components.Layout.SessionDialogs;

namespace SealForge.Tests;

public sealed class SessionDialogTransitionLockTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SuccessfulSessionActionRejectsInFlightAndStaleCallbacks(bool idle)
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var provider = context.Render<MudDialogProvider>();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        async Task Act()
        {
            calls++;
            started.TrySetResult();
            await release.Task;
        }
        var parameters = new DialogParameters { ["InitialSeconds"] = 300d };
        if (idle)
            parameters["OnContinue"] = new Func<Task<bool>>(async () => { await Act(); return true; });
        else
            parameters["OnSignOut"] = new Func<Task>(Act);
        await provider.InvokeAsync(() => context.Services.GetRequiredService<IDialogService>()
            .ShowAsync(idle ? typeof(IdleWarningDialog) : typeof(AbsoluteWarningDialog), string.Empty, parameters));
        var button = provider.FindComponents<MudButton>().Single(component =>
            component.Find("span.mud-button-label").TextContent.Trim() == (idle ? "Continue" : "Sign Out")).Instance;
        var first = provider.InvokeAsync(() => button.OnClick.InvokeAsync());
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        try
        {
            Assert.All(provider.FindComponents<MudButton>(), component => Assert.True(component.Instance.Disabled));
            await provider.InvokeAsync(() => button.OnClick.InvokeAsync());
            Assert.Equal(1, calls);
        }
        finally
        {
            release.TrySetResult();
            await first;
        }

        await provider.InvokeAsync(() => button.OnClick.InvokeAsync());
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task SessionDialogs_RenderTurkishLabels()
    {
        var previous = System.Globalization.CultureInfo.CurrentUICulture;
        System.Globalization.CultureInfo.CurrentUICulture =
            System.Globalization.CultureInfo.GetCultureInfo("tr");
        try
        {
            await using var context = UiRenderTestHelpers.CreateContext();
            var provider = context.Render<MudDialogProvider>();
            var parameters = new DialogParameters { ["InitialSeconds"] = 300d };
            parameters["OnContinue"] = new Func<Task<bool>>(() => Task.FromResult(true));
            await provider.InvokeAsync(() => context.Services.GetRequiredService<IDialogService>()
                .ShowAsync(typeof(IdleWarningDialog), string.Empty, parameters));

            Assert.Contains("Oturum hareketsizliği", provider.Markup);
            Assert.Contains("Devam et", provider.Markup);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentUICulture = previous;
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FailedSessionActionAllowsRetry(bool idle)
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var provider = context.Render<MudDialogProvider>();
        var calls = 0;
        Task Act()
        {
            calls++;
            return calls == 1 ? Task.FromException(new IOException("Synthetic transport failure")) : Task.CompletedTask;
        }
        var parameters = new DialogParameters { ["InitialSeconds"] = 300d };
        if (idle)
            parameters["OnContinue"] = new Func<Task<bool>>(async () => { await Act(); return true; });
        else
            parameters["OnSignOut"] = new Func<Task>(Act);
        await provider.InvokeAsync(() => context.Services.GetRequiredService<IDialogService>()
            .ShowAsync(idle ? typeof(IdleWarningDialog) : typeof(AbsoluteWarningDialog), string.Empty, parameters));
        var button = provider.FindComponents<MudButton>().Single(component =>
            component.Find("span.mud-button-label").TextContent.Trim() == (idle ? "Continue" : "Sign Out")).Instance;
        await provider.InvokeAsync(() => button.OnClick.InvokeAsync());
        Assert.Contains("Please try again.", provider.Markup);
        Assert.False(button.Disabled);
        await provider.InvokeAsync(() => button.OnClick.InvokeAsync());
        Assert.Equal(2, calls);
    }

    private static string FindRepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory != null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "SealForge.sln")))
                return directory.FullName;
            directory = directory.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate repository root.");
    }
}
