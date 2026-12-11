using Bunit;
using System.Collections;
using System.Globalization;
using Microsoft.AspNetCore.Http;
using System.Resources;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Localization;
using SealForge.Web;
using SealForge.Web.Localization;

namespace SealForge.Tests;

public sealed class LocalizationResourceTests
{
    private const string ResourceBaseName = "SealForge.Web.Resources.SharedResource";

    [Fact]
    public void EnglishAndTurkishResources_HaveMatchingNonEmptyKeys()
    {
        var manager = new ResourceManager(ResourceBaseName, typeof(SharedResource).Assembly);
        var english = ReadResources(manager, CultureInfo.InvariantCulture);
        var turkish = ReadResources(manager, CultureInfo.GetCultureInfo(UiCultureMiddleware.TurkishCulture));

        Assert.NotEmpty(english);
        Assert.Equal(
            english.Keys.Order(StringComparer.Ordinal),
            turkish.Keys.Order(StringComparer.Ordinal));
        Assert.All(english, entry => Assert.False(string.IsNullOrWhiteSpace(entry.Value)));
        Assert.All(turkish, entry => Assert.False(string.IsNullOrWhiteSpace(entry.Value)));
    }

    [Fact]
    public void CircuitCultureLocalizer_UsesCapturedCultureOutsideTheRequest()
    {
        var http = new DefaultHttpContext();
        http.Request.Headers.Cookie = $"{UiCultureMiddleware.CookieName}=tr";
        var accessor = new HttpContextAccessor { HttpContext = http };
        var state = new UiCultureState(accessor);
        state.CaptureFromHttpContext();

        using var services = new ServiceCollection()
            .AddLogging()
            .AddLocalization(options => options.ResourcesPath = "Resources")
            .BuildServiceProvider();
        var localizer = new CultureAwareSharedResourceLocalizer(
            services.GetRequiredService<IStringLocalizerFactory>(),
            state);

        var previous = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en");
            Assert.Equal("Oturum Aç", localizer["Login.Credentials.SignIn"].Value);
            Assert.Equal("en", CultureInfo.CurrentUICulture.Name);
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public void EnglishResourceValues_AreUnique()
    {
        var manager = new ResourceManager(ResourceBaseName, typeof(SharedResource).Assembly);
        var english = ReadResources(manager, CultureInfo.InvariantCulture);
        var duplicates = english
            .GroupBy(entry => entry.Value, StringComparer.Ordinal)
            .Where(group => group.Count() > 1)
            .Select(group => $"{group.Key}: {string.Join(", ", group.Select(entry => entry.Key))}")
            .ToArray();

        Assert.Empty(duplicates);
    }

    [Fact]
    public void SigningStatusLabels_UseTurkishResources()
    {
        using var services = new ServiceCollection()
            .AddLogging()
            .AddLocalization(options => options.ResourcesPath = "Resources")
            .BuildServiceProvider();
        var localizer = services.GetRequiredService<IStringLocalizer<SharedResource>>();
        var labels = new SealForge.Web.Ui.SigningJobStatusText(localizer);

        WithUiCulture(UiCultureMiddleware.TurkishCulture, () =>
        {
            Assert.Equal("İndirmeye hazır",
                labels.Of(SealForge.Domain.Enums.SigningJobStatus.ReadyForDownload));
            Assert.Equal("Kuyrukta",
                labels.Of(SealForge.Domain.Enums.SigningJobStatus.Queued));
        });
    }

    [Fact]
    public void LanguageSwitcher_HidesWhileAFlowBlocksIt()
    {
        using var context = SealForge.Tests.UiRenderTestHelpers.CreateContext();
        var guard = context.Services.GetRequiredService<SealForge.Web.Services.LanguageSwitchGuard>();
        var cut = context.Render<SealForge.Web.Components.Layout.LanguageSwitcher>();
        Assert.Contains("sf-language-switch", cut.Markup);

        using (guard.Block())
        {
            cut.WaitForAssertion(() => Assert.DoesNotContain("sf-language-switch", cut.Markup));
        }

        cut.WaitForAssertion(() => Assert.Contains("sf-language-switch", cut.Markup));
    }

    [Fact]
    public void ReconnectModal_RendersTurkishLabels()
    {
        using var context = SealForge.Tests.UiRenderTestHelpers.CreateContext();
        var previous = CultureInfo.CurrentUICulture;
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(UiCultureMiddleware.TurkishCulture);
        try
        {
            var cut = context.Render<SealForge.Web.Components.Layout.ReconnectModal>();
            Assert.Contains("Bağlantı durumu", cut.Markup);
            Assert.Contains("Sunucuya yeniden bağlanılıyor", cut.Markup);
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public void SharedResourceLocalizer_ResolvesEnglishAndTurkishValues()
    {
        using var services = new ServiceCollection()
            .AddLogging()
            .AddLocalization(options => options.ResourcesPath = "Resources")
            .BuildServiceProvider();
        var localizer = services.GetRequiredService<IStringLocalizer<SharedResource>>();

        WithUiCulture("en", () =>
        {
            Assert.Equal("Sign In", localizer["Login.Credentials.SignIn"].Value);
        });

        WithUiCulture(UiCultureMiddleware.TurkishCulture, () =>
        {
            Assert.Equal("Oturum Aç", localizer["Login.Credentials.SignIn"].Value);
        });
    }

    private static Dictionary<string, string> ReadResources(
        ResourceManager manager,
        CultureInfo culture)
    {
        var resourceSet = manager.GetResourceSet(culture, createIfNotExists: true, tryParents: false);
        Assert.NotNull(resourceSet);

        var resources = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (DictionaryEntry entry in resourceSet)
        {
            var key = Assert.IsType<string>(entry.Key);
            resources[key] = Assert.IsType<string>(entry.Value);
        }

        return resources;
    }

    private static void WithUiCulture(string culture, Action action)
    {
        var previous = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(culture);
            action();
        }
        finally
        {
            CultureInfo.CurrentUICulture = previous;
        }
    }
}
