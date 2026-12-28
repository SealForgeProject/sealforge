using Bunit;
using System.Collections;
using System.Globalization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Diagnostics.HealthChecks;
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
        var turkishResource = ReadResources(
            new ResourceManager(ResourceBaseName, typeof(SharedResource).Assembly),
            CultureInfo.GetCultureInfo(UiCultureMiddleware.TurkishCulture))["Login.Credentials.SignIn"];

        var previous = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en");
            Assert.Equal(turkishResource, localizer["Login.Credentials.SignIn"].Value);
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
    public void ServiceMessageCatalog_StaticMessagesMatchEnglishResourcesAndHaveTurkish()
    {
        var manager = new ResourceManager(ResourceBaseName, typeof(SharedResource).Assembly);
        var english = ReadResources(manager, CultureInfo.InvariantCulture);
        var turkish = ReadResources(manager, CultureInfo.GetCultureInfo(UiCultureMiddleware.TurkishCulture));

        Assert.NotEmpty(ServiceMessageCatalog.StaticMessageKeys);
        foreach (var entry in ServiceMessageCatalog.StaticMessageKeys)
        {
            Assert.True(english.TryGetValue(entry.Value, out var englishValue),
                $"Catalog key '{entry.Value}' is missing from the English resources.");
            Assert.Equal(entry.Key, englishValue);
            Assert.True(turkish.TryGetValue(entry.Value, out var turkishValue),
                $"Catalog key '{entry.Value}' is missing from the Turkish resources.");
            Assert.False(string.IsNullOrWhiteSpace(turkishValue));
        }
    }

    [Fact]
    public void ServiceMessageCatalog_LocalizesStaticAndDynamicMessages()
    {
        using var services = new ServiceCollection()
            .AddLogging()
            .AddLocalization(options => options.ResourcesPath = "Resources")
            .BuildServiceProvider();
        var localizer = services.GetRequiredService<IStringLocalizer<SharedResource>>();

        WithUiCulture(UiCultureMiddleware.TurkishCulture, () =>
        {
            Assert.Equal("Bölge adı gerekli.",
                localizer.LocalizeServiceMessage("Realm name is required."));
            Assert.Equal("LDAP bölgesi kaydedilemedi. Lütfen tekrar deneyin.",
                localizer.LocalizeServiceMessage("The LDAP realm could not be saved. Please try again."));
            Assert.Equal("Bağlama sırrı en fazla 1024 bayt olabilir.",
                localizer.LocalizeServiceMessage("Bind secret must be 1024 bytes or fewer."));
            Assert.Equal("Çok fazla deneme. 45 saniye sonra tekrar deneyin.",
                localizer.LocalizeServiceMessage("Too many attempts. Try again in 45 seconds."));
            Assert.Equal("Çok fazla deneme. 1 saniye sonra tekrar deneyin.",
                localizer.LocalizeServiceMessage("Too many attempts. Try again in 1 second."));
            Assert.Equal("Çok fazla deneme. 2 dakika 5 saniye sonra tekrar deneyin.",
                localizer.LocalizeServiceMessage("Too many attempts. Try again in 2 minutes and 5 seconds."));
            Assert.Equal("Çok fazla deneme. 3 dakika sonra tekrar deneyin.",
                localizer.LocalizeServiceMessage("Too many attempts. Try again in 3 minutes."));
            Assert.Equal("Token değiştirildi: 2 sertifika eklendi, 3 izin güncellendi.",
                localizer.LocalizeServiceMessage("Token replaced: 2 certificate(s) added, 3 permission(s) updated."));
            Assert.Equal(
                "Token değiştirildi: 1 sertifika eklendi, 0 izin güncellendi. " +
                "PIN etkinleştirme başarısız oldu; yeni token etkin ancak PIN yeniden girilene kadar imzalama engellendi.",
                localizer.LocalizeServiceMessage(
                    "Token replaced: 1 certificate(s) added, 0 permission(s) updated. " +
                    "PIN activation failed; the new token is active but signing is blocked until the PIN is re-entered."));
            Assert.Equal("Token nedeniyle engellenen 4 iş yeniden kuyruğa alındı.",
                localizer.LocalizeServiceMessage("4 token-blocked job(s) requeued."));
            Assert.Equal("Engel kaldırılamadı: timeout",
                localizer.LocalizeServiceMessage("The block could not be removed: timeout"));
            Assert.Equal("Worker token durumu: HTTP 503 Service Unavailable.",
                localizer.LocalizeServiceMessage("Worker token status: HTTP 503 Service Unavailable."));
            Assert.Equal("NUPKG girdi sınırı 100 ile 65534 arasında olmalıdır.",
                localizer.LocalizeServiceMessage("The NUPKG entry limit must be between 100 and 65534."));
            // Unknown messages pass through unchanged.
            Assert.Equal("Some unknown detail.", localizer.LocalizeServiceMessage("Some unknown detail."));
            Assert.Null(localizer.LocalizeServiceMessage(null));
        });

        WithUiCulture("en", () =>
        {
            Assert.Equal("Realm name is required.",
                localizer.LocalizeServiceMessage("Realm name is required."));
            Assert.Equal("Too many attempts. Try again in 45 seconds.",
                localizer.LocalizeServiceMessage("Too many attempts. Try again in 45 seconds."));
            Assert.Equal(localizer["AdminTokenMigration.Service.TokenReplaced", 2, 3].Value,
                localizer.LocalizeServiceMessage("Token replaced: 2 certificate(s) added, 3 permission(s) updated."));
            Assert.Equal(localizer["AdminTokenMigration.Service.TokenReplacedOneCertificate", 1, 0].Value,
                localizer.LocalizeServiceMessage("Token replaced: 1 certificate(s) added, 0 permission(s) updated."));
            Assert.Equal(localizer["AdminTokenMigration.Service.TokenReplacedOnePermission", 2, 1].Value,
                localizer.LocalizeServiceMessage("Token replaced: 2 certificate(s) added, 1 permission(s) updated."));
            Assert.Equal(localizer["AdminTokenMigration.Service.TokenReplacedOneEach", 1, 1].Value,
                localizer.LocalizeServiceMessage("Token replaced: 1 certificate(s) added, 1 permission(s) updated."));
            Assert.Equal(localizer["AdminTokens.Service.BlockedJobsRequeued", 4].Value,
                localizer.LocalizeServiceMessage("4 token-blocked job(s) requeued."));
            Assert.Equal(localizer["AdminTokens.Service.BlockedJobsRequeuedOne", 1].Value,
                localizer.LocalizeServiceMessage("1 token-blocked job(s) requeued."));
        });
    }

    [Fact]
    public void HealthTextCatalog_UsesSingularDescriptionsForOne()
    {
        using var services = new ServiceCollection()
            .AddLogging()
            .AddLocalization(options => options.ResourcesPath = "Resources")
            .BuildServiceProvider();
        var localizer = services.GetRequiredService<IStringLocalizer<SharedResource>>();

        static HealthReportEntry EntryWithCode(string code, object? argument)
        {
            var data = new Dictionary<string, object>
            {
                [HealthTextCatalog.DescriptionCodeKey] = code
            };
            if (argument is not null)
                data[HealthTextCatalog.DescriptionArgumentsKey] = new[] { argument };
            return new HealthReportEntry(
                HealthStatus.Healthy, string.Empty, TimeSpan.Zero, null, data, null);
        }

        static HealthReportEntry EntryWithIssue(string code, object argument) =>
            new(
                HealthStatus.Healthy,
                string.Empty,
                TimeSpan.Zero,
                null,
                new Dictionary<string, object>
                {
                    [HealthTextCatalog.DescriptionIssuesKey] = new List<Dictionary<string, object>>
                    {
                        new()
                        {
                            [HealthTextCatalog.IssueCodeKey] = code,
                            [HealthTextCatalog.IssueArgumentKey] = argument
                        }
                    }
                },
                null);

        WithUiCulture("en", () =>
        {
            Assert.Equal(
                localizer["AdminHealth.CheckDescription.TrustBundleAvailableOne", 1].Value,
                HealthTextCatalog.LocalizeDescription(
                    localizer, EntryWithCode(HealthTextCatalog.TrustBundleAvailable, 1)));
            Assert.Equal(
                localizer["AdminHealth.CheckDescription.TrustBundleAvailable", 2].Value,
                HealthTextCatalog.LocalizeDescription(
                    localizer, EntryWithCode(HealthTextCatalog.TrustBundleAvailable, 2)));
            Assert.Equal(
                localizer["AdminHealth.CheckDescription.TokenLockedInstancesOne", 1].Value,
                HealthTextCatalog.LocalizeDescription(
                    localizer, EntryWithIssue(HealthTextCatalog.TokenLockedInstances, 1)));
            Assert.Equal(
                localizer["AdminHealth.CheckDescription.TokenLockedInstances", 2].Value,
                HealthTextCatalog.LocalizeDescription(
                    localizer, EntryWithIssue(HealthTextCatalog.TokenLockedInstances, 2)));
        });

        WithUiCulture(UiCultureMiddleware.TurkishCulture, () =>
        {
            Assert.Equal(
                localizer["AdminHealth.CheckDescription.TrustBundleAvailableOne", 1].Value,
                HealthTextCatalog.LocalizeDescription(
                    localizer, EntryWithCode(HealthTextCatalog.TrustBundleAvailable, 1)));
            Assert.Equal(
                localizer["AdminHealth.CheckDescription.TokenLockedInstancesOne", 1].Value,
                HealthTextCatalog.LocalizeDescription(
                    localizer, EntryWithIssue(HealthTextCatalog.TokenLockedInstances, 1)));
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
