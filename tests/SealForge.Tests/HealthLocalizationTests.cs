using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Localization;
using SealForge.Web;
using SealForge.Web.Localization;

namespace SealForge.Tests;

/// <summary>
/// Health check descriptions and warnings stay canonical English on the
/// services (/health API, audit, notifications store); the admin UI resolves
/// descriptions from their stable codes and service messages through the
/// resource catalogs.
/// </summary>
public sealed class HealthLocalizationTests
{
    [Fact]
    public void HealthTextCatalog_LocalizesSingleDescriptionCodes()
    {
        var localizer = CreateLocalizer();

        WithUiCulture("tr", () =>
        {
            Assert.Equal(
                "PostgreSQL bağlantısı sağlıklı.",
                Localize(localizer, HealthStatus.Healthy, "PostgreSQL connection is healthy.",
                    Code(HealthTextCatalog.PostgresHealthy)));
            Assert.Equal(
                "PostgreSQL veri hacmi kullanımı %92.5 düzeyinde (eşik %90).",
                Localize(localizer, HealthStatus.Degraded,
                    "PostgreSQL data volume usage is at 92.5% (threshold 90%).",
                    Code(HealthTextCatalog.PostgresDataVolumeHigh, 92.5d, 90d)));
            Assert.Equal(
                "Worker etkin kiralamalarla çalışıyor.",
                Localize(localizer, HealthStatus.Healthy, "Worker is running with active leases.",
                    Code(HealthTextCatalog.WorkerActiveLeases)));
            Assert.Equal(
                "Worker kuyruğu boş veya worker boşta.",
                Localize(localizer, HealthStatus.Healthy, "Worker queue is empty or worker is idle.",
                    Code(HealthTextCatalog.WorkerIdle)));
            Assert.Equal(
                "Worker canlılık bilgisi okunamadı.",
                Localize(localizer, HealthStatus.Degraded, "Worker liveness information could not be read.",
                    Code(HealthTextCatalog.WorkerLivenessUnavailable)));
            Assert.Equal(
                "Güven paketi kullanılabilir (2 CA).",
                Localize(localizer, HealthStatus.Healthy, "Trust bundle is available (2 CA(s)).",
                    Code(HealthTextCatalog.TrustBundleAvailable, 2)));
            Assert.Equal(
                "Güven paketi kullanılamıyor.",
                Localize(localizer, HealthStatus.Degraded, "Trust bundle is unavailable.",
                    Code(HealthTextCatalog.TrustBundleUnavailable)));
            Assert.Equal(
                "Worker güven paketi: zaman aşımı.",
                Localize(localizer, HealthStatus.Degraded,
                    "Worker trust bundle: timed out.",
                    Code(HealthTextCatalog.TrustBundleUnavailable, "Worker trust bundle: timed out.")));
            Assert.Equal(
                "İmzalama worker'ı durumu kullanılamıyor. Worker token durumu: HTTP 503 Service Unavailable.",
                Localize(localizer, HealthStatus.Degraded,
                    "Signing worker status is unavailable. Worker token status: HTTP 503 Service Unavailable.",
                    Code(HealthTextCatalog.TokenWorkerUnavailable,
                        "Worker token status: HTTP 503 Service Unavailable.")));
        });

        WithUiCulture("en", () =>
        {
            Assert.Equal(
                "PostgreSQL connection is healthy.",
                Localize(localizer, HealthStatus.Healthy, "PostgreSQL connection is healthy.",
                    Code(HealthTextCatalog.PostgresHealthy)));
            Assert.Equal(
                "Trust bundle is available (2 CA(s)).",
                Localize(localizer, HealthStatus.Healthy, "Trust bundle is available (2 CA(s)).",
                    Code(HealthTextCatalog.TrustBundleAvailable, 2)));
        });
    }

    [Fact]
    public void HealthTextCatalog_LocalizesTokenIssuesAndWorkerReasons()
    {
        var localizer = CreateLocalizer();
        var data = new Dictionary<string, object>
        {
            [HealthTextCatalog.DescriptionIssuesKey] = new List<Dictionary<string, object>>
            {
                new() { [HealthTextCatalog.IssueCodeKey] = HealthTextCatalog.TokenNotAvailable },
                new()
                {
                    [HealthTextCatalog.IssueCodeKey] = HealthTextCatalog.TokenPinAttention,
                    [HealthTextCatalog.IssueArgumentKey] =
                        "PIN zeroized — re-enter it in the token review panel."
                },
                new()
                {
                    [HealthTextCatalog.IssueCodeKey] = HealthTextCatalog.TokenTsaUnreachableDetail,
                    [HealthTextCatalog.IssueArgumentKey] = "Timed out after 5 seconds."
                },
                new()
                {
                    [HealthTextCatalog.IssueCodeKey] = HealthTextCatalog.TokenLockedInstances,
                    [HealthTextCatalog.IssueArgumentKey] = 2
                }
            }
        };

        WithUiCulture("tr", () =>
        {
            Assert.Equal(
                "İmzalama token'ı kullanılamıyor. PIN sıfırlandı — token inceleme panelinde yeniden girin. " +
                "Zaman damgası otoritesine ulaşılamıyor: 5 saniye sonra zaman aşımına uğradı. " +
                "2 token anahtar erişim örneği kilitli.",
                Localize(localizer, HealthStatus.Degraded,
                    "Signing token is not available. PIN zeroized — re-enter it in the token review panel. " +
                    "Timestamp authority is unreachable: Timed out after 5 seconds. 2 token key access instance(s) are locked.",
                    data));
            Assert.Equal(
                "Token PIN'i yönetici ilgisi gerektiriyor.",
                Localize(localizer, HealthStatus.Degraded, "Token PIN requires administrator attention.",
                    new Dictionary<string, object>
                    {
                        [HealthTextCatalog.DescriptionIssuesKey] = new List<Dictionary<string, object>>
                        {
                            new() { [HealthTextCatalog.IssueCodeKey] = HealthTextCatalog.TokenPinAttention }
                        }
                    }));
            Assert.Equal(
                "PKCS#11 modülü eksik veya yüklenemiyor.",
                Localize(localizer, HealthStatus.Degraded, "PKCS#11 module is missing or cannot be loaded.",
                    new Dictionary<string, object>
                    {
                        [HealthTextCatalog.DescriptionIssuesKey] = new List<Dictionary<string, object>>
                        {
                            new() { [HealthTextCatalog.IssueCodeKey] = HealthTextCatalog.TokenModuleUnavailable }
                        }
                    }));
            Assert.Equal(
                "PKCS#11 modülü başlatılamadı.",
                Localize(localizer, HealthStatus.Degraded, "PKCS#11 module initialization failed.",
                    new Dictionary<string, object>
                    {
                        [HealthTextCatalog.DescriptionIssuesKey] = new List<Dictionary<string, object>>
                        {
                            new()
                            {
                                [HealthTextCatalog.IssueCodeKey] = HealthTextCatalog.TokenModuleUnavailable,
                                [HealthTextCatalog.IssueArgumentKey] = "PKCS#11 module initialization failed."
                            }
                        }
                    }));
        });

        WithUiCulture("en", () =>
        {
            Assert.Equal(
                "Signing token is not available. PIN zeroized — re-enter it in the token review panel. " +
                "Timestamp authority is unreachable: Timed out after 5 seconds. 2 token key access instance(s) are locked.",
                Localize(localizer, HealthStatus.Degraded,
                    "Signing token is not available. PIN zeroized — re-enter it in the token review panel. " +
                    "Timestamp authority is unreachable: Timed out after 5 seconds. 2 token key access instance(s) are locked.",
                    data));
        });
    }

    [Fact]
    public void HealthTextCatalog_FallsBackToDescriptionForUnknownCodes()
    {
        var localizer = CreateLocalizer();

        WithUiCulture("tr", () =>
        {
            Assert.Equal(
                "Custom diagnostic text.",
                Localize(localizer, HealthStatus.Healthy, "Custom diagnostic text.",
                    new Dictionary<string, object>
                    {
                        [HealthTextCatalog.DescriptionCodeKey] = "AdminHealth.CheckDescription.Unknown"
                    }));
            Assert.Equal(
                "No coded description.",
                Localize(localizer, HealthStatus.Healthy, "No coded description.",
                    new Dictionary<string, object>()));
        });
    }

    [Fact]
    public void ServiceMessageCatalog_LocalizesHealthWarningsAndTokenReasons()
    {
        var localizer = CreateLocalizer();

        WithUiCulture("tr", () =>
        {
            Assert.Equal(
                "Bir veya daha fazla istemcinin IP izin listesi yapılandırılmamış. Erişimlerini kaynak IP ile kısıtlamayı düşünün.",
                localizer.LocalizeServiceMessage(
                    "One or more clients have no IP allowlist configured. Consider restricting their access by source IP."));
            Assert.Equal(
                "1 imzalama token'ı anahtar erişim örneği yazılımsal olarak kilitli ve yeniden etkinleştirme için yönetici incelemesi gerekiyor.",
                localizer.LocalizeServiceMessage(
                    "1 signing token key access instance is soft-locked and requires admin review for re-enablement."));
            Assert.Equal(
                "3 imzalama token'ı anahtar erişim örneği yazılımsal olarak kilitli ve yeniden etkinleştirme için yönetici incelemesi gerekiyor.",
                localizer.LocalizeServiceMessage(
                    "3 signing token key access instances are soft-locked and require admin review for re-enablement."));
            Assert.Equal(
                "PIN sıfırlandı — token inceleme panelinde yeniden girin.",
                localizer.LocalizeServiceMessage("PIN zeroized — re-enter it in the token review panel."));
            Assert.Equal(
                "Yapılandırılan PKCS#11 modül dosyası bulunamadı.",
                localizer.LocalizeServiceMessage(
                    "Configured PKCS#11 module file was not found."));
            Assert.Equal(
                "5 saniye sonra zaman aşımına uğradı.",
                localizer.LocalizeServiceMessage("Timed out after 5 seconds."));
        });

        WithUiCulture("en", () =>
        {
            Assert.Equal(
                "One or more clients have no IP allowlist configured. Consider restricting their access by source IP.",
                localizer.LocalizeServiceMessage(
                    "One or more clients have no IP allowlist configured. Consider restricting their access by source IP."));
            Assert.Equal(
                "3 signing token key access instances are soft-locked and require admin review for re-enablement.",
                localizer.LocalizeServiceMessage(
                    "3 signing token key access instances are soft-locked and require admin review for re-enablement."));
        });
    }

    private static IStringLocalizer<SharedResource> CreateLocalizer() =>
        new ServiceCollection()
            .AddLogging()
            .AddLocalization(options => options.ResourcesPath = "Resources")
            .BuildServiceProvider()
            .GetRequiredService<IStringLocalizer<SharedResource>>();

    private static Dictionary<string, object> Code(string code, params object[] arguments)
    {
        var data = new Dictionary<string, object>
        {
            [HealthTextCatalog.DescriptionCodeKey] = code
        };
        if (arguments.Length > 0)
            data[HealthTextCatalog.DescriptionArgumentsKey] = arguments;
        return data;
    }

    private static string Localize(
        IStringLocalizer<SharedResource> localizer,
        HealthStatus status,
        string description,
        Dictionary<string, object> data)
    {
        var entry = new HealthReportEntry(
            status,
            description,
            TimeSpan.Zero,
            exception: null,
            data: data,
            tags: []);
        return HealthTextCatalog.LocalizeDescription(localizer, entry);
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
