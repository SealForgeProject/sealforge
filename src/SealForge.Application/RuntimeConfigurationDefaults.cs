using System.Globalization;
using SealForge.Application.Services;
using SealForge.Domain.Entities;

namespace SealForge.Application;

/// <summary>
/// Runtime configuration keys, bounds, and fallback values shared by the Web and Worker hosts.
/// Values are persisted as invariant-culture strings in the runtime_configurations table.
/// </summary>
public static class RuntimeConfigurationDefaults
{
    public const string DebugRetentionKey = "artifacts.debug_retention";
    public const string NeverDownloadedTtlKey = "artifacts.retention.never_downloaded_ttl";
    public const string PostDownloadTtlKey = "artifacts.retention.post_download_ttl";
    public const string FailedInputTtlKey = "artifacts.retention.failed_input_ttl";
    public const string PerJobPostDownloadExpiryKey = "artifacts.retention.per_job_post_download_expiry";
    public const string SweepIntervalKey = "artifacts.retention.sweep_interval";
    public const string SessionIdleTimeoutKey = "auth.session_idle_timeout";
    public const string SessionAbsoluteLifetimeKey = "auth.session_absolute_lifetime";
    public const string MfaFreshnessWindowKey = "auth.mfa_freshness_window";
    public const string Pkcs11ModulesKey = "pkcs11.modules";

    /// <summary>Fixed in-container mount for vendor PKCS#11 modules.</summary>
    public const string Pkcs11ModuleDirectory = "/usr/lib/pkcs11";
    public const string IncludeOpenScKey = "pkcs11.include_opensc";
    public const string DisplayTimeZoneKey = "display.time_zone";
    public const string ApiRateLimitRequestsPerMinuteKey = "api.rate_limit.requests_per_minute";
    public const string NupkgInnerMaxEntriesKey = "nupkg.inner.max_entries";
    public const string NupkgInnerMaxTargetsKey = "nupkg.inner.max_targets";
    public const string NupkgInnerMaxEntryMiBKey = "nupkg.inner.max_entry_mib";
    public const string NupkgInnerMaxTotalMiBKey = "nupkg.inner.max_total_mib";

    public const int MinutesPerHour = 60;
    public const int MinutesPerDay = 24 * MinutesPerHour;

    public const int NeverDownloadedTtlDefaultMinutes = MinutesPerDay;
    public const int NeverDownloadedTtlMinimumMinutes = 60;
    public const int NeverDownloadedTtlMaximumMinutes = 30 * MinutesPerDay;

    public const int PostDownloadTtlDefaultMinutes = 60;
    public const int PostDownloadTtlMinimumMinutes = 5;
    public const int PostDownloadTtlMaximumMinutes = 7 * MinutesPerDay;

    public const int FailedInputTtlDefaultMinutes = MinutesPerDay;
    public const int FailedInputTtlMinimumMinutes = 60;
    public const int FailedInputTtlMaximumMinutes = 30 * MinutesPerDay;

    public const int PerJobPostDownloadExpiryDefaultMinutes = 30;
    public const int PerJobPostDownloadExpiryMinimumMinutes = 5;
    public const int PerJobPostDownloadExpiryMaximumMinutes = 7 * MinutesPerDay;

    public const int SweepIntervalDefaultMinutes = 15;
    public const int SweepIntervalMinimumMinutes = 1;
    public const int SweepIntervalMaximumMinutes = 60;

    public const int SessionIdleTimeoutDefaultMinutes = 15;
    public const int SessionIdleTimeoutMinimumMinutes = 5;
    public const int SessionIdleTimeoutMaximumMinutes = 60;

    public const int SessionAbsoluteLifetimeDefaultMinutes = 60;
    public const int SessionAbsoluteLifetimeMinimumMinutes = 30;
    public const int SessionAbsoluteLifetimeMaximumMinutes = 24 * MinutesPerHour;

    public const int MfaFreshnessWindowDefaultMinutes = 5;
    public const int MfaFreshnessWindowMinimumMinutes = 1;
    public const int MfaFreshnessWindowMaximumMinutes = 60;

    // The timestamp authority has no default: signing is fail-closed until an
    // operator explicitly configures an RFC 3161 endpoint.
    public const int TimestampUrlMaximumLength = 2048;

    public const string Pkcs11ModulesDefault = "";
    // Bound by the runtime_configuration.Value column length (4000).
    public const int Pkcs11ModulesMaximumLength = 4000;

    public const bool IncludeOpenScDefault = true;
    public const string DisplayTimeZoneDefault = "UTC";

    public const int ApiRateLimitWindowSeconds = 60;
    public const int ApiRateLimitRequestsPerMinuteDefault = 100;
    public const int ApiRateLimitRequestsPerMinuteMinimum = 1;
    // Bounds per-client in-process history and keeps one client from starving
    // shared CPU while still accommodating high-volume CI runners (100 req/s).
    public const int ApiRateLimitRequestsPerMinuteMaximum = 10_000;

    public const int NupkgInnerMaxEntriesDefault = 50_000;
    public const int NupkgInnerMaxEntriesMinimum = 100;
    // Non-ZIP64 packages carry a 16-bit entry count; higher limits cannot be
    // enforced by the central-directory guard and are rejected as ZIP64.
    public const int NupkgInnerMaxEntriesMaximum = 65_534;

    public const int NupkgInnerMaxTargetsDefault = 64;
    public const int NupkgInnerMaxTargetsMinimum = 1;
    public const int NupkgInnerMaxTargetsMaximum = SigningJob.MaxNupkgInnerEntries;

    public const int NupkgInnerMaxEntryMiBDefault = 512;
    public const int NupkgInnerMaxEntryMiBMinimum = 1;
    public const int NupkgInnerMaxEntryMiBMaximum = 2048;

    public const int NupkgInnerMaxTotalMiBDefault = 1024;
    public const int NupkgInnerMaxTotalMiBMinimum = 1;
    public const int NupkgInnerMaxTotalMiBMaximum = 4096;

    public static readonly RuntimeConfigurationSnapshot DefaultSnapshot = new(
        DebugRetention: false,
        NeverDownloadedTtl: TimeSpan.FromMinutes(NeverDownloadedTtlDefaultMinutes),
        PostDownloadTtl: TimeSpan.FromMinutes(PostDownloadTtlDefaultMinutes),
        FailedInputTtl: TimeSpan.FromMinutes(FailedInputTtlDefaultMinutes),
        PerJobPostDownloadExpiry: TimeSpan.FromMinutes(PerJobPostDownloadExpiryDefaultMinutes),
        SweepInterval: TimeSpan.FromMinutes(SweepIntervalDefaultMinutes),
        SessionIdleTimeout: TimeSpan.FromMinutes(SessionIdleTimeoutDefaultMinutes),
        SessionAbsoluteLifetime: TimeSpan.FromMinutes(SessionAbsoluteLifetimeDefaultMinutes),
        MfaFreshnessWindow: TimeSpan.FromMinutes(MfaFreshnessWindowDefaultMinutes),
        Pkcs11Modules: Pkcs11ModulesDefault,
        IncludeOpenSc: IncludeOpenScDefault,
        DisplayTimeZone: DisplayTimeZoneDefault,
        NupkgInnerMaxEntries: NupkgInnerMaxEntriesDefault,
        NupkgInnerMaxTargets: NupkgInnerMaxTargetsDefault,
        NupkgInnerMaxEntryMiB: NupkgInnerMaxEntryMiBDefault,
        NupkgInnerMaxTotalMiB: NupkgInnerMaxTotalMiBDefault,
        ApiRateLimitRequestsPerMinute: ApiRateLimitRequestsPerMinuteDefault);

    /// <summary>
    /// Maps the runtime values to the preflight limits. The maximum variant is
    /// used only for an explicit permission override and still keeps the hard
    /// safety ceilings.
    /// </summary>
    public static NupkgInnerSigningLimits CreateNupkgInnerLimits(
        RuntimeConfigurationSnapshot snapshot,
        bool useHardMaximums = false) => new(
        useHardMaximums ? NupkgInnerMaxEntriesMaximum : snapshot.NupkgInnerMaxEntries,
        useHardMaximums ? NupkgInnerMaxTargetsMaximum : snapshot.NupkgInnerMaxTargets,
        (useHardMaximums ? NupkgInnerMaxEntryMiBMaximum : snapshot.NupkgInnerMaxEntryMiB) * 1024L * 1024L,
        (useHardMaximums ? NupkgInnerMaxTotalMiBMaximum : snapshot.NupkgInnerMaxTotalMiB) * 1024L * 1024L);

    public static IReadOnlyList<RuntimeConfigurationDefinition> Definitions { get; } =
    [
        new(
            DebugRetentionKey,
            "Debug retention mode",
            "Keep artifacts for debugging; disables automatic artifact deletion.",
            "Boolean",
            "false",
            null,
            null,
            IsBoolean: true),
        new(
            NeverDownloadedTtlKey,
            "Never-downloaded artifact retention",
            "How long an artifact may remain pending before it is deleted.",
            "Minutes",
            NeverDownloadedTtlDefaultMinutes.ToString(CultureInfo.InvariantCulture),
            NeverDownloadedTtlMinimumMinutes,
            NeverDownloadedTtlMaximumMinutes),
        new(
            PostDownloadTtlKey,
            "Post-download artifact retention",
            "Fallback retention for artifacts after a successful download.",
            "Minutes",
            PostDownloadTtlDefaultMinutes.ToString(CultureInfo.InvariantCulture),
            PostDownloadTtlMinimumMinutes,
            PostDownloadTtlMaximumMinutes),
        new(
            FailedInputTtlKey,
            "Failed-input artifact retention",
            "How long failed input artifacts are retained for diagnostics.",
            "Minutes",
            FailedInputTtlDefaultMinutes.ToString(CultureInfo.InvariantCulture),
            FailedInputTtlMinimumMinutes,
            FailedInputTtlMaximumMinutes),
        new(
            PerJobPostDownloadExpiryKey,
            "Per-job post-download expiry",
            "Retention applied when a job is marked as downloaded.",
            "Minutes",
            PerJobPostDownloadExpiryDefaultMinutes.ToString(CultureInfo.InvariantCulture),
            PerJobPostDownloadExpiryMinimumMinutes,
            PerJobPostDownloadExpiryMaximumMinutes),
        new(
            SweepIntervalKey,
            "Artifact retention sweep interval",
            "How often the worker checks for expired artifacts.",
            "Minutes",
            SweepIntervalDefaultMinutes.ToString(CultureInfo.InvariantCulture),
            SweepIntervalMinimumMinutes,
            SweepIntervalMaximumMinutes),
        new(
            SessionIdleTimeoutKey,
            "Interactive session idle timeout",
            "Maximum time without a server-validated activity signal.",
            "Minutes",
            SessionIdleTimeoutDefaultMinutes.ToString(CultureInfo.InvariantCulture),
            SessionIdleTimeoutMinimumMinutes,
            SessionIdleTimeoutMaximumMinutes),
        new(
            SessionAbsoluteLifetimeKey,
            "Interactive session absolute lifetime",
            "Hard maximum lifetime of an interactive session; activity cannot extend it.",
            "Minutes",
            SessionAbsoluteLifetimeDefaultMinutes.ToString(CultureInfo.InvariantCulture),
            SessionAbsoluteLifetimeMinimumMinutes,
            SessionAbsoluteLifetimeMaximumMinutes),
        new(
            MfaFreshnessWindowKey,
            "High-risk MFA freshness window",
            "How long a successful MFA verification authorizes high-risk actions.",
            "Minutes",
            MfaFreshnessWindowDefaultMinutes.ToString(CultureInfo.InvariantCulture),
            MfaFreshnessWindowMinimumMinutes,
            MfaFreshnessWindowMaximumMinutes),
        new(
            Pkcs11ModulesKey,
            "PKCS#11 modules",
            "Absolute Linux .so module paths under /usr/lib/pkcs11, one per line. The bundled OpenSC module is controlled separately.",
            "Text",
            Pkcs11ModulesDefault,
            null,
            null,
            IsText: true,
            MaximumLength: Pkcs11ModulesMaximumLength),
        new(
            IncludeOpenScKey,
            "Bundled OpenSC module",
            "Scan the OpenSC PKCS#11 module bundled in the worker image in addition to the selected modules.",
            "Boolean",
            "true",
            null,
            null,
            IsBoolean: true),
        new(
            DisplayTimeZoneKey,
            "Application display time zone",
            "Time zone used for user-visible timestamps and zone-less time input.",
            "IANA time zone",
            DisplayTimeZoneDefault,
            null,
            null,
            IsText: true,
            MaximumLength: 128),
        new(
            NupkgInnerMaxEntriesKey,
            "NUPKG inner entry limit",
            "Maximum ZIP entries (files and directories) in the whole package before inner signing is refused. The hard ceiling is 65,534 because ZIP64 is not accepted.",
            "Entries",
            NupkgInnerMaxEntriesDefault.ToString(CultureInfo.InvariantCulture),
            NupkgInnerMaxEntriesMinimum,
            NupkgInnerMaxEntriesMaximum),
        new(
            NupkgInnerMaxTargetsKey,
            "NUPKG inner file limit",
            "Maximum number of selected .exe/.dll files signed inside one NuGet package.",
            "Files",
            NupkgInnerMaxTargetsDefault.ToString(CultureInfo.InvariantCulture),
            NupkgInnerMaxTargetsMinimum,
            NupkgInnerMaxTargetsMaximum),
        new(
            NupkgInnerMaxEntryMiBKey,
            "NUPKG inner per-file limit",
            "Maximum uncompressed size of each selected file signed inside a NuGet package.",
            "MiB",
            NupkgInnerMaxEntryMiBDefault.ToString(CultureInfo.InvariantCulture),
            NupkgInnerMaxEntryMiBMinimum,
            NupkgInnerMaxEntryMiBMaximum),
        new(
            NupkgInnerMaxTotalMiBKey,
            "NUPKG inner total limit",
            "Maximum total uncompressed size of all file entries in the package, selected and unselected.",
            "MiB",
            NupkgInnerMaxTotalMiBDefault.ToString(CultureInfo.InvariantCulture),
            NupkgInnerMaxTotalMiBMinimum,
            NupkgInnerMaxTotalMiBMaximum),
        new(
            ApiRateLimitRequestsPerMinuteKey,
            "API traffic limit",
            "Maximum API requests per API client inside a 60-second sliding window. Clients may override this value in Admin Clients; zero is not unlimited.",
            "Requests/minute",
            ApiRateLimitRequestsPerMinuteDefault.ToString(CultureInfo.InvariantCulture),
            ApiRateLimitRequestsPerMinuteMinimum,
            ApiRateLimitRequestsPerMinuteMaximum)
    ];

    public static RuntimeConfigurationDefinition GetDefinition(string key)
        => Definitions.FirstOrDefault(definition => string.Equals(definition.Key, key, StringComparison.Ordinal))
            ?? throw new ArgumentException($"Unknown runtime configuration key '{key}'.", nameof(key));
}

public sealed record RuntimeConfigurationDefinition(
    string Key,
    string DisplayName,
    string Description,
    string Unit,
    string DefaultValue,
    int? Minimum,
    int? Maximum,
    bool IsBoolean = false,
    bool IsText = false,
    int? MaximumLength = null);

public sealed record RuntimeConfigurationSnapshot(
    bool DebugRetention,
    TimeSpan NeverDownloadedTtl,
    TimeSpan PostDownloadTtl,
    TimeSpan FailedInputTtl,
    TimeSpan PerJobPostDownloadExpiry,
    TimeSpan SweepInterval,
    TimeSpan SessionIdleTimeout,
    TimeSpan SessionAbsoluteLifetime,
    TimeSpan MfaFreshnessWindow,
    string Pkcs11Modules = RuntimeConfigurationDefaults.Pkcs11ModulesDefault,
    bool IncludeOpenSc = RuntimeConfigurationDefaults.IncludeOpenScDefault,
    string DisplayTimeZone = RuntimeConfigurationDefaults.DisplayTimeZoneDefault,
    int NupkgInnerMaxEntries = RuntimeConfigurationDefaults.NupkgInnerMaxEntriesDefault,
    int NupkgInnerMaxTargets = RuntimeConfigurationDefaults.NupkgInnerMaxTargetsDefault,
    int NupkgInnerMaxEntryMiB = RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBDefault,
    int NupkgInnerMaxTotalMiB = RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBDefault,
    int ApiRateLimitRequestsPerMinute = RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteDefault)
{
    public static RuntimeConfigurationSnapshot Defaults => RuntimeConfigurationDefaults.DefaultSnapshot;
}

public static class RuntimeConfigurationSnapshotValues
{
    public static string Format(RuntimeConfigurationSnapshot snapshot, string key)
    {
        RuntimeConfigurationDefaults.GetDefinition(key);
        return key switch
        {
            RuntimeConfigurationDefaults.DebugRetentionKey => snapshot.DebugRetention ? "true" : "false",
            RuntimeConfigurationDefaults.NeverDownloadedTtlKey => ((int)snapshot.NeverDownloadedTtl.TotalMinutes).ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.PostDownloadTtlKey => ((int)snapshot.PostDownloadTtl.TotalMinutes).ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.FailedInputTtlKey => ((int)snapshot.FailedInputTtl.TotalMinutes).ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.PerJobPostDownloadExpiryKey => ((int)snapshot.PerJobPostDownloadExpiry.TotalMinutes).ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.SweepIntervalKey => ((int)snapshot.SweepInterval.TotalMinutes).ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.SessionIdleTimeoutKey => ((int)snapshot.SessionIdleTimeout.TotalMinutes).ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.SessionAbsoluteLifetimeKey => ((int)snapshot.SessionAbsoluteLifetime.TotalMinutes).ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.MfaFreshnessWindowKey => ((int)snapshot.MfaFreshnessWindow.TotalMinutes).ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.Pkcs11ModulesKey => snapshot.Pkcs11Modules,
            RuntimeConfigurationDefaults.IncludeOpenScKey => snapshot.IncludeOpenSc ? "true" : "false",
            RuntimeConfigurationDefaults.DisplayTimeZoneKey => snapshot.DisplayTimeZone,
            RuntimeConfigurationDefaults.NupkgInnerMaxEntriesKey => snapshot.NupkgInnerMaxEntries.ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.NupkgInnerMaxTargetsKey => snapshot.NupkgInnerMaxTargets.ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBKey => snapshot.NupkgInnerMaxEntryMiB.ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBKey => snapshot.NupkgInnerMaxTotalMiB.ToString(CultureInfo.InvariantCulture),
            RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey => snapshot.ApiRateLimitRequestsPerMinute.ToString(CultureInfo.InvariantCulture),
            _ => throw new ArgumentException($"Unknown runtime configuration key '{key}'.", nameof(key))
        };
    }
}

public sealed record RuntimeConfigurationChange(
    string Key,
    string OldValue,
    string NewValue,
    bool Changed);
