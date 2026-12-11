using SealForge.Application.Interfaces;

namespace SealForge.Web.Services;

/// <summary>
/// Decides which health warnings become inbox notifications. Every critical
/// warning notifies. Warning-level codes listed here notify with a warning
/// kind; any other warning stays on the Health page only.
/// </summary>
internal static class HealthNotificationPolicy
{
    private static readonly HashSet<string> WarningNotificationCodes =
        new(StringComparer.Ordinal)
        {
            "TOKEN_STATUS_UNAVAILABLE",
            "TOKEN_NOT_DETECTED",
            "TIMESTAMP_UNAVAILABLE",
            "TIMESTAMP_NOT_CONFIGURED",
            "PIN_PERMISSIONS_TOO_BROAD",
            "DEBUG_RETENTION_ENABLED",
            "API_CLIENT_IP_ALLOWLIST_MISSING",
            "SWAP_DETECTED"
        };

    public static bool IsNotifiable(HealthWarning warning) =>
        warning.Severity == HealthWarningSeverity.Critical ||
        (warning.Severity == HealthWarningSeverity.Warning &&
         WarningNotificationCodes.Contains(warning.Code));

    public static NotificationKind KindFor(string healthCode) =>
        WarningNotificationCodes.Contains(healthCode)
            ? NotificationKind.Warning
            : NotificationKind.Critical;
}
