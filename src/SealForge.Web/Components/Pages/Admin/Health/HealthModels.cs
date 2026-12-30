// Health page shared models — used by Index.razor and HealthCardDetailsDialog.razor
using MudBlazor;

namespace SealForge.Web.Components.Pages.Admin.Health;

public sealed record HealthVolumeMetric(
    string Label,
    string Path,
    long? TotalBytes,
    long? AvailableBytes,
    double? UsedPercentage);

public sealed record DetailItem(
    string Label,
    string Value,
    bool ValueIsCode = false,
    Color? ValueColor = null,
    string? Key = null);

public sealed record LockedInstanceDetail(
    string DisplayName,
    string LockedAt,
    string KeyInstanceId = "");

/// <summary>
/// One PKCS#11 module row for the Health page's modules table — rendered as a
/// stable fixed-layout table (long paths wrap inside the cell, rows never
/// reflow the dialog).
/// </summary>
public sealed record ModuleDetailRow(
    string Path,
    string StatusLabel,
    Color? StatusColor,
    string? FailureCode,
    string? Reason);

/// <summary>
/// One PKCS#11 library entry from the worker's token-slots inventory,
/// surfaced on the Health page "PKCS#11 modules" card and details dialog.
/// </summary>
public sealed record ModuleLibraryDetail(
    string Path,
    string Status,
    string FailureCode,
    string Reason);
