using System.Globalization;

namespace SealForge.Application.Services;

/// <summary>
/// Builds the query string used by the interactive admin audit export controls.
/// Keeping this formatting logic outside the Razor component makes the interactive UI
/// filter-to-request contract unit-testable without a browser test host.
/// </summary>
public static class AuditLogExportUrlBuilder
{
    public const string Endpoint = "/admin/audit/export";

    public static string Build(
        string format,
        DateTime? fromDate = null,
        DateTime? toDate = null,
        string? eventType = null,
        string? outcome = null,
        string? actor = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(format);

        var normalizedFormat = format.Trim().ToLowerInvariant();
        if (normalizedFormat is not ("csv" or "json"))
            throw new ArgumentException("Export format must be csv or json.", nameof(format));

        var parameters = new List<string>
        {
            $"format={Uri.EscapeDataString(normalizedFormat)}"
        };

        if (fromDate.HasValue)
        {
            parameters.Add($"startDate={Uri.EscapeDataString(fromDate.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture))}");
        }

        if (toDate.HasValue)
        {
            parameters.Add($"endDate={Uri.EscapeDataString(toDate.Value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture))}");
        }

        AddOptionalParameter(parameters, "eventType", eventType);
        AddOptionalParameter(parameters, "outcome", outcome);
        AddOptionalParameter(parameters, "actor", actor);

        return $"{Endpoint}?{string.Join('&', parameters)}";
    }

    private static void AddOptionalParameter(List<string> parameters, string name, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            parameters.Add($"{name}={Uri.EscapeDataString(value.Trim())}");
        }
    }
}
