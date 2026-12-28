using System.Collections;
using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Localization;

namespace SealForge.Web.Localization;

/// <summary>
/// Resolves health check descriptions stored in <see cref="HealthReportEntry"/>
/// to the current UI language. Health checks keep emitting canonical English
/// descriptions (the /health API returns them unchanged) and attach stable
/// SharedResource codes to the result data; this catalog maps those codes at
/// the UI boundary. Unknown codes and descriptions pass through unchanged.
/// </summary>
public static class HealthTextCatalog
{
    // HealthCheckResult.Data keys shared by the checks and this catalog.
    public const string DescriptionCodeKey = "descriptionCode";
    public const string DescriptionArgumentsKey = "descriptionArguments";
    public const string DescriptionIssuesKey = "descriptionIssues";
    public const string IssueCodeKey = "code";
    public const string IssueArgumentKey = "argument";

    // Single-description codes (also SharedResource keys).
    public const string PostgresHealthy = "AdminHealth.CheckDescription.PostgresHealthy";
    public const string PostgresConnectionFailed = "AdminHealth.CheckDescription.PostgresConnectionFailed";
    public const string PostgresCheckFailed = "AdminHealth.CheckDescription.PostgresCheckFailed";
    public const string PostgresDataVolumeHigh = "AdminHealth.CheckDescription.PostgresDataVolumeHigh";
    public const string WorkerActiveLeases = "AdminHealth.CheckDescription.WorkerActiveLeases";
    public const string WorkerIdle = "AdminHealth.CheckDescription.WorkerIdle";
    public const string WorkerLeasesExpired = "AdminHealth.CheckDescription.WorkerLeasesExpired";
    public const string WorkerLivenessUnavailable = "AdminHealth.CheckDescription.WorkerLivenessUnavailable";
    public const string TrustBundleAvailable = "AdminHealth.CheckDescription.TrustBundleAvailable";
    public const string TrustBundleUnavailable = "AdminHealth.CheckDescription.TrustBundleUnavailable";
    public const string TokenWorkerUnavailable = "AdminHealth.CheckDescription.TokenWorkerUnavailable";

    // Token-health issue codes (also SharedResource keys).
    public const string TokenMetadataUnavailable = "AdminHealth.CheckDescription.TokenMetadataUnavailable";
    public const string TokenPinAttention = "AdminHealth.CheckDescription.TokenPinAttention";
    public const string TokenModuleUnavailable = "AdminHealth.CheckDescription.TokenModuleUnavailable";
    public const string TokenNoPcscReader = "AdminHealth.CheckDescription.TokenNoPcscReader";
    public const string TokenNotAvailable = "AdminHealth.CheckDescription.TokenNotAvailable";
    public const string TokenToolsUnavailable = "AdminHealth.CheckDescription.TokenToolsUnavailable";
    public const string TokenTsaNotConfigured = "AdminHealth.CheckDescription.TokenTsaNotConfigured";
    public const string TokenTsaUnreachable = "AdminHealth.CheckDescription.TokenTsaUnreachable";
    public const string TokenTsaUnreachableDetail = "AdminHealth.CheckDescription.TokenTsaUnreachableDetail";
    public const string TokenLockedInstances = "AdminHealth.CheckDescription.TokenLockedInstances";
    public const string TokenNotRegistered = "AdminHealth.CheckDescription.TokenNotRegistered";
    public const string TokenChecksPassed = "AdminHealth.CheckDescription.TokenChecksPassed";

    public static string LocalizeDescription(
        IStringLocalizer<SharedResource> localizer,
        HealthReportEntry entry)
    {
        if (TryGetDescriptionIssues(entry.Data, out var issues))
        {
            var fragments = new List<string>(issues.Count);
            foreach (var issue in issues)
            {
                var code = ReadString(issue, IssueCodeKey);
                if (string.IsNullOrWhiteSpace(code))
                    continue;

                var argument = ReadValue(issue, IssueArgumentKey);
                var localized = LocalizeCode(
                    localizer,
                    code,
                    argument is null ? [] : [argument]);
                if (!string.IsNullOrWhiteSpace(localized))
                    fragments.Add(localized);
            }

            if (fragments.Count > 0)
                return string.Join(" ", fragments);
        }

        var singleCode = ReadString(entry.Data, DescriptionCodeKey);
        if (!string.IsNullOrWhiteSpace(singleCode))
        {
            var localized = LocalizeCode(
                localizer,
                singleCode,
                ReadArguments(entry.Data, DescriptionArgumentsKey));
            if (localized is not null)
                return localized;
        }

        return localizer.LocalizeServiceMessage(entry.Description)
            ?? entry.Description
            ?? string.Empty;
    }

    private static string? LocalizeCode(
        IStringLocalizer<SharedResource> localizer,
        string code,
        object[] arguments)
    {
        var argument = arguments.Length > 0 ? arguments[0] : null;

        switch (code)
        {
            // These codes describe a condition that may carry a more specific
            // diagnostic (worker module/token reason). When present, that
            // detail replaces the generic sentence.
            case TokenPinAttention:
            case TokenModuleUnavailable:
            case TrustBundleUnavailable:
                if (ToText(argument) is { Length: > 0 } detail)
                    return LocalizeDetail(localizer, detail);
                return NullIfMissing(localizer[code]);

            case TokenWorkerUnavailable:
            {
                var baseText = NullIfMissing(localizer[code]);
                if (baseText is null)
                    return null;

                return ToText(argument) is { Length: > 0 } workerDetail
                    ? $"{baseText} {LocalizeDetail(localizer, workerDetail)}"
                    : baseText;
            }

            case TokenLockedInstances:
            case TrustBundleAvailable:
            {
                if (arguments.Length == 0)
                    return NullIfMissing(localizer[code]);

                var singularSuffix = ToText(argument) == "1" ? "One" : string.Empty;
                var countTemplate = localizer[code + singularSuffix, arguments];
                return countTemplate.ResourceNotFound ? null : countTemplate.Value;
            }

            case TokenTsaUnreachableDetail:
            {
                if (ToText(argument) is not { Length: > 0 } tsaDetail)
                    return NullIfMissing(localizer[TokenTsaUnreachable]);

                var template = localizer[code, LocalizeDetail(localizer, tsaDetail)];
                return template.ResourceNotFound ? null : template.Value;
            }

            default:
            {
                if (arguments.Length == 0)
                    return NullIfMissing(localizer[code]);

                var formatted = arguments
                    .Select(item => item is string text
                        ? LocalizeDetail(localizer, text)
                        : item)
                    .ToArray();
                var template = localizer[code, formatted];
                return template.ResourceNotFound ? null : template.Value;
            }
        }
    }

    private static string LocalizeDetail(
        IStringLocalizer<SharedResource> localizer,
        string detail) =>
        localizer.LocalizeServiceMessage(detail) ?? detail;

    private static string? NullIfMissing(LocalizedString value) =>
        value.ResourceNotFound ? null : value.Value;

    private static string? ReadString(
        IReadOnlyDictionary<string, object> data,
        string key) =>
        ReadValue(data, key) is { } value ? ToText(value) : null;

    private static object? ReadValue(
        IReadOnlyDictionary<string, object> data,
        string key)
    {
        if (!data.TryGetValue(key, out var value))
            return null;
        return NormalizeJson(value);
    }

    private static object? NormalizeJson(object? value) =>
        value is JsonElement json
            ? json.ValueKind switch
            {
                JsonValueKind.String => json.GetString(),
                JsonValueKind.Number => json.TryGetInt64(out var integer)
                    ? integer
                    : json.GetDouble(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Null or JsonValueKind.Undefined => null,
                _ => json
            }
            : value;

    private static string? ToText(object? value) =>
        NormalizeJson(value) switch
        {
            null => null,
            string text => text,
            IFormattable formattable => formattable.ToString(null, CultureInfo.InvariantCulture),
            var other => other.ToString()
        };

    private static object[] ReadArguments(
        IReadOnlyDictionary<string, object> data,
        string key)
    {
        if (!data.TryGetValue(key, out var value))
            return [];

        return value switch
        {
            null => [],
            string text => [text],
            JsonElement json when json.ValueKind == JsonValueKind.Array =>
                json.EnumerateArray()
                    .Select(item => NormalizeJson(item) ?? string.Empty)
                    .ToArray(),
            JsonElement json => [NormalizeJson(json) ?? string.Empty],
            IEnumerable items => items.Cast<object?>()
                .Select(item => NormalizeJson(item) ?? string.Empty)
                .ToArray(),
            _ => [NormalizeJson(value) ?? string.Empty]
        };
    }

    private static bool TryGetDescriptionIssues(
        IReadOnlyDictionary<string, object> data,
        out List<IReadOnlyDictionary<string, object>> issues)
    {
        issues = [];
        if (!data.TryGetValue(DescriptionIssuesKey, out var value) || value is null)
            return false;

        IEnumerable<object?> items = value switch
        {
            JsonElement json when json.ValueKind == JsonValueKind.Array =>
                json.EnumerateArray().Cast<object?>(),
            IEnumerable enumerable => enumerable.Cast<object?>(),
            _ => []
        };

        foreach (var item in items)
        {
            var issue = ReadDictionary(item);
            if (issue is not null)
                issues.Add(issue);
        }

        return issues.Count > 0;
    }

    private static IReadOnlyDictionary<string, object>? ReadDictionary(object? value)
    {
        if (value is IReadOnlyDictionary<string, object> readOnly)
            return readOnly;
        if (value is IDictionary<string, object> dictionary)
            return new Dictionary<string, object>(dictionary);
        if (value is not JsonElement json || json.ValueKind != JsonValueKind.Object)
            return null;

        var result = new Dictionary<string, object>();
        foreach (var property in json.EnumerateObject())
            result[property.Name] = property.Value;
        return result;
    }
}
