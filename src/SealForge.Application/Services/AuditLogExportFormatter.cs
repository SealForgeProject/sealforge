using System.Globalization;
using System.Text;
using System.Text.Json;
using SealForge.Domain.Entities;
using SealForge.Domain.Security;

namespace SealForge.Application.Services;

/// <summary>
/// Produces bounded, audit-sanitized CSV/JSON exports for admin audit downloads.
/// Source IPs are deliberately excluded from the export even though they remain
/// available to authorized administrators in the database-backed audit view.
/// </summary>
public static class AuditLogExportFormatter
{
    public const int MaxExportRecords = 10_000;

    private const string TimestampFormat = "yyyy-MM-dd'T'HH:mm:ss.fffffffzzz";

    public static IReadOnlyList<AuditLogExportRow> CreateRows(
        IEnumerable<AuditEvent> events,
        int maxRecords = MaxExportRecords,
        TimeZoneInfo? displayTimeZone = null)
    {
        ArgumentNullException.ThrowIfNull(events);

        if (maxRecords < 1)
            throw new ArgumentOutOfRangeException(nameof(maxRecords), "Export limit must be at least one record.");

        var boundedLimit = Math.Min(maxRecords, MaxExportRecords);
        displayTimeZone ??= TimeZoneInfo.Utc;
        return events
            .Take(boundedLimit)
            .Select(auditEvent => ToRow(auditEvent, displayTimeZone))
            .ToList();
    }

    public static string ToJson(
        IEnumerable<AuditEvent> events,
        int maxRecords = MaxExportRecords,
        TimeZoneInfo? displayTimeZone = null)
    {
        var rows = CreateRows(events, maxRecords, displayTimeZone);
        return JsonSerializer.Serialize(rows, new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });
    }

    public static string ToCsv(
        IEnumerable<AuditEvent> events,
        int maxRecords = MaxExportRecords,
        TimeZoneInfo? displayTimeZone = null)
    {
        var rows = CreateRows(events, maxRecords, displayTimeZone);
        var builder = new StringBuilder();
        builder.AppendLine("Id,OccurredAt,Category,EventType,Outcome,ActorType,ActorUserId,ActorApiClientId,JobId,ClientCorrelationId,RequestId,SanitizedData");

        foreach (var row in rows)
        {
            builder.AppendLine(string.Join(',',
                CsvEscape(row.Id.ToString()),
                CsvEscape(row.OccurredAt),
                CsvEscape(row.Category),
                CsvEscape(row.EventType),
                CsvEscape(row.Outcome),
                CsvEscape(row.ActorType),
                CsvEscape(row.ActorUserId?.ToString()),
                CsvEscape(row.ActorApiClientId?.ToString()),
                CsvEscape(row.JobId?.ToString()),
                CsvEscape(row.ClientCorrelationId),
                CsvEscape(row.RequestId),
                CsvEscape(row.SanitizedData)));
        }

        return builder.ToString();
    }

    private static AuditLogExportRow ToRow(AuditEvent auditEvent, TimeZoneInfo displayTimeZone)
    {
        return new AuditLogExportRow(
            auditEvent.Id,
            TimeZoneInfo.ConvertTime(auditEvent.OccurredAt, displayTimeZone)
                .ToString(TimestampFormat, CultureInfo.InvariantCulture),
            Sanitize(auditEvent.Category),
            Sanitize(auditEvent.EventType),
            Sanitize(auditEvent.Outcome),
            Sanitize(auditEvent.ActorType),
            auditEvent.ActorUserId,
            auditEvent.ActorApiClientId,
            auditEvent.JobId,
            Sanitize(auditEvent.ClientCorrelationId),
            Sanitize(auditEvent.RequestId),
            SensitiveDataSanitizer.Sanitize(auditEvent.SanitizedData));
    }

    private static string? Sanitize(string? value) =>
        value is null ? null : SensitiveDataSanitizer.Sanitize(value);

    private static string CsvEscape(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return string.Empty;

        // Neutralize spreadsheet formulas before CSV quoting. Excel/LibreOffice
        // evaluate a cell beginning with =, +, -, @, TAB or CR as a formula even
        // when the value is quoted.
        var first = value[0];
        if (first < 0x20 || first == 0x7F || first is '=' or '+' or '-' or '@')
            value = "'" + value;

        if (value.IndexOfAny([',', '"', '\r', '\n']) < 0)
            return value;

        return $"\"{value.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";
    }
}

/// <summary>
/// Export schema. SourceIp is intentionally absent so an export cannot disclose
/// client IP addresses. SanitizedData is re-sanitized at serialization time to
/// protect exports of legacy rows created before the current sanitizer existed.
/// </summary>
public sealed record AuditLogExportRow(
    Guid Id,
    string OccurredAt,
    string? Category,
    string? EventType,
    string? Outcome,
    string? ActorType,
    Guid? ActorUserId,
    Guid? ActorApiClientId,
    Guid? JobId,
    string? ClientCorrelationId,
    string? RequestId,
    string SanitizedData);
