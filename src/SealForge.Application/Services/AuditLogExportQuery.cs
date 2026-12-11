using System.Globalization;
using SealForge.Domain.Entities;

namespace SealForge.Application.Services;

/// <summary>
/// Validated filtering and pagination contract for an audit log export request.
/// Date-only bounds use the configured display time zone and the end date is inclusive.
/// </summary>
public sealed record AuditLogExportQuery(
    string Format,
    DateTimeOffset? StartDateUtc,
    DateTimeOffset? EndDateExclusiveUtc,
    string? EventType,
    string? Outcome,
    string? Actor,
    int Limit,
    int Offset)
{
    public static bool TryParse(
        string? format,
        string? startDate,
        string? endDate,
        string? eventType,
        string? outcome,
        string? actor,
        string? limit,
        string? offset,
        TimeZoneInfo timeZone,
        out AuditLogExportQuery? query,
        out string? error)
    {
        ArgumentNullException.ThrowIfNull(timeZone);
        query = null;
        error = null;

        var normalizedFormat = format?.Trim().ToLowerInvariant();
        if (normalizedFormat is not ("csv" or "json"))
        {
            error = "format must be csv or json.";
            return false;
        }

        if (!TryParseDate(startDate, "startDate", out var parsedStartDate, out error) ||
            !TryParseDate(endDate, "endDate", out var parsedEndDate, out error))
        {
            return false;
        }

        if (parsedStartDate.HasValue && parsedEndDate.HasValue &&
            parsedStartDate.Value > parsedEndDate.Value)
        {
            error = "startDate cannot be later than endDate.";
            return false;
        }

        var normalizedOutcome = NormalizeOptional(outcome);
        if (normalizedOutcome is not null)
        {
            if (string.Equals(normalizedOutcome, "Success", StringComparison.OrdinalIgnoreCase))
                normalizedOutcome = "Success";
            else if (string.Equals(normalizedOutcome, "Failure", StringComparison.OrdinalIgnoreCase))
                normalizedOutcome = "Failure";
            else
            {
                error = "outcome must be Success or Failure.";
                return false;
            }
        }

        if (!TryParseLimit(limit, out var parsedLimit))
        {
            error = $"limit must be between 1 and {AuditLogExportFormatter.MaxExportRecords}.";
            return false;
        }

        if (!TryParseOffset(offset, out var parsedOffset))
        {
            error = "offset must be zero or greater.";
            return false;
        }

        DateTimeOffset? startDateUtc;
        DateTimeOffset? endDateExclusiveUtc;
        try
        {
            startDateUtc = parsedStartDate.HasValue
                ? TimeZoneConversion.GetStartOfLocalDateUtc(parsedStartDate.Value, timeZone)
                : null;
            endDateExclusiveUtc = parsedEndDate.HasValue
                ? TimeZoneConversion.GetStartOfLocalDateUtc(parsedEndDate.Value.AddDays(1), timeZone)
                : null;
        }
        catch (ArgumentException)
        {
            error = $"A selected date starts at a nonexistent local time in time zone '{timeZone.Id}'.";
            return false;
        }

        query = new AuditLogExportQuery(
            normalizedFormat,
            startDateUtc,
            endDateExclusiveUtc,
            NormalizeOptional(eventType),
            normalizedOutcome,
            NormalizeOptional(actor),
            parsedLimit,
            parsedOffset);
        return true;
    }

    public IQueryable<AuditEvent> ApplyTo(
        IQueryable<AuditEvent> source,
        IReadOnlyCollection<Guid>? actorUserIds = null,
        IReadOnlyCollection<Guid>? actorApiClientIds = null)
    {
        ArgumentNullException.ThrowIfNull(source);

        if (StartDateUtc.HasValue)
            source = source.Where(e => e.OccurredAt >= StartDateUtc.Value);
        if (EndDateExclusiveUtc.HasValue)
            source = source.Where(e => e.OccurredAt < EndDateExclusiveUtc.Value);
        if (EventType is not null)
            source = source.Where(e => e.EventType == EventType);
        if (Outcome is not null)
            source = source.Where(e => e.Outcome == Outcome);
        source = AuditActorFilter.Apply(source, Actor, actorUserIds, actorApiClientIds);

        return source
            .OrderByDescending(e => e.OccurredAt)
            .ThenByDescending(e => e.Id)
            .Skip(Offset)
            .Take(Limit);
    }

    private static bool TryParseDate(
        string? value,
        string parameterName,
        out DateOnly? parsed,
        out string? error)
    {
        parsed = null;
        error = null;
        if (string.IsNullOrWhiteSpace(value))
            return true;

        if (!DateOnly.TryParseExact(
                value.Trim(),
                "yyyy-MM-dd",
                CultureInfo.InvariantCulture,
                DateTimeStyles.None,
                out var date))
        {
            error = $"{parameterName} must use yyyy-MM-dd.";
            return false;
        }

        if (parameterName == "endDate" && date == DateOnly.MaxValue)
        {
            error = "endDate is out of range.";
            return false;
        }

        parsed = date;
        return true;
    }

    private static bool TryParseLimit(string? value, out int parsed)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            parsed = AuditLogExportFormatter.MaxExportRecords;
            return true;
        }

        return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed) &&
               parsed is >= 1 and <= AuditLogExportFormatter.MaxExportRecords;
    }

    private static bool TryParseOffset(string? value, out int parsed)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            parsed = 0;
            return true;
        }

        return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out parsed) && parsed >= 0;
    }

    private static string? NormalizeOptional(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

/// <summary>
/// Shared free-text actor filter for the interactive audit list and the export
/// endpoint. Audit events store only an actor id and type, so callers resolve
/// matching <c>User.DisplayName</c> and <c>ApiClient.Name</c> ids first and pass
/// them in; actor type text is matched directly.
/// </summary>
public static class AuditActorFilter
{
    public static IQueryable<AuditEvent> Apply(
        IQueryable<AuditEvent> source,
        string? actor,
        IReadOnlyCollection<Guid>? actorUserIds = null,
        IReadOnlyCollection<Guid>? actorApiClientIds = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (string.IsNullOrWhiteSpace(actor))
            return source;

        var needle = actor.Trim().ToLower();
        var userIds = actorUserIds ?? Array.Empty<Guid>();
        var clientIds = actorApiClientIds ?? Array.Empty<Guid>();
        return source.Where(e =>
            (e.ActorUserId != null && userIds.Contains(e.ActorUserId.Value)) ||
            (e.ActorApiClientId != null && clientIds.Contains(e.ActorApiClientId.Value)) ||
            (e.ActorType != null && e.ActorType.ToLower().Contains(needle)));
    }
}
