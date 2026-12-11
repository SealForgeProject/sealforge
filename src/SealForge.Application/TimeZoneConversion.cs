namespace SealForge.Application;

public static class TimeZoneConversion
{
    private static readonly IReadOnlyList<TimeZoneInfo> AvailableZones =
        Array.AsReadOnly(TimeZoneInfo.GetSystemTimeZones()
            .Append(TimeZoneInfo.Utc)
            .DistinctBy(zone => zone.Id, StringComparer.Ordinal)
            .OrderBy(zone => zone.Id, StringComparer.Ordinal)
            .ToArray());

    private static readonly IReadOnlyDictionary<string, TimeZoneInfo> ZonesById =
        AvailableZones.ToDictionary(zone => zone.Id, StringComparer.Ordinal);

    public static IReadOnlyList<TimeZoneInfo> GetAvailableZones() => AvailableZones;

    public static bool TryFind(string? id, out TimeZoneInfo timeZone)
    {
        if (id is not null && ZonesById.TryGetValue(id.Trim(), out var found))
        {
            timeZone = found;
            return true;
        }

        timeZone = TimeZoneInfo.Utc;
        return false;
    }

    public static string NormalizeId(string id)
    {
        ArgumentNullException.ThrowIfNull(id);
        var normalized = id.Trim();
        if (!TryFind(normalized, out var timeZone))
        {
            throw new ArgumentException(
                "The display time zone must be an available IANA time zone.",
                nameof(id));
        }

        return timeZone.Id;
    }

    public static bool TryConvertLocalToUtc(
        DateTime localTime,
        TimeZoneInfo timeZone,
        out DateTimeOffset utc)
    {
        ArgumentNullException.ThrowIfNull(timeZone);
        localTime = DateTime.SpecifyKind(localTime, DateTimeKind.Unspecified);
        utc = default;

        if (timeZone.IsInvalidTime(localTime))
            return false;

        var offset = timeZone.GetUtcOffset(localTime);
        if (timeZone.IsAmbiguousTime(localTime))
        {
            var offsets = timeZone.GetAmbiguousTimeOffsets(localTime);
            TimeSpan? standardOffset = offsets
                .Where(candidate => !timeZone.IsDaylightSavingTime(new DateTimeOffset(localTime, candidate)))
                .Select(candidate => (TimeSpan?)candidate)
                .FirstOrDefault();
            var baseOffset = offsets
                .Where(candidate => candidate == timeZone.BaseUtcOffset)
                .Select(candidate => (TimeSpan?)candidate)
                .FirstOrDefault();
            offset = standardOffset ?? baseOffset ?? offsets.OrderByDescending(candidate => candidate).First();
        }

        utc = new DateTimeOffset(localTime, offset).ToUniversalTime();
        return true;
    }

    public static DateTimeOffset ConvertLocalToUtc(DateTime localTime, TimeZoneInfo timeZone)
        => TryConvertLocalToUtc(localTime, timeZone, out var utc)
            ? utc
            : throw new ArgumentException(
                $"Local time '{localTime:O}' does not exist in time zone '{timeZone.Id}'.",
                nameof(localTime));

    public static DateTimeOffset GetStartOfLocalDateUtc(DateOnly date, TimeZoneInfo timeZone)
    {
        ArgumentNullException.ThrowIfNull(timeZone);
        var localStart = DateTime.SpecifyKind(
            date.ToDateTime(TimeOnly.MinValue),
            DateTimeKind.Unspecified);

        if (timeZone.IsInvalidTime(localStart))
        {
            const long searchStepTicks = TimeSpan.TicksPerMinute;
            var lowerTicks = localStart.Ticks;
            var upperTicks = lowerTicks;
            do
            {
                lowerTicks = upperTicks;
                upperTicks = Math.Min(upperTicks + searchStepTicks, DateTime.MaxValue.Ticks);
            }
            while (timeZone.IsInvalidTime(new DateTime(upperTicks, DateTimeKind.Unspecified)) &&
                   upperTicks < DateTime.MaxValue.Ticks);

            if (timeZone.IsInvalidTime(new DateTime(upperTicks, DateTimeKind.Unspecified)))
                throw new ArgumentOutOfRangeException(nameof(date), date, "No valid local time remains.");

            while (upperTicks - lowerTicks > 1)
            {
                var middleTicks = lowerTicks + (upperTicks - lowerTicks) / 2;
                var candidate = new DateTime(middleTicks, DateTimeKind.Unspecified);
                if (timeZone.IsInvalidTime(candidate))
                    lowerTicks = middleTicks;
                else
                    upperTicks = middleTicks;
            }

            localStart = new DateTime(upperTicks, DateTimeKind.Unspecified);
        }

        if (timeZone.IsAmbiguousTime(localStart))
        {
            var firstOffset = timeZone.GetAmbiguousTimeOffsets(localStart).Max();
            return new DateTimeOffset(localStart, firstOffset).ToUniversalTime();
        }

        return ConvertLocalToUtc(localStart, timeZone);
    }
}
