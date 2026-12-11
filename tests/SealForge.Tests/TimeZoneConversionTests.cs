using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class TimeZoneConversionTests
{
    [Fact]
    public void ConvertLocalToUtc_UsesConfiguredZoneInsteadOfProcessZone()
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById("Europe/Berlin");

        var utc = TimeZoneConversion.ConvertLocalToUtc(
            new DateTime(2026, 7, 1, 12, 0, 0, DateTimeKind.Unspecified),
            zone);

        Assert.Equal(new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero), utc);
    }

    [Fact]
    public void ConvertLocalToUtc_UsesStandardOffsetForAmbiguousTime()
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById("America/New_York");

        var utc = TimeZoneConversion.ConvertLocalToUtc(
            new DateTime(2026, 11, 1, 1, 30, 0, DateTimeKind.Unspecified),
            zone);

        Assert.Equal(new DateTimeOffset(2026, 11, 1, 6, 30, 0, TimeSpan.Zero), utc);
    }

    [Fact]
    public void TryConvertLocalToUtc_RejectsNonexistentDaylightSavingTime()
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById("America/New_York");

        var converted = TimeZoneConversion.TryConvertLocalToUtc(
            new DateTime(2026, 3, 8, 2, 30, 0, DateTimeKind.Unspecified),
            zone,
            out var utc);

        Assert.False(converted);
        Assert.Equal(default, utc);
    }

    [Theory]
    [InlineData(2025, 11, 2, 4)]
    [InlineData(2025, 3, 9, 5)]
    public void GetStartOfLocalDateUtc_UsesFirstInstantAcrossMidnightDstTransitions(
        int year,
        int month,
        int day,
        int expectedUtcHour)
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById("America/Havana");

        var utc = TimeZoneConversion.GetStartOfLocalDateUtc(new DateOnly(year, month, day), zone);

        Assert.Equal(
            new DateTimeOffset(year, month, day, expectedUtcHour, 0, 0, TimeSpan.Zero),
            utc);
    }

    [Fact]
    public void NormalizeId_RejectsUnknownZones()
    {
        Assert.Equal("Europe/Istanbul", TimeZoneConversion.NormalizeId(" Europe/Istanbul "));
        Assert.Throws<ArgumentException>(() => TimeZoneConversion.NormalizeId("Not/A-Time-Zone"));
    }

    [Fact]
    public void DisplayFormatter_UsesRuntimeConfiguredZone()
    {
        var runtime = new RuntimeConfigurationStub("Europe/Berlin");
        var formatter = new DisplayTimeZoneFormatter(runtime);

        Assert.Equal(
            "2026-07-01 12:00 +02:00",
            formatter.Format(
                new DateTimeOffset(2026, 7, 1, 10, 0, 0, TimeSpan.Zero),
                "yyyy-MM-dd HH:mm zzz"));
    }

    private sealed class RuntimeConfigurationStub(string displayTimeZone) : IRuntimeConfigurationService
    {
        public RuntimeConfigurationSnapshot Current { get; } =
            RuntimeConfigurationDefaults.DefaultSnapshot with { DisplayTimeZone = displayTimeZone };

        public Task<RuntimeConfigurationSnapshot> RefreshAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(Current);

        public Task<RuntimeConfigurationChange> SetValueAsync(
            string key,
            string value,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }
}
