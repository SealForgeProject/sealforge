using System.Reflection;
using SealForge.Application.Services;
using SealForge.Domain.Entities;

namespace SealForge.Tests;

public class AuditLogExportQueryTests
{
    [Fact]
    public void TryParse_UsesUtcInclusiveDateRangeAndDefaultPagination()
    {
        var parsed = AuditLogExportQuery.TryParse(
            format: "CSV",
            startDate: "2026-07-01",
            endDate: "2026-07-03",
            eventType: "InteractiveLoginFailure",
            outcome: "failure",
            actor: null,
            limit: null,
            offset: null,
            timeZone: TimeZoneInfo.Utc,
            out var query,
            out var error);

        Assert.True(parsed, error);
        Assert.NotNull(query);
        Assert.Equal("csv", query.Format);
        Assert.Equal(new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero), query.StartDateUtc);
        Assert.Equal(new DateTimeOffset(2026, 7, 4, 0, 0, 0, TimeSpan.Zero), query.EndDateExclusiveUtc);
        Assert.Equal("InteractiveLoginFailure", query.EventType);
        Assert.Equal("Failure", query.Outcome);
        Assert.Equal(AuditLogExportFormatter.MaxExportRecords, query.Limit);
        Assert.Equal(0, query.Offset);
    }

    [Fact]
    public void TryParse_RejectsInvalidDateRange()
    {
        var parsed = AuditLogExportQuery.TryParse(
            format: "json",
            startDate: "2026-07-04",
            endDate: "2026-07-03",
            eventType: null,
            outcome: null,
            actor: null,
            limit: null,
            offset: null,
            timeZone: TimeZoneInfo.Utc,
            out var query,
            out var error);

        Assert.False(parsed);
        Assert.Null(query);
        Assert.Equal("startDate cannot be later than endDate.", error);
    }

    [Theory]
    [InlineData("0", null, "limit must be between 1 and 10000.")]
    [InlineData("10001", null, "limit must be between 1 and 10000.")]
    [InlineData("100", "-1", "offset must be zero or greater.")]
    public void TryParse_RejectsInvalidPagination(string? limit, string? offset, string expectedError)
    {
        var parsed = AuditLogExportQuery.TryParse(
            format: "json",
            startDate: null,
            endDate: null,
            eventType: null,
            outcome: null,
            actor: null,
            limit: limit,
            offset: offset,
            timeZone: TimeZoneInfo.Utc,
            out var query,
            out var error);

        Assert.False(parsed);
        Assert.Null(query);
        Assert.Equal(expectedError, error);
    }

    [Fact]
    public void TryParse_ConvertsInclusiveLocalDatesToUtcBoundaries()
    {
        var parsed = AuditLogExportQuery.TryParse(
            format: "csv",
            startDate: "2026-07-01",
            endDate: "2026-07-03",
            eventType: null,
            outcome: null,
            actor: null,
            limit: null,
            offset: null,
            timeZone: TimeZoneInfo.FindSystemTimeZoneById("Europe/Berlin"),
            out var query,
            out var error);

        Assert.True(parsed, error);
        Assert.Equal(new DateTimeOffset(2026, 6, 30, 22, 0, 0, TimeSpan.Zero), query!.StartDateUtc);
        Assert.Equal(new DateTimeOffset(2026, 7, 3, 22, 0, 0, TimeSpan.Zero), query.EndDateExclusiveUtc);
    }

    [Fact]
    public void ApplyTo_FiltersByUtcDateEventTypeAndOutcome()
    {
        var includedFirst = CreateEvent(
            "InteractiveLoginFailure",
            "Failure",
            new DateTimeOffset(2026, 7, 2, 9, 0, 0, TimeSpan.Zero));
        var includedSecond = CreateEvent(
            "InteractiveLoginFailure",
            "Failure",
            new DateTimeOffset(2026, 7, 3, 23, 59, 59, TimeSpan.Zero));
        var events = new[]
        {
            CreateEvent("InteractiveLoginFailure", "Failure", new DateTimeOffset(2026, 7, 1, 23, 59, 59, TimeSpan.Zero)),
            includedFirst,
            includedSecond,
            CreateEvent("InteractiveLoginSuccess", "Failure", new DateTimeOffset(2026, 7, 3, 10, 0, 0, TimeSpan.Zero)),
            CreateEvent("InteractiveLoginFailure", "Success", new DateTimeOffset(2026, 7, 3, 11, 0, 0, TimeSpan.Zero)),
            CreateEvent("InteractiveLoginFailure", "Failure", new DateTimeOffset(2026, 7, 4, 0, 0, 0, TimeSpan.Zero))
        };
        var query = Parse(
            startDate: "2026-07-02",
            endDate: "2026-07-03",
            eventType: "InteractiveLoginFailure",
            outcome: "Failure");

        var result = query.ApplyTo(events.AsQueryable()).ToList();

        Assert.Equal(new[] { includedSecond.Id, includedFirst.Id }, result.Select(e => e.Id));
    }

    [Fact]
    public void TryParse_NormalizesActorSearch()
    {
        var parsed = AuditLogExportQuery.TryParse(
            format: "json",
            startDate: null,
            endDate: null,
            eventType: null,
            outcome: null,
            actor: "  Alice  ",
            limit: null,
            offset: null,
            timeZone: TimeZoneInfo.Utc,
            out var query,
            out var error);

        Assert.True(parsed, error);
        Assert.Equal("Alice", Assert.IsType<AuditLogExportQuery>(query).Actor);
    }

    [Fact]
    public void ApplyTo_FiltersByActorTypeAndResolvedActorIds()
    {
        var aliceId = Guid.NewGuid();
        var clientId = Guid.NewGuid();
        var aliceEvent = CreateEvent(
            "UserAction",
            "Success",
            new DateTimeOffset(2026, 7, 2, 9, 0, 0, TimeSpan.Zero),
            actorType: "AdminUser",
            actorUserId: aliceId);
        var clientEvent = CreateEvent(
            "ClientAction",
            "Success",
            new DateTimeOffset(2026, 7, 2, 10, 0, 0, TimeSpan.Zero),
            actorType: "ApiClient",
            actorApiClientId: clientId);
        var systemEvent = CreateEvent(
            "SystemAction",
            "Success",
            new DateTimeOffset(2026, 7, 2, 11, 0, 0, TimeSpan.Zero),
            actorType: "System");
        var events = new[] { aliceEvent, clientEvent, systemEvent }.AsQueryable();

        var byType = Parse(actor: "system");
        Assert.Equal(systemEvent.Id, Assert.Single(byType.ApplyTo(events)).Id);

        var byUserName = Parse(actor: "alice");
        Assert.Equal(
            aliceEvent.Id,
            Assert.Single(byUserName.ApplyTo(events, new[] { aliceId }, Array.Empty<Guid>())).Id);

        var byClientName = Parse(actor: "runner");
        Assert.Equal(
            clientEvent.Id,
            Assert.Single(byClientName.ApplyTo(events, Array.Empty<Guid>(), new[] { clientId })).Id);
    }

    [Fact]
    public void ApplyTo_FiltersActorBeforeOffsetAndLimit()
    {
        var olderMatch = CreateEvent(
            "OlderMatch",
            "Success",
            new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero),
            actorType: "AdminUser");
        var newerNonMatch = CreateEvent(
            "NewerNonMatch",
            "Success",
            new DateTimeOffset(2026, 7, 3, 0, 0, 0, TimeSpan.Zero),
            actorType: "System");
        var query = Parse(actor: "adminuser", limit: "1");

        var result = query.ApplyTo(new[] { newerNonMatch, olderMatch }.AsQueryable()).ToList();

        Assert.Equal(olderMatch.Id, Assert.Single(result).Id);
    }

    [Fact]
    public void ApplyTo_OrdersDeterministicallyAndAppliesOffsetAndLimit()
    {
        var oldest = CreateEvent("One", "Success", new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero));
        var middle = CreateEvent("Two", "Success", new DateTimeOffset(2026, 7, 2, 0, 0, 0, TimeSpan.Zero));
        var newest = CreateEvent("Three", "Success", new DateTimeOffset(2026, 7, 3, 0, 0, 0, TimeSpan.Zero));
        var query = Parse(limit: "1", offset: "1");

        var result = query.ApplyTo(new[] { oldest, newest, middle }.AsQueryable()).ToList();

        Assert.Equal(middle.Id, Assert.Single(result).Id);
    }

    private static AuditLogExportQuery Parse(
        string? startDate = null,
        string? endDate = null,
        string? eventType = null,
        string? outcome = null,
        string? actor = null,
        string? limit = null,
        string? offset = null)
    {
        var parsed = AuditLogExportQuery.TryParse(
            format: "json",
            startDate: startDate,
            endDate: endDate,
            eventType: eventType,
            outcome: outcome,
            actor: actor,
            limit: limit,
            offset: offset,
            timeZone: TimeZoneInfo.Utc,
            out var query,
            out var error);

        Assert.True(parsed, error);
        return Assert.IsType<AuditLogExportQuery>(query);
    }

    private static AuditEvent CreateEvent(
        string eventType,
        string outcome,
        DateTimeOffset occurredAt,
        string actorType = "System",
        Guid? actorUserId = null,
        Guid? actorApiClientId = null)
    {
        var auditEvent = new AuditEvent(
            category: "Authentication",
            eventType: eventType,
            outcome: outcome,
            actorType: actorType,
            actorUserId: actorUserId,
            actorApiClientId: actorApiClientId);

        typeof(AuditEvent)
            .GetProperty(nameof(AuditEvent.OccurredAt), BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(auditEvent, occurredAt);

        return auditEvent;
    }
}
