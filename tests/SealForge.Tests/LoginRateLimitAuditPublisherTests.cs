using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Services;

namespace SealForge.Tests;

public sealed class LoginRateLimitAuditPublisherTests
{
    [Fact]
    public async Task PublishAsync_RecordsAllEventFields()
    {
        var auditService = new RecordingAuditService();
        var publisher = new LoginRateLimitAuditPublisher(auditService);
        var timestamp = new DateTimeOffset(2026, 7, 23, 12, 34, 56, TimeSpan.Zero);
        var auditEvent = new LoginRateLimitTriggered(
            "203.0.113.70",
            "alice",
            TimeSpan.FromMinutes(5),
            timestamp)
        {
            BlockType = "Ip"
        };

        await publisher.PublishAsync(auditEvent);

        var record = Assert.Single(auditService.AuditRecords);
        Assert.Equal("InteractiveLogin", record.Category);
        Assert.Equal(AuditEventTypes.LoginRateLimitTriggered, record.EventType);
        Assert.Equal(AuditOutcomes.Blocked, record.Outcome);
        Assert.Equal(AuditActorTypes.Anonymous, record.ActorType);
        Assert.Equal("203.0.113.70", record.SourceIp);
        Assert.NotNull(record.Metadata);
        Assert.Equal("203.0.113.70", record.Metadata!["IP"]);
        Assert.Equal("alice", record.Metadata["Username"]);
        Assert.Equal(TimeSpan.FromMinutes(5), record.Metadata["BlockDuration"]);
        Assert.Equal(300d, record.Metadata["BlockDurationSeconds"]);
        Assert.Equal(timestamp, record.Metadata["Timestamp"]);
        Assert.Equal("Ip", record.Metadata["BlockType"]);
    }

    [Fact]
    public async Task PublishAsync_KnownAccount_AttributesActorToUser()
    {
        var auditService = new RecordingAuditService();
        var publisher = new LoginRateLimitAuditPublisher(auditService);
        var userId = Guid.NewGuid();

        await publisher.PublishAsync(
            new LoginRateLimitTriggered(
                "203.0.113.72",
                "alice",
                TimeSpan.FromMinutes(5),
                DateTimeOffset.UtcNow)
            {
                ActorUserId = userId
            });

        var record = Assert.Single(auditService.AuditRecords);
        Assert.Equal(AuditActorTypes.User, record.ActorType);
        Assert.Equal(userId, record.ActorUserId);
    }

    [Fact]
    public async Task PublishAsync_ForwardsCancellationToken()
    {
        var auditService = new RecordingAuditService();
        var publisher = new LoginRateLimitAuditPublisher(auditService);
        using var cancellation = new CancellationTokenSource();

        await publisher.PublishAsync(
            new LoginRateLimitTriggered(
                "203.0.113.71",
                "bob",
                TimeSpan.FromMinutes(10),
                DateTimeOffset.UtcNow),
            cancellation.Token);

        Assert.Equal(cancellation.Token, auditService.LastCancellationToken);
    }

    [Fact]
    public async Task PublishAsync_NullEvent_Throws()
    {
        var publisher = new LoginRateLimitAuditPublisher(new RecordingAuditService());

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            publisher.PublishAsync((LoginRateLimitTriggered)null!));
    }

    private sealed class RecordingAuditService : IAuditService
    {
        public List<AuditRecord> AuditRecords { get; } = new();
        public CancellationToken LastCancellationToken { get; private set; }

        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
        {
            AuditRecords.Add(record);
            LastCancellationToken = cancellationToken;
            return Task.CompletedTask;
        }

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }
}
