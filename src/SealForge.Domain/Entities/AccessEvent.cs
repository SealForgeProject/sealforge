using SealForge.Domain.Security;

namespace SealForge.Domain.Entities;

/// <summary>
/// High-volume access telemetry for API authentication and endpoint access.
/// Access events are separate from security audit events so polling/noisy paths
/// can be filtered and retained independently without dropping important records.
/// </summary>
public class AccessEvent
{
    public Guid Id { get; private set; }
    public DateTimeOffset OccurredAt { get; private set; }
    public string EventType { get; private set; } = null!;
    public string Outcome { get; private set; } = null!;
    public string ActorType { get; private set; } = null!;
    public Guid? ActorUserId { get; private set; }
    public Guid? ActorApiClientId { get; private set; }
    public string? SourceIp { get; private set; }
    public string? Endpoint { get; private set; }
    public string? HttpMethod { get; private set; }
    public int? HttpStatus { get; private set; }
    public Guid? JobId { get; private set; }
    public string? ClientCorrelationId { get; private set; }
    public string? RequestId { get; private set; }
    public string SanitizedData { get; private set; } = string.Empty;

    private AccessEvent() { } // EF Core

    public AccessEvent(
        string eventType,
        string outcome,
        string actorType,
        Guid? actorUserId = null,
        Guid? actorApiClientId = null,
        string? sourceIp = null,
        string? endpoint = null,
        string? httpMethod = null,
        int? httpStatus = null,
        Guid? jobId = null,
        string? clientCorrelationId = null,
        string? requestId = null,
        string? data = null)
    {
        Id = Guid.NewGuid();
        OccurredAt = DateTimeOffset.UtcNow;
        EventType = eventType;
        Outcome = outcome;
        ActorType = actorType;
        ActorUserId = actorUserId;
        ActorApiClientId = actorApiClientId;
        SourceIp = SensitiveDataSanitizer.SanitizeNullable(sourceIp);
        Endpoint = SensitiveDataSanitizer.SanitizeNullable(endpoint);
        HttpMethod = SensitiveDataSanitizer.SanitizeNullable(httpMethod);
        HttpStatus = httpStatus;
        JobId = jobId;
        ClientCorrelationId = SensitiveDataSanitizer.SanitizeNullable(clientCorrelationId);
        RequestId = SensitiveDataSanitizer.SanitizeNullable(requestId);
        SanitizedData = SensitiveDataSanitizer.Sanitize(data);
    }
}
