using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Security;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Services;

/// <summary>
/// Builds the same sanitized <see cref="AuditEvent"/> row for every audit writer.
/// Shared so atomic transactions can add an audit row to an existing DbContext
/// without duplicating serialization or sanitization rules.
/// </summary>
public static class AuditEventFactory
{
    public static AuditEvent Create(AuditRecord record) => new(
        record.Category,
        record.EventType,
        record.Outcome,
        record.ActorType,
        record.ActorUserId,
        record.ActorApiClientId,
        record.SourceIp,
        record.JobId,
        record.ClientCorrelationId,
        record.RequestId,
        SerializeMetadata(record.Metadata));

    public static AccessEvent Create(AccessRecord record) => new(
        record.EventType,
        record.Outcome,
        record.ActorType,
        record.ActorUserId,
        record.ActorApiClientId,
        record.SourceIp,
        record.Endpoint,
        record.HttpMethod,
        record.HttpStatus,
        record.JobId,
        record.ClientCorrelationId,
        record.RequestId,
        SerializeMetadata(record.Metadata));

    private static string SerializeMetadata(IReadOnlyDictionary<string, object?>? metadata)
    {
        if (metadata is null || metadata.Count == 0)
            return string.Empty;

        var mutable = metadata.ToDictionary(kvp => kvp.Key, kvp => kvp.Value);
        var sanitizedFields = AuditEvent.SanitizeFields(mutable);
        var json = JsonSerializer.Serialize(sanitizedFields, new JsonSerializerOptions
        {
            WriteIndented = false
        });
        return SensitiveDataSanitizer.Sanitize(json);
    }
}
