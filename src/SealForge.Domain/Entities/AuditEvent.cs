using System.Collections.ObjectModel;
using System.Text.RegularExpressions;
using SealForge.Domain.Security;

namespace SealForge.Domain.Entities;

/// <summary>
/// An immutable audit event record. Audit must not store secrets, PINs, private keys,
/// raw token responses, file contents, sensitive exception details, or full request bodies.
/// Sanitization is applied at construction time and can be re-run via <see cref="Sanitize"/>.
/// </summary>
public partial class AuditEvent
{
    private static readonly Regex ProhibitedFieldPattern = ProhibitedFieldRegex();

    public Guid Id { get; private set; }
    public string Category { get; private set; } = null!;
    public string? EventType { get; private set; }
    public string? Outcome { get; private set; }
    public string? ActorType { get; private set; }
    public Guid? ActorUserId { get; private set; }
    public Guid? ActorApiClientId { get; private set; }
    public string? SourceIp { get; private set; }
    public Guid? JobId { get; private set; }
    public string? ClientCorrelationId { get; private set; }
    public string? RequestId { get; private set; }
    public string SanitizedData { get; private set; } = null!;
    public DateTimeOffset OccurredAt { get; private set; }

    private AuditEvent() { } // EF Core

    public AuditEvent(string category, string initialData)
        : this(category, eventType: category, outcome: null, actorType: null, data: initialData)
    {
    }

    public AuditEvent(
        string category,
        string? eventType = null,
        string? outcome = null,
        string? actorType = null,
        Guid? actorUserId = null,
        Guid? actorApiClientId = null,
        string? sourceIp = null,
        Guid? jobId = null,
        string? clientCorrelationId = null,
        string? requestId = null,
        string? data = null)
    {
        Id = Guid.NewGuid();
        Category = category;
        EventType = eventType;
        Outcome = outcome;
        ActorType = actorType;
        ActorUserId = actorUserId;
        ActorApiClientId = actorApiClientId;
        SourceIp = SensitiveDataSanitizer.SanitizeNullable(sourceIp);
        JobId = jobId;
        ClientCorrelationId = SensitiveDataSanitizer.SanitizeNullable(clientCorrelationId);
        RequestId = SensitiveDataSanitizer.SanitizeNullable(requestId);
        SanitizedData = StripProhibitedContent(data ?? string.Empty);
        OccurredAt = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Sanitizes the stored data by stripping prohibited fields/patterns.
    /// Idempotent — safe to call multiple times.
    /// </summary>
    public void Sanitize()
    {
        SanitizedData = StripProhibitedContent(SanitizedData);
    }

    /// <summary>
    /// Fills the source IP when the writer did not supply one, so every
    /// request-originated audit event carries the client address.
    /// </summary>
    public void AssignSourceIpIfMissing(string? sourceIp)
    {
        if (string.IsNullOrWhiteSpace(SourceIp))
            SourceIp = SensitiveDataSanitizer.SanitizeNullable(sourceIp);
    }

    /// <summary>
    /// Static helper to sanitize a dictionary of fields, removing any that match
    /// prohibited patterns.
    /// </summary>
    public static IReadOnlyDictionary<string, object?> SanitizeFields(IDictionary<string, object?> fields)
    {
        var sanitized = new Dictionary<string, object?>();
        foreach (var kvp in fields)
        {
            if (!ProhibitedFieldPattern.IsMatch(kvp.Key))
            {
                sanitized[kvp.Key] = kvp.Value;
            }
        }
        return new ReadOnlyDictionary<string, object?>(sanitized);
    }

    private static string StripProhibitedContent(string data)
    {
        if (string.IsNullOrWhiteSpace(data))
            return data;

        // Delegate to the shared sanitizer for value-level patterns
        // (password/api keys/recovery/setup/TOTP/bind/token secrets,
        //  pin=xxx, secret=xxx, privateKey=xxx, fileContent=xxx,
        //  requestBody=xxx, --storepass xxx)
        return SensitiveDataSanitizer.Sanitize(data);
    }

    [GeneratedRegex(@"^(password|apiKey|api_key|apikey|recoveryCode|setupCode|totpSecret|bindSecret|plaintextCode|tokenPin|token_pin|pin|secret|privateKey|fileContent|requestBody)$", RegexOptions.IgnoreCase)]
    private static partial Regex ProhibitedFieldRegex();
}
