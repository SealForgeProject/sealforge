namespace SealForge.Domain.Entities;

/// <summary>
/// One row in the unified rate-limit state table. Block entries hold a
/// principal's active block (FailureCount + BlockedUntil); API-client traffic
/// entries hold one accepted request timestamp (RecordedAt + ApiClientId).
/// The two shapes are mutually exclusive and enforced by a check constraint.
/// </summary>
public class RateLimitEntry
{
    public const string ApiClientTrafficKind = "ApiClientTraffic";

    public Guid Id { get; private set; }
    public string Kind { get; private set; } = null!;
    public string KeyNormalized { get; private set; } = null!;
    public string Key { get; private set; } = null!;
    public int FailureCount { get; private set; }
    public DateTimeOffset? BlockedUntil { get; private set; }
    public DateTimeOffset? RecordedAt { get; private set; }
    public Guid? ApiClientId { get; private set; }

    private RateLimitEntry() { } // EF Core

    public static RateLimitEntry CreateBlock(
        string kind,
        string keyNormalized,
        string key,
        int failureCount,
        DateTimeOffset blockedUntil)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyNormalized);
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        if (string.Equals(kind, ApiClientTrafficKind, StringComparison.Ordinal))
            throw new ArgumentException("Block entries cannot use the API-client traffic kind.", nameof(kind));

        return new RateLimitEntry
        {
            Id = Guid.NewGuid(),
            Kind = kind,
            KeyNormalized = keyNormalized,
            Key = key,
            FailureCount = failureCount,
            BlockedUntil = blockedUntil
        };
    }

    public static RateLimitEntry CreateApiClientRequest(Guid apiClientId, DateTimeOffset recordedAt)
    {
        if (apiClientId == Guid.Empty)
            throw new ArgumentException("API client id is required.", nameof(apiClientId));

        return new RateLimitEntry
        {
            Id = Guid.NewGuid(),
            Kind = ApiClientTrafficKind,
            KeyNormalized = NormalizeApiClientId(apiClientId),
            Key = apiClientId.ToString(),
            FailureCount = 0,
            RecordedAt = recordedAt,
            ApiClientId = apiClientId
        };
    }

    public static string NormalizeApiClientId(Guid apiClientId) =>
        apiClientId.ToString("D").ToUpperInvariant();
}
