namespace SealForge.Domain.Entities;

/// <summary>
/// One accepted API request timestamp inside a client's sliding rate-limit
/// window. Only accepted requests are stored; rows leave the table as they
/// expire from the window.
/// </summary>
public class ApiClientRateLimitEntry
{
    public Guid Id { get; private set; }

    public Guid ApiClientId { get; private set; }

    public DateTimeOffset RequestedAt { get; private set; }

    private ApiClientRateLimitEntry() { } // EF Core

    public ApiClientRateLimitEntry(Guid apiClientId, DateTimeOffset requestedAt)
    {
        if (apiClientId == Guid.Empty)
            throw new ArgumentException("API client id is required.", nameof(apiClientId));

        Id = Guid.NewGuid();
        ApiClientId = apiClientId;
        RequestedAt = requestedAt;
    }
}
