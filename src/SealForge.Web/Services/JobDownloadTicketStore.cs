using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Caching.Memory;

namespace SealForge.Web.Services;

public sealed class JobDownloadTicketStore
{
    private static readonly TimeSpan TicketLifetime = TimeSpan.FromMinutes(2);
    private readonly IMemoryCache _cache;
    private readonly TimeProvider _timeProvider;
    private readonly object _syncLock = new();

    public JobDownloadTicketStore(IMemoryCache cache, TimeProvider timeProvider)
    {
        _cache = cache;
        _timeProvider = timeProvider;
    }

    public string Issue(Guid ownerId, Guid jobId)
    {
        if (ownerId == Guid.Empty)
            throw new ArgumentException("Owner ID is required.", nameof(ownerId));
        if (jobId == Guid.Empty)
            throw new ArgumentException("Job ID is required.", nameof(jobId));

        var ticket = WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        lock (_syncLock)
        {
            _cache.Set(
                new TicketKey(ownerId, jobId),
                new TicketRecord(ticket, _timeProvider.GetUtcNow() + TicketLifetime),
                new MemoryCacheEntryOptions { AbsoluteExpirationRelativeToNow = TicketLifetime });
        }
        return ticket;
    }

    public bool TryConsume(Guid ownerId, Guid jobId, string? ticket)
    {
        if (ownerId == Guid.Empty ||
            jobId == Guid.Empty ||
            string.IsNullOrWhiteSpace(ticket) ||
            ticket.Length != 43)
        {
            return false;
        }

        var key = new TicketKey(ownerId, jobId);
        lock (_syncLock)
        {
            if (!_cache.TryGetValue<TicketRecord>(key, out var stored) || stored is null)
                return false;

            if (stored.ExpiresAt <= _timeProvider.GetUtcNow())
            {
                _cache.Remove(key);
                return false;
            }

            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(stored.Value),
                    Encoding.UTF8.GetBytes(ticket)))
                return false;

            _cache.Remove(key);
            return true;
        }
    }

    private readonly record struct TicketKey(Guid OwnerId, Guid JobId);

    private sealed record TicketRecord(string Value, DateTimeOffset ExpiresAt);
}
