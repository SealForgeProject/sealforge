using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// Durable sliding-window rate limiter for API clients. Accepted request
/// timestamps live in PostgreSQL, so the window survives Web restarts and is
/// shared by every Web instance using the same database. Each client's
/// read/prune/insert sequence is serialized with a transaction-scoped advisory
/// lock. Non-PostgreSQL test providers fall back to the in-process limiter.
/// </summary>
public sealed class PostgresApiClientRateLimiter : IApiClientRateLimiter
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TimeProvider _timeProvider;
    private readonly InMemoryApiClientRateLimiter _fallback;

    public PostgresApiClientRateLimiter(
        IServiceScopeFactory scopeFactory,
        TimeProvider timeProvider)
    {
        _scopeFactory = scopeFactory;
        _timeProvider = timeProvider;
        _fallback = new InMemoryApiClientRateLimiter(
            RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteDefault,
            RuntimeConfigurationDefaults.ApiRateLimitWindowSeconds,
            timeProvider);
    }

    public bool IsAllowed(Guid clientId) => _fallback.IsAllowed(clientId);

    public ApiClientRateLimitDecision Acquire(Guid clientId, int maxRequests, TimeSpan window)
        => _fallback.Acquire(clientId, maxRequests, window);

    public void Reset(Guid clientId) => _fallback.Reset(clientId);

    public async ValueTask<ApiClientRateLimitDecision> AcquireAsync(
        Guid clientId,
        int maxRequests,
        TimeSpan window,
        CancellationToken cancellationToken = default)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        if (!db.Database.IsNpgsql())
            return _fallback.Acquire(clientId, maxRequests, window);

        if (maxRequests <= 0)
            return new ApiClientRateLimitDecision(
                false,
                window > TimeSpan.Zero ? window : TimeSpan.FromSeconds(1));

        var now = _timeProvider.GetUtcNow();
        var cutoff = now - (window > TimeSpan.Zero ? window : TimeSpan.Zero);

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        var lockKey = $"api-rate:{clientId:N}";
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT pg_advisory_xact_lock(hashtextextended({lockKey}, 0))", cancellationToken);

        // Re-read the clock after serialization so a guarded wait cannot skew
        // this client's window or Retry-After calculation.
        now = _timeProvider.GetUtcNow();
        cutoff = now - (window > TimeSpan.Zero ? window : TimeSpan.Zero);

        // Timestamps outside every window are unreachable; prune them globally
        // so clients that stop calling do not leave rows behind.
        await db.ApiClientRateLimitEntries
            .Where(entry => entry.RequestedAt <= cutoff)
            .ExecuteDeleteAsync(cancellationToken);

        var acceptedCount = await db.ApiClientRateLimitEntries
            .CountAsync(entry => entry.ApiClientId == clientId, cancellationToken);
        if (acceptedCount >= maxRequests)
        {
            var blockingTimestamp = await db.ApiClientRateLimitEntries
                .Where(entry => entry.ApiClientId == clientId)
                .OrderBy(entry => entry.RequestedAt)
                .Skip(acceptedCount - maxRequests)
                .Select(entry => entry.RequestedAt)
                .FirstAsync(cancellationToken);

            await transaction.CommitAsync(cancellationToken);

            var retryAfter = blockingTimestamp + window - now;
            if (retryAfter < TimeSpan.Zero)
                retryAfter = TimeSpan.Zero;
            return new ApiClientRateLimitDecision(false, retryAfter);
        }

        db.ApiClientRateLimitEntries.Add(new ApiClientRateLimitEntry(clientId, now));
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return ApiClientRateLimitDecision.Allowed;
    }
}
