using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// Durable sliding-window rate limiter and admin store for API clients.
/// Accepted request timestamps live in the unified rate_limit_entries table
/// beside active login/reset blocks, so the window survives Web restarts and
/// is shared by every Web instance using the same database. Each client's
/// read/prune/insert sequence is serialized with a transaction-scoped advisory
/// lock.
/// </summary>
public sealed class PostgresApiClientRateLimiter : IApiClientRateLimiter, IApiClientRateLimitAdministration
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TimeProvider _timeProvider;
    private readonly IRuntimeConfigurationService? _runtimeConfiguration;

    public PostgresApiClientRateLimiter(
        IServiceScopeFactory scopeFactory,
        TimeProvider timeProvider,
        IRuntimeConfigurationService? runtimeConfiguration = null)
    {
        _scopeFactory = scopeFactory;
        _timeProvider = timeProvider;
        _runtimeConfiguration = runtimeConfiguration;
    }

    public async ValueTask<ApiClientRateLimitDecision> AcquireAsync(
        Guid clientId,
        int maxRequests,
        TimeSpan window,
        CancellationToken cancellationToken = default)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        if (!db.Database.IsNpgsql())
            throw new InvalidOperationException("API client rate limiting requires PostgreSQL.");

        if (maxRequests <= 0)
            return new ApiClientRateLimitDecision(
                false,
                window > TimeSpan.Zero ? window : TimeSpan.FromSeconds(1));

        var now = _timeProvider.GetUtcNow();
        var cutoff = now - (window > TimeSpan.Zero ? window : TimeSpan.Zero);

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await AcquireClientLockAsync(db, clientId, cancellationToken);

        // Re-read the clock after serialization so a guarded wait cannot skew
        // this client's window or Retry-After calculation.
        now = _timeProvider.GetUtcNow();
        cutoff = now - (window > TimeSpan.Zero ? window : TimeSpan.Zero);

        // Timestamps outside every window are unreachable; prune them globally
        // so clients that stop calling do not leave rows behind.
        await db.RateLimitEntries
            .Where(entry => entry.ApiClientId != null &&
                            entry.RecordedAt != null &&
                            entry.RecordedAt <= cutoff)
            .ExecuteDeleteAsync(cancellationToken);

        var acceptedCount = await db.RateLimitEntries
            .CountAsync(entry => entry.ApiClientId == clientId, cancellationToken);
        if (acceptedCount >= maxRequests)
        {
            var blockingTimestamp = await db.RateLimitEntries
                .Where(entry => entry.ApiClientId == clientId)
                .OrderBy(entry => entry.RecordedAt)
                .Skip(acceptedCount - maxRequests)
                .Select(entry => entry.RecordedAt)
                .FirstAsync(cancellationToken);

            await transaction.CommitAsync(cancellationToken);

            var retryAfter = (blockingTimestamp ?? now) + window - now;
            if (retryAfter < TimeSpan.Zero)
                retryAfter = TimeSpan.Zero;
            return new ApiClientRateLimitDecision(false, retryAfter);
        }

        db.RateLimitEntries.Add(RateLimitEntry.CreateApiClientRequest(clientId, now));
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return ApiClientRateLimitDecision.Allowed;
    }

    public async Task<IReadOnlyList<BlockedApiClientRateLimit>> GetBlockedEntriesAsync(
        CancellationToken cancellationToken = default)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var now = _timeProvider.GetUtcNow();
        var window = TimeSpan.FromSeconds(RuntimeConfigurationDefaults.ApiRateLimitWindowSeconds);
        var cutoff = now - window;

        var windowEntries = await db.RateLimitEntries
            .AsNoTracking()
            .Where(entry => entry.ApiClientId != null &&
                            entry.RecordedAt != null &&
                            entry.RecordedAt > cutoff)
            .Select(entry => new { entry.ApiClientId, entry.RecordedAt })
            .ToListAsync(cancellationToken);
        if (windowEntries.Count == 0)
            return Array.Empty<BlockedApiClientRateLimit>();

        var timestampsByClient = windowEntries
            .GroupBy(entry => entry.ApiClientId!.Value)
            .ToDictionary(
                group => group.Key,
                group => group.Select(entry => entry.RecordedAt!.Value).OrderBy(timestamp => timestamp).ToList());
        var clientIds = timestampsByClient.Keys.ToList();
        var clients = await db.ApiClients
            .AsNoTracking()
            .Where(client => clientIds.Contains(client.Id) && client.DeletedAt == null)
            .Select(client => new { client.Id, client.Name, client.RequestsPerMinuteOverride })
            .ToListAsync(cancellationToken);

        var defaultLimit = _runtimeConfiguration?.Current.ApiRateLimitRequestsPerMinute
            ?? RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteDefault;
        var blocked = new List<BlockedApiClientRateLimit>();
        foreach (var client in clients)
        {
            var timestamps = timestampsByClient[client.Id];
            var effectiveLimit = client.RequestsPerMinuteOverride ?? defaultLimit;
            if (effectiveLimit <= 0 || timestamps.Count < effectiveLimit)
                continue;

            var blockingIndex = Math.Clamp(timestamps.Count - effectiveLimit, 0, timestamps.Count - 1);
            var blockedUntil = timestamps[blockingIndex] + window;
            if (blockedUntil <= now)
                continue;

            blocked.Add(new BlockedApiClientRateLimit(
                client.Id,
                client.Name,
                timestamps.Count,
                effectiveLimit,
                blockedUntil));
        }

        return blocked.OrderByDescending(entry => entry.BlockedUntil).ToList();
    }

    public async Task UnlockAsync(
        Guid apiClientId,
        AuditRecord auditRecord,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(auditRecord);
        if (apiClientId == Guid.Empty)
            throw new ArgumentException("API client id is required.", nameof(apiClientId));

        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        if (db.Database.IsNpgsql())
        {
            // Serialize with AcquireAsync so an in-flight request cannot add a
            // fresh entry after the unlock delete commits.
            await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
            await AcquireClientLockAsync(db, apiClientId, cancellationToken);
            await db.RateLimitEntries
                .Where(entry => entry.ApiClientId == apiClientId)
                .ExecuteDeleteAsync(cancellationToken);
            db.AuditEvents.Add(AuditEventFactory.Create(auditRecord));
            await db.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        else
        {
            var entries = await db.RateLimitEntries
                .Where(entry => entry.ApiClientId == apiClientId)
                .ToListAsync(cancellationToken);
            db.RateLimitEntries.RemoveRange(entries);
            db.AuditEvents.Add(AuditEventFactory.Create(auditRecord));
            await db.SaveChangesAsync(cancellationToken);
        }
    }

    private static Task AcquireClientLockAsync(
        SealForgeDbContext db,
        Guid apiClientId,
        CancellationToken cancellationToken)
    {
        var lockKey = $"api-rate:{apiClientId:N}";
        return db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT pg_advisory_xact_lock(hashtextextended({lockKey}, 0))", cancellationToken);
    }
}
