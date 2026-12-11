using Microsoft.Extensions.Diagnostics.HealthChecks;
using SealForge.Infrastructure.Services;

namespace SealForge.Web.HealthChecks;

/// <summary>
/// Reports unhealthy when active rate-limit blocks cannot be read from or
/// written to PostgreSQL. The process fails closed on the affected operation;
/// this check makes the degraded persistence visible to readiness probes.
/// </summary>
public sealed class RateLimitPersistenceHealthCheck : IHealthCheck
{
    private readonly RateLimitPersistenceHealthState _state;

    public RateLimitPersistenceHealthCheck(RateLimitPersistenceHealthState state)
    {
        _state = state;
    }

    public Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        if (_state.IsHealthy)
        {
            return Task.FromResult(HealthCheckResult.Healthy(
                "Active rate-limit blocks are persisted."));
        }

        return Task.FromResult(HealthCheckResult.Unhealthy(
            "Active rate-limit block persistence is failing.",
            data: new Dictionary<string, object>
            {
                ["error"] = _state.LastFailure ?? "unknown"
            }));
    }
}
