namespace SealForge.Infrastructure.Services;

/// <summary>
/// Health state for active rate-limit block persistence. A failed read or write
/// leaves this unhealthy until a later cycle succeeds, so readiness never
/// claims durability that the database did not confirm.
/// </summary>
public sealed class RateLimitPersistenceHealthState
{
    private readonly object _sync = new();
    private string? _lastFailure;
    private long _failureVersion;

    public bool IsHealthy
    {
        get
        {
            lock (_sync)
            {
                return _lastFailure is null;
            }
        }
    }

    public string? LastFailure
    {
        get
        {
            lock (_sync)
            {
                return _lastFailure;
            }
        }
    }

    public long FailureVersion
    {
        get
        {
            lock (_sync)
            {
                return _failureVersion;
            }
        }
    }

    public void MarkHealthyIfUnchanged(long failureVersion)
    {
        lock (_sync)
        {
            if (_failureVersion == failureVersion)
                _lastFailure = null;
        }
    }

    public void MarkFailed(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);

        var message = exception.Message.Length > 300
            ? exception.Message[..300]
            : exception.Message;

        lock (_sync)
        {
            _failureVersion++;
            _lastFailure = $"{exception.GetType().Name}: {message}";
        }
    }
}
