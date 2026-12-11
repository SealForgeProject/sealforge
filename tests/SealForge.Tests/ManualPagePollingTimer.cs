using SealForge.Web.Services;

namespace SealForge.Tests;

internal sealed class ManualPagePollingTimerFactory : IPagePollingTimerFactory
{
    public List<ManualPagePollingTimer> Timers { get; } = [];

    public IPagePollingTimer Create(TimeSpan interval)
    {
        var timer = new ManualPagePollingTimer(interval);
        Timers.Add(timer);
        return timer;
    }

    public void TickAll()
    {
        foreach (var timer in Timers.ToArray())
            timer.Tick();
    }
}

internal sealed class ManualPagePollingTimer : IPagePollingTimer
{
    private readonly object _gate = new();
    private TaskCompletionSource<bool>? _waiter;
    private int _pendingTicks;
    private bool _disposed;

    public ManualPagePollingTimer(TimeSpan interval)
    {
        Interval = interval;
    }

    public TimeSpan Interval { get; }

    public Task<bool> WaitForNextTickAsync(CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (_disposed)
                return Task.FromResult(false);
            if (_pendingTicks > 0)
            {
                _pendingTicks--;
                return Task.FromResult(true);
            }

            _waiter = new TaskCompletionSource<bool>(
                TaskCreationOptions.RunContinuationsAsynchronously);
            var waiter = _waiter;
            if (cancellationToken.CanBeCanceled)
                cancellationToken.Register(() => waiter.TrySetCanceled(cancellationToken));
            return waiter.Task;
        }
    }

    public void Tick()
    {
        TaskCompletionSource<bool>? waiter;
        lock (_gate)
        {
            if (_disposed)
                return;
            waiter = _waiter;
            if (waiter is null)
            {
                _pendingTicks++;
                return;
            }

            _waiter = null;
        }

        waiter.TrySetResult(true);
    }

    public ValueTask DisposeAsync()
    {
        TaskCompletionSource<bool>? waiter;
        lock (_gate)
        {
            if (_disposed)
                return ValueTask.CompletedTask;
            _disposed = true;
            waiter = _waiter;
            _waiter = null;
            _pendingTicks = 0;
        }

        waiter?.TrySetResult(false);
        return ValueTask.CompletedTask;
    }
}
