namespace SealForge.Web.Services;

/// <summary>
/// Blocks the language switcher while a flow (MFA, token migration) would lose
/// state if the page reloaded. Scoped to the interactive circuit.
/// </summary>
public sealed class LanguageSwitchGuard
{
    private int _blocks;

    public bool IsBlocked => Volatile.Read(ref _blocks) > 0;

    public event Action? Changed;

    public IDisposable Block()
    {
        Interlocked.Increment(ref _blocks);
        Changed?.Invoke();
        return new Lease(this);
    }

    private void Release()
    {
        if (Interlocked.Decrement(ref _blocks) == 0)
            Changed?.Invoke();
    }

    private sealed class Lease(LanguageSwitchGuard guard) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                guard.Release();
        }
    }
}
