namespace SealForge.Application.Interfaces;

/// <summary>
/// Supplies the current request's client IP so audit writers do not each have to
/// resolve it. Implemented by the web host; background hosts leave it unregistered.
/// </summary>
public interface IClientIpAccessor
{
    string? ClientIp { get; }
}
