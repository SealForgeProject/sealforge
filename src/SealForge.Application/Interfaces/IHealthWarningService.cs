namespace SealForge.Application.Interfaces;

/// <summary>
/// Service that returns health and security warnings for the SealForge system.
/// Warnings are code-defined checks over current DB/config state.
/// Warnings the system can emit are backed by current token, worker, and
/// configuration state.
/// </summary>
public interface IHealthWarningService
{
    /// <summary>
    /// Returns a list of current health/security warnings for the system.
    /// </summary>
    Task<List<HealthWarning>> GetWarningsAsync();
}
