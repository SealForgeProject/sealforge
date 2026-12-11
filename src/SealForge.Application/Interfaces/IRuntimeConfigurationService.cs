namespace SealForge.Application.Interfaces;

/// <summary>
/// Reads and updates the database-backed runtime configuration without requiring a host restart.
/// </summary>
public interface IRuntimeConfigurationService
{
    RuntimeConfigurationSnapshot Current { get; }

    Task<RuntimeConfigurationSnapshot> RefreshAsync(CancellationToken cancellationToken = default);

    Task<RuntimeConfigurationChange> SetValueAsync(
        string key,
        string value,
        CancellationToken cancellationToken = default);
}
