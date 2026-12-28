using SealForge.Application;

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

    /// <summary>
    /// Saves only changed keys and their audits in one transaction. Each edit
    /// carries the value the form loaded so a stale form cannot overwrite a
    /// newer administrator change.
    /// </summary>
    async Task<RuntimeConfigurationBatchSaveResult> SetValuesAsync(
        IReadOnlyList<RuntimeConfigurationValueEdit> edits,
        Guid? actorUserId,
        CancellationToken cancellationToken = default)
    {
        var changes = new List<RuntimeConfigurationChange>();
        foreach (var edit in edits)
        {
            if (!string.Equals(
                    RuntimeConfigurationSnapshotValues.Format(Current, edit.Key),
                    edit.ExpectedValue,
                    StringComparison.Ordinal))
            {
                return new RuntimeConfigurationBatchSaveResult(
                    false,
                    true,
                    changes,
                    "Runtime configuration changed since it was loaded. Reload settings and try again.");
            }

            var change = await SetValueAsync(edit.Key, edit.Value, cancellationToken);
            if (change.Changed)
                changes.Add(change);
        }

        return new RuntimeConfigurationBatchSaveResult(true, false, changes, null);
    }
}

public sealed record RuntimeConfigurationValueEdit(
    string Key,
    string ExpectedValue,
    string Value);

public sealed record RuntimeConfigurationBatchSaveResult(
    bool Succeeded,
    bool Conflict,
    IReadOnlyList<RuntimeConfigurationChange> Changes,
    string? Error);
