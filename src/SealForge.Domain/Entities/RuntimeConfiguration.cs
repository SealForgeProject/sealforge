namespace SealForge.Domain.Entities;

/// <summary>
/// Runtime configuration key-value store managed via Admin UI.
/// </summary>
public class RuntimeConfiguration
{
    public Guid Id { get; private set; }
    public string Key { get; private set; } = null!;
    public string Value { get; private set; } = null!;
    public string? Description { get; private set; }
    public bool IsRuntimeModifiable { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset UpdatedAt { get; private set; }

    private RuntimeConfiguration() { } // EF Core

    public RuntimeConfiguration(string key, string value, string? description = null, bool isRuntimeModifiable = false)
    {
        Id = Guid.NewGuid();
        Key = key;
        Value = value;
        Description = description;
        IsRuntimeModifiable = isRuntimeModifiable;
        CreatedAt = DateTimeOffset.UtcNow;
        UpdatedAt = DateTimeOffset.UtcNow;
    }

    public void SetValue(string value)
    {
        Value = value;
        UpdatedAt = DateTimeOffset.UtcNow;
    }
}
