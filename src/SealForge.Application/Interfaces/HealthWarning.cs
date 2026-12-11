namespace SealForge.Application.Interfaces;

/// <summary>
/// A single health/security warning record with severity, code, and message.
/// </summary>
public class HealthWarning
{
    /// <summary>Unique warning code for identification and filtering.</summary>
    public string Code { get; init; } = null!;

    /// <summary>Human-readable description of the warning condition.</summary>
    public string Message { get; init; } = null!;

    /// <summary>Severity level indicating urgency.</summary>
    public HealthWarningSeverity Severity { get; init; }

    /// <summary>When this warning was generated.</summary>
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.UtcNow;
}
