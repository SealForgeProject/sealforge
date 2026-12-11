namespace SealForge.Application.Interfaces;

/// <summary>
/// Severity level for health/security warnings in SealForge V1.
/// </summary>
public enum HealthWarningSeverity
{
    /// <summary>Informational notice — no immediate action needed.</summary>
    Info,

    /// <summary>Security or operational concern that should be addressed.</summary>
    Warning,

    /// <summary>Critical issue that may prevent signing operations or indicates a security vulnerability.</summary>
    Critical
}
