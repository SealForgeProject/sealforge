using SealForge.Domain.Entities;

namespace SealForge.Application.Interfaces;

/// <summary>Result of MFA policy check.</summary>
public record MfaPolicyResult(bool Allowed, string Reason)
{
    public static MfaPolicyResult AllowedResult() => new(true, string.Empty);
    public static MfaPolicyResult DeniedResult(string reason) => new(false, reason);
}

/// <summary>
/// Policy for mandatory MFA lifecycle gates.
/// MFA is mandatory for all interactive users.
/// Admins cannot disable MFA per user; they may reset enrollment only.
/// Recovery code use forces MFA re-enrollment.
/// No per-sign MFA policy exists.
/// </summary>
public interface IInteractiveMfaPolicy
{
    /// <summary>Returns whether the user can proceed given their MFA state.</summary>
    MfaPolicyResult CanProceed(MfaState mfaState);
}
