using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;

namespace SealForge.Application.Policies;

/// <summary>
/// Mandatory MFA lifecycle policy for interactive users.
/// MFA is mandatory for all interactive users.
/// Admins cannot disable MFA per user; they may reset enrollment only.
/// Recovery code use forces MFA re-enrollment.
/// No per-sign MFA policy exists.
/// </summary>
public class InteractiveMfaPolicy : IInteractiveMfaPolicy
{
    public MfaPolicyResult CanProceed(MfaState mfaState)
    {
        if (mfaState.ResetRequired)
            return MfaPolicyResult.DeniedResult("MFA reset required — user must re-enroll");

        if (mfaState.RecoveryCodeReenrollRequired)
            return MfaPolicyResult.DeniedResult("Recovery code used — MFA re-enrollment required");

        if (!mfaState.Enrolled)
            return MfaPolicyResult.DeniedResult("MFA not enrolled — enrollment required before proceeding");

        return MfaPolicyResult.AllowedResult();
    }
}
