namespace SealForge.Application.Interfaces;

/// <summary>
/// Result of a TOTP verification attempt. The result intentionally contains no
/// OTP value or secret material.
/// </summary>
public sealed record TotpVerificationResult(
    TotpVerificationOutcome Outcome,
    long? MatchedTimeStep);

public enum TotpVerificationOutcome
{
    Accepted,
    InvalidCode,
    ReplayDetected,
    CredentialUnavailable
}

/// <summary>
/// Central TOTP verification contract. Enrollment confirmation validates a
/// proposed credential without consuming a time step; persisted credentials
/// must be atomically consumed on successful verification.
/// </summary>
public interface ITotpVerificationService
{
    /// <summary>
    /// Validates an enrollment code for a not-yet-persisted credential. This is
    /// deliberately non-consuming so the user can use the same current step for
    /// their first interactive login after enrollment completes.
    /// </summary>
    TotpVerificationResult VerifyEnrollmentCode(string base32Secret, string totpCode);

    /// <summary>
    /// Validates and atomically consumes a time step for an existing MFA
    /// credential. Reuse of an accepted step is rejected.
    /// </summary>
    Task<TotpVerificationResult> VerifyAndConsumeAsync(
        Guid mfaStateId,
        string totpCode,
        CancellationToken cancellationToken = default);
}
