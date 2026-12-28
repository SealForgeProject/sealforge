namespace SealForge.Domain.Entities;

/// <summary>
/// Tracks MFA lifecycle state for a user.
/// This entity stores state flags and protected (encrypted) TOTP secrets.
/// No plaintext TOTP secrets, FIDO keys, recovery codes, or PINs are stored here.
/// </summary>
public class MfaState
{
    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public bool Enrolled { get; private set; }
    public bool ResetRequired { get; private set; }
    public bool RecoveryCodeReenrollRequired { get; private set; }
    /// <summary>Encrypted TOTP secret (protected at rest using ISecretProtector).</summary>
    public string? MfaProtectedData { get; private set; }
    /// <summary>
    /// Changes whenever the protected MFA credential changes. It keeps replay
    /// consumption tied to one credential even if an in-flight verifier races a
    /// secret rotation.
    /// </summary>
    public Guid ReplayStateVersion { get; private set; }
    /// <summary>Credential version associated with the last accepted time step.</summary>
    public Guid? LastAcceptedReplayStateVersion { get; private set; }
    /// <summary>Last atomically consumed TOTP counter for the associated credential version.</summary>
    public long? LastAcceptedTimeStep { get; private set; }
    public DateTimeOffset UpdatedAt { get; private set; }

    private MfaState() { } // EF Core

    public MfaState(Guid userId)
    {
        Id = Guid.NewGuid();
        UserId = userId;
        Enrolled = false;
        ResetRequired = false;
        RecoveryCodeReenrollRequired = false;
        ReplayStateVersion = Guid.NewGuid();
        UpdatedAt = DateTimeOffset.UtcNow;
    }

    public void MarkEnrolled(string? protectedTotpData = null)
    {
        Enrolled = true;
        ResetRequired = false;
        if (protectedTotpData != null)
            SetProtectedTotpData(protectedTotpData);
        UpdatedAt = DateTimeOffset.UtcNow;
    }

    public void MarkResetRequired()
    {
        ResetRequired = true;
        Enrolled = false;
        ClearProtectedTotpData();
        UpdatedAt = DateTimeOffset.UtcNow;
    }

    public void MarkRecoveryCodeReenrollRequired()
    {
        RecoveryCodeReenrollRequired = true;
        UpdatedAt = DateTimeOffset.UtcNow;
    }

    public void ClearRecoveryCodeReenrollRequired()
    {
        RecoveryCodeReenrollRequired = false;
        UpdatedAt = DateTimeOffset.UtcNow;
    }

    public void SetProtectedTotpData(string? protectedData)
    {
        if (!string.Equals(MfaProtectedData, protectedData, StringComparison.Ordinal))
        {
            MfaProtectedData = protectedData;
            ReplayStateVersion = Guid.NewGuid();
            LastAcceptedReplayStateVersion = null;
            LastAcceptedTimeStep = null;
        }

        UpdatedAt = DateTimeOffset.UtcNow;
    }

    public void ClearProtectedTotpData() => SetProtectedTotpData(null);

    /// <summary>
    /// Consumes a matched time step only for the expected credential version and
    /// protected value. ReplayStateVersion and LastAcceptedTimeStep are EF
    /// concurrency tokens, so SaveChanges serializes concurrent consumers and
    /// throws on a stale read.
    /// </summary>
    public bool TryConsumeTimeStep(
        Guid expectedReplayStateVersion,
        string expectedProtectedTotpData,
        long matchedTimeStep,
        DateTimeOffset updatedAt)
    {
        if (ReplayStateVersion != expectedReplayStateVersion ||
            !string.Equals(MfaProtectedData, expectedProtectedTotpData, StringComparison.Ordinal) ||
            (LastAcceptedReplayStateVersion == expectedReplayStateVersion &&
             LastAcceptedTimeStep is not null &&
             LastAcceptedTimeStep >= matchedTimeStep))
        {
            return false;
        }

        LastAcceptedReplayStateVersion = expectedReplayStateVersion;
        LastAcceptedTimeStep = matchedTimeStep;
        UpdatedAt = updatedAt;
        return true;
    }
}
