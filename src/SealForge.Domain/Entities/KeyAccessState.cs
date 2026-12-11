using SealForge.Domain.Security;

namespace SealForge.Domain.Entities;

/// <summary>
/// Tracks token/key access state including soft-lock for admin review.
/// Stores a sanitized summary without raw error details.
/// </summary>
public class KeyAccessState
{
    public Guid Id { get; private set; }
    public string KeyInstanceId { get; private set; } = null!;
    public string DisplayName { get; private set; } = null!;
    public bool IsLocked { get; private set; }
    public bool CanSign => !IsLocked;
    public string? SanitizedSummary { get; private set; }
    public string? RawDetails { get; private set; } // Always null — never store raw details
    public string? LastAdminAction { get; private set; }
    public string? ReEnabledBy { get; private set; }
    public DateTimeOffset? LockedAt { get; private set; }
    public DateTimeOffset? ReEnabledAt { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    /// <summary>Optimistic concurrency token; rotated on every state mutation.</summary>
    public Guid ConcurrencyToken { get; private set; }

    private KeyAccessState() { } // EF Core

    public KeyAccessState(string keyInstanceId, string displayName)
    {
        Id = Guid.NewGuid();
        KeyInstanceId = keyInstanceId;
        DisplayName = displayName;
        IsLocked = false;
        CreatedAt = DateTimeOffset.UtcNow;
        ConcurrencyToken = Guid.NewGuid();
    }

    /// <summary>
    /// Soft-locks the key access instance. Stores a sanitized summary — raw error
    /// detail is never persisted.
    /// </summary>
    /// <param name="errorMessage">The original error message; used only to produce
    /// a sanitized summary, never stored raw.</param>
    public void SoftLock(string errorMessage)
    {
        IsLocked = true;
        // Sanitized summary: keep only the general category, strip specific values/handles
        SanitizedSummary = SanitizeErrorMessage(errorMessage);
        // Raw details must never be stored
        RawDetails = null;
        LockedAt = DateTimeOffset.UtcNow;
        ConcurrencyToken = Guid.NewGuid();
    }

    /// <summary>
    /// Required confirmation phrase that an MFA-authenticated admin must supply
    /// to re-enable a soft-locked key.
    /// </summary>
    public const string ReEnableConfirmationPhrase = "I verified this and approve resuming signing.";

    /// <summary>
    /// Re-enables a soft-locked key. Requires an MFA-authenticated admin session
    /// and the exact confirmation phrase. Records the admin identity for auditability.
    /// </summary>
    /// <param name="adminMfaAuthenticated">Whether the admin session was MFA-authenticated.</param>
    /// <param name="confirmationPhrase">The exact confirmation phrase required for re-enablement.</param>
    /// <param name="adminUserId">The identity of the admin performing the re-enable action (for audit).</param>
    public void AdminReEnable(bool adminMfaAuthenticated, string confirmationPhrase, string adminUserId)
    {
        if (!adminMfaAuthenticated)
            throw new InvalidOperationException("AdminReEnable requires an MFA-authenticated admin session.");
        if (!string.Equals(confirmationPhrase, ReEnableConfirmationPhrase, StringComparison.Ordinal))
            throw new InvalidOperationException(
                $"AdminReEnable requires exact confirmation phrase: \"{ReEnableConfirmationPhrase}\".");
        IsLocked = false;
        ReEnabledBy = adminUserId;
        LastAdminAction =
            $"Re-enabled at {DateTimeOffset.UtcNow:O} by admin \"{adminUserId}\" (MFA-authenticated, confirmation: {confirmationPhrase})";
        ReEnabledAt = DateTimeOffset.UtcNow;
        ConcurrencyToken = Guid.NewGuid();
    }

    private static string SanitizeErrorMessage(string message)
    {
        // Extract only the general category, strip specific codes/values
        if (string.IsNullOrWhiteSpace(message))
            return "Unknown key access error";

        // Common patterns: "CKR_*", "PKCS#11 * error", numeric codes
        // Keep only the first sentence/general description
        var firstSentence = message.Split(['.', ':', ';'], StringSplitOptions.RemoveEmptyEntries)[0].Trim();
        var summary = firstSentence.Length > 120
            ? firstSentence[..117] + "..."
            : firstSentence;
        return SensitiveDataSanitizer.Sanitize(summary);
    }
}
