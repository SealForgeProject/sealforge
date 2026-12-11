namespace SealForge.Domain.Entities;

/// <summary>
/// A hashed recovery code for account recovery.
/// Recovery codes are one-time-use and force MFA re-enrollment on use.
/// Only the hash is stored; plaintext codes are shown only at creation.
/// </summary>
public class RecoveryCode
{
    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    /// <summary>Hash of the recovery code (PBKDF2 or similar).</summary>
    public string CodeHash { get; private set; } = null!;
    public DateTimeOffset CreatedAt { get; private set; }
    /// <summary>When the code was used, null if still valid.</summary>
    public DateTimeOffset? UsedAt { get; private set; }
    /// <summary>Whether this code has been used.</summary>
    public bool IsUsed => UsedAt.HasValue;

    private RecoveryCode() { } // EF Core

    public RecoveryCode(Guid userId, string codeHash)
    {
        Id = Guid.NewGuid();
        UserId = userId;
        CodeHash = codeHash;
        CreatedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>Marks this recovery code as used.</summary>
    public void MarkUsed()
    {
        UsedAt = DateTimeOffset.UtcNow;
    }
}
