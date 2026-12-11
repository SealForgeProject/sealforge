using System.Security.Cryptography;

namespace SealForge.Domain.Entities;

/// <summary>
/// A user aggregate root. Each user may have one or more identities (local, LDAP).
/// MFA state is tracked per user.
/// SecurityStamp enables session revocation — it is checked on every request via
/// cookie OnValidatePrincipal and must be rotated to invalidate existing sessions.
/// </summary>
public class User
{
    private readonly List<UserIdentity> _identities = new();
    private string _securityStamp;

    public Guid Id { get; private set; }
    public string DisplayName { get; private set; } = null!;
    public bool Enabled { get; private set; } = true;
    public bool IsAdmin { get; private set; }
    public bool MfaEnrolled { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset? DeletedAt { get; private set; }

    /// <summary>
    /// A high-entropy per-user token embedded in cookie claims and checked on
    /// every validated request. Rotating this value invalidates all existing
    /// sessions for this user (e.g. after admin MFA reset, disable, or role change).
    /// </summary>
    public string SecurityStamp => _securityStamp;

    public IReadOnlyList<UserIdentity> Identities => _identities.AsReadOnly();

    private User() // EF Core
    {
        _securityStamp = GenerateNewStamp();
    }

    public User(string displayName, bool isAdmin = false)
    {
        Id = Guid.NewGuid();
        DisplayName = displayName;
        IsAdmin = isAdmin;
        CreatedAt = DateTimeOffset.UtcNow;
        _securityStamp = GenerateNewStamp();
    }

    /// <summary>
    /// Rotates the security stamp to a new random value, invalidating all
    /// existing sessions for this user.
    /// </summary>
    public void RotateSecurityStamp()
    {
        _securityStamp = GenerateNewStamp();
    }

    /// <summary>
    /// Generates a cryptographically random, high-entropy stamp (256 bits, base64).
    /// </summary>
    private static string GenerateNewStamp()
    {
        var bytes = new byte[32];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToBase64String(bytes);
    }

    public void AddIdentity(UserIdentity identity)
    {
        identity.UserId = Id;
        _identities.Add(identity);
    }

    public void Enable()
    {
        if (DeletedAt.HasValue)
            return;

        SetEnabled(true);
    }

    public void Disable()
    {
        SetEnabled(false);
    }

    private void SetEnabled(bool enabled)
    {
        if (Enabled == enabled)
            return;

        Enabled = enabled;
        RotateSecurityStamp();
    }

    /// <summary>
    /// Updates the display name. This is administrative metadata, not a login
    /// identifier, so it does not rotate the security stamp.
    /// </summary>
    public void ChangeDisplayName(string displayName)
    {
        if (DeletedAt.HasValue)
            return;

        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);
        DisplayName = displayName;
    }

    public void SetIsAdmin(bool isAdmin)
    {
        if (DeletedAt.HasValue)
            return;

        if (IsAdmin == isAdmin)
            return;

        IsAdmin = isAdmin;
        RotateSecurityStamp();
    }

    public void Delete()
    {
        if (DeletedAt.HasValue)
            return;

        DeletedAt = DateTimeOffset.UtcNow;
        Enabled = false;
        RotateSecurityStamp();
        foreach (var identity in _identities)
            identity.Delete();
    }
}
