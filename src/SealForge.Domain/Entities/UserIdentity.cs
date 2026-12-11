using System.ComponentModel.DataAnnotations.Schema;

namespace SealForge.Domain.Entities;

/// <summary>
/// A user identity tied to a specific auth realm.
/// Local users store a password hash; LDAP users store a distinguished name (no password).
/// LDAP users are not auto-provisioned — they must be created by an admin.
/// Local and LDAP identities are distinct records and are not auto-merged by username.
/// </summary>
public class UserIdentity
{
    public Guid Id { get; private set; }
    public Guid UserId { get; internal set; }
    public Guid AuthRealmId { get; private set; }
    public string Username { get; private set; } = null!;
    public string? PasswordHash { get; private set; } // Non-null only for local users
    public string? DistinguishedName { get; private set; } // Non-null only for LDAP users
    public string? DirectoryObjectId { get; private set; } // Immutable LDAP object identity
    public bool Enabled { get; private set; } = true;
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset? DeletedAt { get; private set; }

    /// <summary>Whether this identity is backed by an LDAP realm.</summary>
    [NotMapped]
    public bool IsLdap => AuthRealm?.IsLdap == true;

    // Navigation properties
    public AuthRealm? AuthRealm { get; private set; }

    private UserIdentity() { } // EF Core

    /// <summary>
    /// Creates a new user identity for the built-in local (password-based) realm.
    /// A password hash can never be attached to an LDAP realm.
    /// </summary>
    public UserIdentity(string username, AuthRealm authRealm, string passwordHash)
    {
        if (string.IsNullOrWhiteSpace(username))
            throw new ArgumentException("Identity username is required.", nameof(username));

        if (authRealm is null)
            throw new ArgumentNullException(nameof(authRealm));

        if (!authRealm.IsLocal)
            throw new ArgumentException("Password identities require the built-in local realm.", nameof(authRealm));

        if (string.IsNullOrWhiteSpace(passwordHash))
            throw new ArgumentException("Password hash is required for a local identity.", nameof(passwordHash));

        Id = Guid.NewGuid();
        Username = username;
        AuthRealmId = authRealm.Id;
        AuthRealm = authRealm;
        PasswordHash = passwordHash;
        CreatedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Creates a new user identity for an LDAP realm. LDAP password must never be stored.
    /// The identity must be created explicitly for an existing SealForge user; this
    /// constructor does not perform provisioning or account merging.
    /// </summary>
    public UserIdentity(string username, AuthRealm authRealm, string distinguishedName, bool isLdap)
    {
        if (string.IsNullOrWhiteSpace(username))
            throw new ArgumentException("Identity username is required.", nameof(username));

        if (authRealm is null)
            throw new ArgumentNullException(nameof(authRealm));

        if (!isLdap)
            throw new ArgumentException("The LDAP identity constructor requires isLdap=true.", nameof(isLdap));

        if (!authRealm.IsLdap)
            throw new ArgumentException("LDAP identities require an LDAP realm.", nameof(authRealm));

        Id = Guid.NewGuid();
        Username = username;
        AuthRealmId = authRealm.Id;
        AuthRealm = authRealm;
        DistinguishedName = distinguishedName;
        PasswordHash = null; // LDAP password never stored
        CreatedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Changes the login username. Callers must rotate the user's security
    /// stamp and revoke existing sessions after a successful change.
    /// </summary>
    public void ChangeUsername(string username)
    {
        if (DeletedAt.HasValue)
            return;

        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        Username = username;
    }

    /// <summary>
    /// Updates the directory-owned distinguished name after a live LDAP
    /// re-read. Local identities never carry a directory DN.
    /// </summary>
    public void ChangeDistinguishedName(string distinguishedName)
    {
        if (DeletedAt.HasValue)
            return;

        if (AuthRealm?.IsLdap != true)
            throw new InvalidOperationException(
                "Distinguished names apply only to LDAP identities.");

        ArgumentException.ThrowIfNullOrWhiteSpace(distinguishedName);
        DistinguishedName = distinguishedName.Trim();
    }

    /// <summary>
    /// Stores the immutable directory identity (objectGUID/entryUUID).
    /// </summary>
    public void SetDirectoryObjectId(string? directoryObjectId)
    {
        if (DeletedAt.HasValue)
            return;

        DirectoryObjectId = string.IsNullOrWhiteSpace(directoryObjectId)
            ? null
            : directoryObjectId.Trim();
    }

    public void SetEnabled(bool enabled)
    {
        if (!DeletedAt.HasValue)
            Enabled = enabled;
    }

    public void Delete()
    {
        DeletedAt ??= DateTimeOffset.UtcNow;
        Enabled = false;
        PasswordHash = null;
    }

    /// <summary>
    /// Replaces the hash for a local password identity.
    /// </summary>
    public void ChangePasswordHash(string passwordHash)
    {
        if (string.IsNullOrWhiteSpace(passwordHash))
            throw new ArgumentException("Password hash is required.", nameof(passwordHash));

        PasswordHash = passwordHash;
    }
}
