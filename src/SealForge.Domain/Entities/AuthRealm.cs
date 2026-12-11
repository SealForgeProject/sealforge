using SealForge.Domain.Enums;
using System.ComponentModel.DataAnnotations.Schema;

namespace SealForge.Domain.Entities;

/// <summary>
/// An authentication realm record.
///
/// SealForge uses realm-based authentication: the login flow selects one enabled
/// realm instead of switching a global authentication mode. The built-in local
/// realm is identified by <c>ProviderType == Local</c>; all other realms are
/// LDAP-backed.
/// </summary>
public class AuthRealm
{
    public const string DefaultLdapFilter = "(uid={0})";

    public Guid Id { get; private set; }
    public string Name { get; private set; } = null!;
    public AuthRealmProviderType ProviderType { get; private set; }
    public bool Enabled { get; private set; } = true;

    /// <summary>True only for the immutable V1 built-in local realm.</summary>
    [NotMapped]
    public bool IsLocal => ProviderType == AuthRealmProviderType.Local;

    /// <summary>True for V1 LDAP-backed realms.</summary>
    [NotMapped]
    public bool IsLdap => ProviderType == AuthRealmProviderType.Ldap;

    public string? LdapServer { get; private set; }
    public int? LdapPort { get; private set; }
    public LdapTransportMode LdapTransportMode { get; private set; } = SealForge.Domain.Enums.LdapTransportMode.Ldaps;
    public string? LdapBindIdentity { get; private set; }
    public string? LdapBindSecret { get; private set; } // Encrypted at rest in DB
    public string? LdapBaseDn { get; private set; }
    public string? LdapFilter { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset? DeletedAt { get; private set; }

    private AuthRealm() { } // EF Core

    public AuthRealm(string name, AuthRealmProviderType providerType)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Realm name is required.", nameof(name));

        if (name.Length > 255)
            throw new ArgumentException("Realm name must be 255 characters or fewer.", nameof(name));

        if (!Enum.IsDefined(providerType))
            throw new ArgumentOutOfRangeException(nameof(providerType), $"Undefined provider type: {providerType}");

        Id = Guid.NewGuid();
        Name = name;
        ProviderType = providerType;
        CreatedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Enables or disables the realm. The built-in local realm cannot be disabled.
    /// </summary>
    public void SetEnabled(bool enabled)
    {
        if (IsLocal && !enabled)
            throw new InvalidOperationException("The built-in local realm cannot be disabled.");

        Enabled = enabled;
    }

    /// <summary>
    /// Configures an LDAP-backed realm. The built-in local realm must never carry
    /// LDAP connection settings.
    /// </summary>
    public void ConfigureLdap(
        string server,
        int port,
        string baseDn,
        string? bindIdentity,
        string? bindSecret,
        string? filter,
        LdapTransportMode? transportMode = null)
    {
        if (!IsLdap)
            throw new InvalidOperationException("The built-in local realm cannot be configured as an LDAP realm.");

        if (string.IsNullOrWhiteSpace(server))
            throw new ArgumentException("LDAP server is required.", nameof(server));

        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), "LDAP port must be between 1 and 65535.");

        if (string.IsNullOrWhiteSpace(baseDn))
            throw new ArgumentException("Base DN is required.", nameof(baseDn));

        if (transportMode is { } mode && !Enum.IsDefined(mode))
            throw new ArgumentOutOfRangeException(nameof(transportMode), "Unknown LDAP transport mode.");

        LdapServer = server.Trim();
        LdapPort = port;
        LdapTransportMode = transportMode ??
            (port == 636
                ? SealForge.Domain.Enums.LdapTransportMode.Ldaps
                : SealForge.Domain.Enums.LdapTransportMode.StartTls);
        LdapBaseDn = baseDn.Trim();
        LdapBindIdentity = string.IsNullOrWhiteSpace(bindIdentity) ? null : bindIdentity.Trim();
        // Plaintext stays on the entity; the DbContext converter protects it at rest.
        LdapBindSecret = string.IsNullOrEmpty(bindSecret) ? null : bindSecret;
        LdapFilter = string.IsNullOrWhiteSpace(filter) ? DefaultLdapFilter : filter.Trim();
    }

    /// <summary>
    /// Updates the LDAP connection endpoint, bind identity and search filter of a
    /// live LDAP realm. The built-in local realm must never carry LDAP connection settings.
    /// </summary>
    public void UpdateLdap(
        string server,
        int port,
        string? bindIdentity,
        string? bindSecret,
        string? filter,
        LdapTransportMode? transportMode = null)
    {
        if (!IsLdap)
            throw new InvalidOperationException("The built-in local realm cannot be configured as an LDAP realm.");

        if (string.IsNullOrWhiteSpace(server))
            throw new ArgumentException("LDAP server is required.", nameof(server));

        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), "LDAP port must be between 1 and 65535.");

        if (transportMode is { } mode && !Enum.IsDefined(mode))
            throw new ArgumentOutOfRangeException(nameof(transportMode), "Unknown LDAP transport mode.");

        LdapServer = server.Trim();
        LdapPort = port;
        LdapTransportMode = transportMode ??
            (port == 636
                ? SealForge.Domain.Enums.LdapTransportMode.Ldaps
                : SealForge.Domain.Enums.LdapTransportMode.StartTls);
        LdapBindIdentity = string.IsNullOrWhiteSpace(bindIdentity) ? null : bindIdentity.Trim();
        // Plaintext stays on the entity; the DbContext converter protects it at rest.
        LdapBindSecret = string.IsNullOrEmpty(bindSecret) ? null : bindSecret;
        LdapFilter = string.IsNullOrWhiteSpace(filter) ? DefaultLdapFilter : filter.Trim();
    }

    /// <summary>
    /// Sets the display name. The built-in local realm name is immutable.
    /// </summary>
    public void SetName(string name)
    {
        if (IsLocal)
            throw new InvalidOperationException("The built-in local realm name is immutable.");

        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Realm name is required.", nameof(name));

        if (name.Length > 255)
            throw new ArgumentException("Realm name must be 255 characters or fewer.", nameof(name));

        Name = name;
    }

    /// <summary>
    /// Repairs the built-in realm invariant after loading legacy data.
    /// </summary>
    public void EnsureBuiltInAvailable()
    {
        if (!IsLocal)
            return;

        Enabled = true;
    }

    /// <summary>
    /// Archives (soft-deletes) the realm. Sets <c>DeletedAt</c>, disables the realm,
    /// and clears the LDAP bind secret. Endpoint, base DN and filter are preserved.
    /// The built-in local realm cannot be archived. Already-archived realms are a no-op.
    /// </summary>
    public void Archive()
    {
        if (IsLocal)
            throw new InvalidOperationException("The built-in local realm cannot be archived.");

        if (DeletedAt is not null)
            return;

        DeletedAt = DateTimeOffset.UtcNow;
        Enabled = false;
        LdapBindSecret = null;
    }
}
