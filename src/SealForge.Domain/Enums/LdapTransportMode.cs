namespace SealForge.Domain.Enums;

/// <summary>
/// How SealForge protects the LDAP connection.
/// </summary>
public enum LdapTransportMode
{
    /// <summary>Implicit TLS on the configured port (normally 636).</summary>
    Ldaps,

    /// <summary>Plain connection upgraded with StartTLS before bind (normally 389).</summary>
    StartTls,

    /// <summary>No transport encryption. Explicitly insecure; bind credentials travel in clear.</summary>
    Insecure
}
