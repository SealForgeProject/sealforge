namespace SealForge.Infrastructure.Security;

/// <summary>
/// Protects sensitive configuration values at rest (e.g. LDAP bind secrets).
/// Implementations must protect values with authenticated encryption and fail closed
/// when key material or protected payloads are invalid.
/// </summary>
public interface ISecretProtector
{
    string Protect(string plaintext);
    string Unprotect(string protectedValue);
}
