using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using SealForge.Infrastructure.Security;

namespace SealForge.Infrastructure.Persistence.Configurations;

/// <summary>
/// Creates EF Core value converters that use <see cref="ISecretProtector"/>
/// to encrypt/decrypt string properties at rest in the database.
/// </summary>
public static class SecretProtectorConverters
{
    /// <summary>
    /// Creates a value converter that encrypts strings when writing to DB
    /// and decrypts them when reading, using the provided protector.
    /// </summary>
    public static ValueConverter<string?, string?> CreateProtectedStringConverter(ISecretProtector protector)
    {
        return new ValueConverter<string?, string?>(
            v => v == null ? null : protector.Protect(v),
            v => v == null ? null : protector.Unprotect(v));
    }
}
