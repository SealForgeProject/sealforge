using System.Security.Cryptography;
using System.Text;
using SealForge.Application.Interfaces;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// Cryptographic API key hasher using HMACSHA256 with constant-time validation.
/// </summary>
public class ApiKeyHasher : IApiKeyHasher
{
    // Application-specific salt — change per deployment for different hash output
    private static readonly byte[] Salt = Encoding.UTF8.GetBytes("SealForge-ApiKey-Hash-V1");

    public string Hash(string apiKey)
    {
        using var hmac = new HMACSHA256(Salt);
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(apiKey));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public bool Validate(string apiKey, string hash)
    {
        var computed = Hash(apiKey);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(computed),
            Encoding.UTF8.GetBytes(hash));
    }
}
