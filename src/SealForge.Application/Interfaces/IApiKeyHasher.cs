namespace SealForge.Application.Interfaces;

/// <summary>
/// Abstracts cryptographic hashing of API keys with constant-time validation.
/// </summary>
public interface IApiKeyHasher
{
    /// <summary>Returns a cryptographic hash of the API key.</summary>
    string Hash(string apiKey);

    /// <summary>Validates an API key against a stored hash using constant-time comparison.</summary>
    bool Validate(string apiKey, string hash);
}
