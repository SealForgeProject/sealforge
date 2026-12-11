using System.Security.Cryptography;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// Creates and rotates API key credentials.
/// Returns plaintext API key only in the method result — never persisted.
/// Key material is generated using cryptographically secure random bytes.
/// </summary>
public class ApiKeyCredentialService : IApiKeyCredentialService
{
    private readonly IApiKeyHasher _hasher;

    public ApiKeyCredentialService(IApiKeyHasher hasher)
    {
        _hasher = hasher;
    }

    public ApiKeyCredentialResult CreateKey(string name, string? scopes = null)
    {
        var plaintext = GenerateApiKey();
        var prefix = plaintext[..10];
        var hash = _hasher.Hash(plaintext);
        var client = new ApiClient(name, prefix, hash, scopes);
        return new ApiKeyCredentialResult(plaintext, prefix, hash, client);
    }

    public ApiKeyCredentialResult RotateKey(ApiClient client)
    {
        var plaintext = GenerateApiKey();
        var prefix = plaintext[..10];
        var hash = _hasher.Hash(plaintext);
        client.RotateKey(prefix, hash);
        return new ApiKeyCredentialResult(plaintext, prefix, hash, client);
    }

    /// <summary>
    /// Generates a cryptographically random API key.
    /// Format: "sf_" prefix + 40 hex chars (20 random bytes) = 43 chars total.
    /// </summary>
    private static string GenerateApiKey()
    {
        var bytes = new byte[20];
        RandomNumberGenerator.Fill(bytes);
        return "sf_" + Convert.ToHexString(bytes).ToLowerInvariant();
    }
}
