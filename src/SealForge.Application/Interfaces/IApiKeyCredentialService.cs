using SealForge.Domain.Entities;

namespace SealForge.Application.Interfaces;

/// <summary>
/// Service for creating and rotating API key credentials.
/// Returns plaintext key only in the method result — never persisted.
/// </summary>
public interface IApiKeyCredentialService
{
    /// <summary>Creates a new API client with a generated key. Returns plaintext once.</summary>
    ApiKeyCredentialResult CreateKey(string name, string? scopes = null);

    /// <summary>Rotates the key for an existing API client. Returns new plaintext once.</summary>
    ApiKeyCredentialResult RotateKey(ApiClient client);
}
