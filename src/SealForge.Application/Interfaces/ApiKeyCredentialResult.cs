using SealForge.Domain.Entities;

namespace SealForge.Application.Interfaces;

/// <summary>
/// Result of creating or rotating an API key credential.
/// The PlaintextKey is returned once and must not be stored.
/// </summary>
public record ApiKeyCredentialResult(string PlaintextKey, string KeyPrefix, string KeyHash, ApiClient Client);
