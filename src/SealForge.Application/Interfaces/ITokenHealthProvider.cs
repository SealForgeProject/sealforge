using SealForge.Application.Dtos;

namespace SealForge.Application.Interfaces;

/// <summary>
/// Abstraction over worker token-status retrieval and soft-locked key counting.
/// Lives in Application so HealthWarningService can consume it without Web dependencies.
/// V1 operates with a single token; V2 removes the single-token limit.
/// The multi-token contract (IReadOnlyList) is ready now so health services
/// report per-token warnings today — in V1 the list always contains one entry.
/// </summary>
public interface ITokenHealthProvider
{
    /// <summary>
    /// Returns a consolidated snapshot of token health for every configured token:
    /// worker status, PIN file state, certificate thumbprint match,
    /// and soft-locked key count.
    /// In V1 the returned list contains at most one entry.
    /// </summary>
    Task<IReadOnlyList<TokenHealthSnapshot>> GetTokenHealthAsync();
}
