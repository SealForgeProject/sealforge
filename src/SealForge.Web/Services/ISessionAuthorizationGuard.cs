using System.Security.Claims;

namespace SealForge.Web.Services;

/// <summary>
/// Result of a session authorization guard check.
/// </summary>
public readonly record struct SessionGuardResult(
    bool IsAuthorized,
    string? FailureReason);

/// <summary>
/// Live per-action session guard that closes the ≤30 s revalidation window.
///
/// The <see cref="SealForgeRevalidatingAuthenticationStateProvider"/> revalidates
/// on a 30 s tick. An action arriving between ticks would be processed by a stale
/// circuit. This guard is called at the FIRST LINE of every mutating / high-risk
/// service method and validates:
///
/// 1. Store deadline (absolute + idle) — fail-closed on entry not found
/// 2. Revocation flag
/// 3. Current DB security stamp (fresh scope)
/// 4. Admin policy for admin-gated methods
/// 5. MFA freshness for high-risk actions
///
/// This is the hard boundary; the provider and circuit handler are defense-in-depth.
/// </summary>
public interface ISessionAuthorizationGuard
{
    /// <summary>
    /// Validates that the current interactive session (read from the scoped
    /// AuthenticationStateProvider) is authorized for the requested action category.
    /// </summary>
    /// <param name="category">Action category for audit/rejection messages.</param>
    /// <param name="requireAdmin">Whether admin role is required.</param>
    /// <param name="requireMfaFresh">Whether MFA freshness is required (high-risk).</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task<SessionGuardResult> AuthorizeAsync(
        string category,
        bool requireAdmin = true,
        bool requireMfaFresh = true,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Validates a specific principal for the requested action category.
    /// </summary>
    Task<SessionGuardResult> AuthorizeAsync(
        ClaimsPrincipal principal,
        string category,
        bool requireAdmin = true,
        bool requireMfaFresh = true,
        CancellationToken cancellationToken = default);
}
