namespace SealForge.Application.Dtos;

/// <summary>
/// Read-only snapshot of the worker's trust bundle — the PEM CA bundle used
/// for artifact signature verification (worker <c>Worker:VerificationTrustStorePath</c>).
///
/// Served by the worker's internal status API and surfaced to interactive
/// admins only. It is intentionally NOT part of any public API scope: public
/// API clients receive the generic <c>TRUST_ANCHOR_NOT_FOUND</c> error code
/// instead of CA material.
/// </summary>
public sealed record TrustBundleSummary(
    bool Available,
    int CaCount,
    string? FingerprintSha256,
    DateTimeOffset? LastReloadUtc,
    string? BundlePath,
    string? Reason)
{
    public static TrustBundleSummary Unavailable(string reason) =>
        new(false, 0, null, null, null, reason);
}
