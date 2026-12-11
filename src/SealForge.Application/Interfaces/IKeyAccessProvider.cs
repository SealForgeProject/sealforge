using SealForge.Application.Dtos;

namespace SealForge.Application.Interfaces;

public interface IKeyAccessProvider
{
    /// <summary>
    /// Validates the authorized target against the token and returns the token's
    /// resolved certificate alias. Fail-closed: no selector, subject or global
    /// override path exists. The PIN is obtained only through the short-lived
    /// secret-file lease inside the implementation.
    /// </summary>
    Task<KeyAccessResult> SelectKeyAsync(SigningTarget target, CancellationToken cancellationToken = default);
}

public record KeyAccessResult(
    bool Success,
    string? KeyId = null,
    string? Message = null,
    string? CertificateLabel = null,
    ulong? SlotId = null);
