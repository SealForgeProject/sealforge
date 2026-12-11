using SealForge.Application.Dtos;

namespace SealForge.Application.Interfaces;

/// <summary>
/// Explicit token or certificate migration. Every preview is read-only; every
/// commit re-reads the source and re-scans the target before writing.
/// Add Token registration is intentionally not part of this contract.
/// </summary>
public interface ITokenMigrationService
{
    Task<TokenMigrationPreviewResult> PreviewCurrentTokenAsync(
        Guid sourceRegistrationId,
        CancellationToken cancellationToken = default);

    Task<TokenMigrationPreviewResult> PreviewNewTokenAsync(
        Guid sourceRegistrationId,
        TokenMigrationTarget target,
        EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default);

    Task<TokenConfigurationResult> CommitCurrentTokenAsync(
        TokenCurrentCertificateCommitRequest request,
        CancellationToken cancellationToken = default);

    Task<TokenConfigurationResult> CommitNewTokenAsync(
        TokenNewTokenCommitRequest request,
        CancellationToken cancellationToken = default);
}
