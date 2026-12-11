using Microsoft.EntityFrameworkCore;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

/// <summary>
/// Real implementation of <see cref="ITokenHealthProvider"/> that gathers
/// token-status data from <see cref="WorkerTokenStatusService"/> and
/// soft-locked key counts from <see cref="SealForgeDbContext"/>.
/// </summary>
public sealed class TokenHealthProvider : ITokenHealthProvider
{
    private readonly WorkerTokenStatusService _tokenStatus;
    private readonly SealForgeDbContext _db;

    public TokenHealthProvider(
        WorkerTokenStatusService tokenStatus,
        SealForgeDbContext db)
    {
        _tokenStatus = tokenStatus ?? throw new ArgumentNullException(nameof(tokenStatus));
        _db = db ?? throw new ArgumentNullException(nameof(db));
    }

    public async Task<IReadOnlyList<TokenHealthSnapshot>> GetTokenHealthAsync()
    {
        HardwareTokenStatusResponse tokenResponse;
        bool endpointReachable;
        string? unreachableMessage = null;

        try
        {
            tokenResponse = await _tokenStatus.GetStatusAsync();
            endpointReachable = !tokenResponse.IsTransportFailure;
            unreachableMessage = endpointReachable ? null : tokenResponse.Message;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // WorkerTokenStatusService already catches most exceptions,
            // but guard against any unhandled ones.
            tokenResponse = HardwareTokenStatusResponse.TransportUnavailable(
                "Unable to reach token status endpoint.");
            endpointReachable = false;
            unreachableMessage = "Unable to reach token status endpoint.";
        }

        int softLockedCount = 0;
        try
        {
            softLockedCount = await _db.KeyAccessStates
                .CountAsync(k => k.IsLocked);
        }
        catch
        {
            // If DB is unavailable, report 0 — the health warning about the DB
            // itself will come from other checks.
        }

        // V1: single-token list — V2 will expand to multiple tokens.
        var snapshot = new TokenHealthSnapshot(
            Status: tokenResponse.Status,
            PinSecretFileConfigured: tokenResponse.PinSecretFileConfigured,
            PinSecretFileExists: tokenResponse.PinSecretFileExists,
            PinSecretFileReadable: tokenResponse.PinSecretFileReadable,
            PinSecretFileOwnerOnly: tokenResponse.PinSecretFileOwnerOnly,
            PinSecretFileHasContent: tokenResponse.PinSecretFileHasContent,
            SoftLockedKeyCount: softLockedCount,
            EndpointReachable: endpointReachable,
            UnreachableMessage: unreachableMessage,
            JsignAvailable: tokenResponse.Tools?.JsignAvailable ?? false,
            VerificationAvailable: tokenResponse.Tools?.VerificationAvailable ?? false,
            TimestampReachable: tokenResponse.TimestampReachable,
            TimestampUrl: tokenResponse.TimestampUrl,
            TimestampError: tokenResponse.TimestampError,
            Pkcs11Module: tokenResponse.Pkcs11Module,
            Token: tokenResponse.Token,
            SigningReadiness: tokenResponse.SigningReadiness,
            PinStorageMode: tokenResponse.PinStorageMode,
            EncryptedPinBlobPresent: tokenResponse.EncryptedPinBlobPresent,
            PinZeroized: tokenResponse.PinZeroized,
            SwapActive: tokenResponse.SwapActive,
            PinPersistenceEnabled: tokenResponse.PinPersistenceEnabled,
            PinLifecycleReason: tokenResponse.PinLifecycleReason,
            TokenRegistered: tokenResponse.RegisteredTokenId.HasValue);

        return new[] { snapshot };
    }
}
