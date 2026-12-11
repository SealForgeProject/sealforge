using SealForge.Application.Dtos;

namespace SealForge.Application.Interfaces;

/// <summary>One physical registration in V1; every certificate is inventoried without a default.</summary>
public sealed record TokenRegistration(Guid Id, ulong SlotId, string TokenLabel, string SourceLib,
    string TokenSerial, string TokenManufacturer, string TimestampUrl, bool PinPersist,
    IReadOnlyList<TokenCertificateInfo> Certificates, bool PinSingleUse = false);

public sealed record TokenOperationalSettings(
    string TimestampUrl, bool PinPersist, bool PinSingleUse = false);

public sealed record TokenConfigurationResult(bool Succeeded, string? Error = null, string? Warning = null)
{
    public static TokenConfigurationResult Success() => new(true);
    public static TokenConfigurationResult Failure(string error) => new(false, error);
}

public interface ITokenConfigurationService
{
    Task<TokenRegistration?> GetRegistrationAsync(CancellationToken cancellationToken = default);
    Task<TokenConfigurationResult> RegisterAsync(TokenSlotInfo token, TokenOperationalSettings settings,
        EncryptedPinBlob encryptedPin, CancellationToken cancellationToken = default);
    Task<TokenConfigurationResult> UpdateSettingsAsync(Guid expectedRegistrationId,
        TokenOperationalSettings originalSettings, TokenOperationalSettings settings,
        CancellationToken cancellationToken = default);
    Task<TokenConfigurationResult> ReplacePinAsync(Guid expectedRegistrationId, EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default);
    Task<TokenConfigurationResult> RemoveAsync(Guid expectedRegistrationId,
        CancellationToken cancellationToken = default);
    Task<TokenConfigurationResult> ReEnableKeyAccessAsync(Guid keyAccessStateId,
        string confirmationPhrase, CancellationToken cancellationToken = default);
}
