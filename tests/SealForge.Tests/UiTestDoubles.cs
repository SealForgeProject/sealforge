using System.Net;
using System.Net.Http.Json;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Tests;

internal sealed class UiAdminAuthorizationService : IAdminActionAuthorizationService
{
    public AdminActionAuthorization Current { get; set; } = new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = true,
        AdminUserId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    };

    public Task<AdminActionAuthorization> GetCurrentAsync() => Task.FromResult(Current);
}

internal sealed class UiAuditService : IAuditService
{
    public List<AuditRecord> AuditRecords { get; } = [];

    public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
    {
        AuditRecords.Add(record);
        return Task.CompletedTask;
    }

    public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
}

internal sealed class UiHealthWarningService : IHealthWarningService
{
    public Task<List<HealthWarning>> GetWarningsAsync() => Task.FromResult(new List<HealthWarning>());
}

internal sealed class UiTokenConfigurationService : ITokenConfigurationService
{
    public TokenRegistration? Registration { get; set; }

    public List<TokenOperationalSettings> SettingsUpdates { get; } = [];

    public Task<TokenRegistration?> GetRegistrationAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(Registration);

    public Task<TokenConfigurationResult> RegisterAsync(
        TokenSlotInfo token,
        TokenOperationalSettings settings,
        EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default)
    {
        Registration = new TokenRegistration(
            Guid.NewGuid(),
            token.SlotId,
            token.Label ?? string.Empty,
            token.SourceLib,
            token.Serial ?? string.Empty,
            token.Manufacturer ?? string.Empty,
            settings.TimestampUrl,
            settings.PinPersist,
            token.Certificates ?? [],
            settings.PinSingleUse);
        return Task.FromResult(TokenConfigurationResult.Success());
    }

    public Task<TokenConfigurationResult> UpdateSettingsAsync(Guid expectedRegistrationId,
        TokenOperationalSettings originalSettings, TokenOperationalSettings settings,
        CancellationToken cancellationToken = default)
    {
        SettingsUpdates.Add(settings);
        if (Registration is { } registration)
        {
            Registration = registration with
            {
                TimestampUrl = settings.TimestampUrl,
                PinPersist = settings.PinPersist,
                PinSingleUse = settings.PinSingleUse
            };
        }
        return Task.FromResult(TokenConfigurationResult.Success());
    }

    public Task<TokenConfigurationResult> ReplacePinAsync(Guid expectedRegistrationId, EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default) => Task.FromResult(TokenConfigurationResult.Success());

    public Task<TokenConfigurationResult> RemoveAsync(Guid expectedRegistrationId,
        CancellationToken cancellationToken = default) => Task.FromResult(TokenConfigurationResult.Success());

    public Task<TokenConfigurationResult> ReEnableKeyAccessAsync(Guid keyAccessStateId,
        string confirmationPhrase, CancellationToken cancellationToken = default)
        => Task.FromResult(TokenConfigurationResult.Success());
}

internal sealed class UiSigningPermissionAuthorizationService : ISigningPermissionAuthorizationService
{
    public SigningPermissionDecision Decision { get; set; } = SigningPermissionDecision.Denied();

    public Task<SigningPermissionDecision> AuthorizeAsync(
        Guid assignmentId,
        Guid? userId,
        Guid? apiClientId,
        CancellationToken cancellationToken = default)
        => Task.FromResult(Decision);

    public Task<SigningPermissionDecision> AuthorizeJobAsync(
        SigningJob job,
        CancellationToken cancellationToken = default)
        => Task.FromResult(Decision);
}

internal sealed class UiRuntimeConfigurationService : IRuntimeConfigurationService
{
    public RuntimeConfigurationSnapshot Current { get; private set; } = RuntimeConfigurationSnapshot.Defaults;

    public Task<RuntimeConfigurationSnapshot> RefreshAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(Current);

    public Task<RuntimeConfigurationChange> SetValueAsync(
        string key,
        string value,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new RuntimeConfigurationChange(key, string.Empty, value, true));
}

internal sealed class UiUserManagementService : IUserManagementService
{
    public Task<UserManagementResult> DeleteAsync(Guid targetUserId, CancellationToken cancellationToken = default)
        => Task.FromResult(UserManagementResult.Failure("Not exercised by this render test."));

    public Task<UserManagementResult> ResetMfaAsync(Guid targetUserId, CancellationToken cancellationToken = default)
        => Task.FromResult(UserManagementResult.Failure("Not exercised by this render test."));

    public Task<UserManagementResult> SetEnabledAsync(
        Guid targetUserId,
        bool enabled,
        CancellationToken cancellationToken = default)
        => Task.FromResult(UserManagementResult.Success(true));

    public Task<UserManagementResult> SetAdminRoleAsync(
        Guid targetUserId,
        bool isAdmin,
        CancellationToken cancellationToken = default)
        => Task.FromResult(UserManagementResult.Success(true));

    public Task<UserManagementResult> UpdateUserAsync(
        Guid targetUserId,
        string displayName,
        string? username,
        bool refreshLdapIdentity = false,
        CancellationToken cancellationToken = default)
        => Task.FromResult(UserManagementResult.Success(true));

    public Task<UserManagementResult> CreateUserAsync(
        string displayName,
        string username,
        string? initialPassword,
        bool isAdmin,
        Guid realmId,
        string? distinguishedName = null,
        CancellationToken cancellationToken = default)
        => Task.FromResult(UserManagementResult.Failure("Not exercised by this render test."));
}

internal sealed class UiLdapUserSyncService : ILdapUserSyncService
{
    public Task<LdapSyncResult> SyncRealmAsync(
        Guid realmId,
        CancellationToken cancellationToken = default)
        => Task.FromResult(LdapSyncResult.Failure(
            "LDAP directory sync is not configured in this render test."));

    public Task<LdapSyncResult> SyncUserAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
        => Task.FromResult(LdapSyncResult.Failure(
            "LDAP directory sync is not configured in this render test."));
}

internal sealed class UiLdapDirectoryService : ILdapDirectoryService
{
    public Task<LdapConnectionTestResult> TestConnectionAsync(
        AuthRealm realm,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new LdapConnectionTestResult(
            false, "LDAP is not configured in this render test."));

    public Task<LdapDirectoryResult> ResolveDistinguishedNameAsync(
        AuthRealm realm,
        string username,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new LdapDirectoryResult(
            false, "LDAP is not configured in this render test.", null));

    public Task<LdapDirectoryListResult> ListAccountsAsync(
        AuthRealm realm,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new LdapDirectoryListResult(
            false, "LDAP is not configured in this render test.", []));
}

internal sealed class UiSigningAssignmentManagementService : ISigningAssignmentManagementService
{
    public List<(Guid AssignmentId, bool Enabled)> EnabledChanges { get; } = [];
    public List<Guid> DeletedAssignments { get; } = [];

    public Task<SigningAssignmentManagementResult> CreateAsync(
        SigningAssignmentChange change,
        CancellationToken cancellationToken = default)
        => Task.FromResult(SigningAssignmentManagementResult.Success(Guid.NewGuid(), true));

    public Task<SigningAssignmentManagementResult> UpdateAsync(
        Guid assignmentId,
        SigningAssignmentChange change,
        CancellationToken cancellationToken = default)
        => Task.FromResult(SigningAssignmentManagementResult.Success(assignmentId, true));

    public Task<SigningAssignmentManagementResult> SetEnabledAsync(
        Guid assignmentId,
        bool enabled,
        CancellationToken cancellationToken = default)
    {
        EnabledChanges.Add((assignmentId, enabled));
        return Task.FromResult(SigningAssignmentManagementResult.Success(assignmentId, true));
    }

    public Task<SigningAssignmentManagementResult> DeleteAsync(
        Guid assignmentId,
        CancellationToken cancellationToken = default)
    {
        DeletedAssignments.Add(assignmentId);
        return Task.FromResult(SigningAssignmentManagementResult.Success(assignmentId, true));
    }
}

internal sealed class UiPasswordResetRateLimiter : IPasswordResetRateLimiter
{
    public bool IsConsumeAllowed(string ip) => true;
    public PasswordResetRateLimitStatus RecordFailedConsume(string ip) => new(false, TimeSpan.Zero, 1, false);
    public void RecordSuccessfulConsume(string ip) { }
    public bool IsGenerateAllowed(string ip) => true;
    public PasswordResetRateLimitStatus RecordCodeGeneration(string ip) => new(false, TimeSpan.Zero, 1, false);
    public IReadOnlyList<PasswordResetBlockedEntry> GetAllEntries() => [];
    public void Unlock(string ip, PasswordResetLimitType type) { }
}

internal sealed class UiArtifactStorage : IArtifactStorage
{
    public List<string> DeletedArtifactReferences { get; } = [];
    public List<string> PreparedFilePaths { get; } = [];
    public string? ProcessingPathOverride { get; set; }

    public Task<string> StoreAsync(string sourcePath, string category, CancellationToken cancellationToken = default)
        => Task.FromResult("artifact-reference");

    public async Task<string> StoreInputAsync(Stream stream, string fileName, CancellationToken cancellationToken = default)
    {
        await stream.CopyToAsync(Stream.Null, cancellationToken);
        return "artifact-reference";
    }

    public Task<string> PrepareForProcessingAsync(string artifactReference, CancellationToken cancellationToken = default)
    {
        if (ProcessingPathOverride is { } overridePath)
            return Task.FromResult(overridePath);

        var path = Path.GetTempFileName();
        PreparedFilePaths.Add(path);
        return Task.FromResult(path);
    }

    public Task<Stream> RetrieveAsync(string artifactReference, CancellationToken cancellationToken = default)
        => Task.FromResult<Stream>(new MemoryStream());

    public Task DeleteAsync(string artifactReference, CancellationToken cancellationToken = default)
    {
        DeletedArtifactReferences.Add(artifactReference);
        return Task.CompletedTask;
    }

    public Task DeleteInputAsync(string inputPath, CancellationToken cancellationToken = default)
        => Task.CompletedTask;

    public Task<long> GetAvailableFreeSpaceAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(long.MaxValue);
}

internal sealed class UiArtifactTypeDetector : IArtifactTypeDetector
{
    public Func<string, Stream, CancellationToken, Task<ArtifactTypeDetectionResult>>? DetectOverride { get; set; }

    public Task<ArtifactTypeDetectionResult> DetectAsync(
        string fileName,
        Stream contentStream,
        CancellationToken cancellationToken = default)
        => DetectOverride?.Invoke(fileName, contentStream, cancellationToken)
            ?? Task.FromResult(ArtifactTypeDetectionResult.Success(
                string.Equals(Path.GetExtension(fileName), ".nupkg", StringComparison.OrdinalIgnoreCase)
                    ? ArtifactType.Nupkg
                    : ArtifactType.Exe));
}

internal sealed class UiTotpVerificationService : ITotpVerificationService
{
    public TotpVerificationResult VerifyEnrollmentCode(string base32Secret, string totpCode)
        => new(TotpVerificationOutcome.InvalidCode, null);

    public Task<TotpVerificationResult> VerifyAndConsumeAsync(
        Guid mfaStateId,
        string totpCode,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new TotpVerificationResult(TotpVerificationOutcome.InvalidCode, null));
}

internal sealed class UiNotificationService : SealForge.Web.Services.INotificationService
{
    public IReadOnlyList<SealForge.Web.Services.NotificationItem> Notifications { get; } = [];
    public int UnreadCount => 0;
    public event Action? ReadStateChanged { add { } remove { } }
    public Task RefreshAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    public Task<(IReadOnlyList<SealForge.Web.Services.NotificationItem> Items, int Total)> GetHistoryAsync(
        int offset,
        int limit,
        CancellationToken cancellationToken = default,
        string? searchText = null,
        bool? isRead = null,
        DateTimeOffset? fromUtc = null,
        DateTimeOffset? toUtc = null) => Task.FromResult((Notifications, 0));
    public Task<bool> SetReadAsync(Guid notificationId, bool isRead, CancellationToken cancellationToken = default) => Task.FromResult(false);
    public Task MarkAllAsReadAsync(SealForge.Web.Services.NotificationFilter? filter = null, CancellationToken cancellationToken = default) => Task.CompletedTask;
    public Task<int> DismissAsync(
        IReadOnlyCollection<Guid>? notificationIds,
        SealForge.Web.Services.NotificationFilter? filter = null,
        CancellationToken cancellationToken = default) => Task.FromResult(0);
}

internal sealed class UiHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;

    public UiHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage>? handler = null)
    {
        _handler = handler ?? (_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
    }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
        => Task.FromResult(_handler(request));

    public static UiHttpMessageHandler ForStatus(HardwareTokenStatusResponse status)
        => new(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(status)
        });
}

internal static class UiTestData
{
    /// <summary>
    /// Current worker contract: full certificate inventory plus structured
    /// component state, and the DB token registration identity.
    /// </summary>
    public static HardwareTokenStatusResponse DetectedToken() => new(
        HardwareTokenStatus.Detected,
        ModuleConfigured: true,
        ModuleAvailable: true,
        ConfigurationComplete: true,
        TokenDetected: true,
        TokenLabel: "Test token",
        TokenSerialNumber: "SERIAL-001",
        TokenCertificateThumbprints: ["ABC123"],
        PinSecretFileConfigured: true,
        PinSecretFileExists: true,
        PinSecretFileReadable: true,
        PinSecretFileOwnerOnly: true,
        PinSecretFileHasContent: true,
        Message: "Token ready",
        CheckedAtUtc: DateTimeOffset.UtcNow,
        PinConfigured: true,
        PinStorageMode: "encrypted-blob",
        EncryptedPinBlobPresent: true,
        PinPersistenceEnabled: true,
        ToolsReady: true,
        TimestampReachable: true,
        TimestampUrl: "https://tsa.example.test/timestamp",
        Pkcs11Module: new Pkcs11ModuleStatus(Pkcs11ModuleState.Loaded, null, null),
        Token: new HardwareTokenDetails(
            HardwareTokenState.TokenPresent, "Test token", "SERIAL-001", null),
        SigningReadiness: new SigningReadinessStatus(
            SigningReadinessState.Ready, null, null),
        RegisteredTokenId: RegisteredTokenId);

    /// <summary>Stable fake DB registration identity for UI tests.</summary>
    public static Guid RegisteredTokenId { get; } = Guid.Parse("cccccccc-cccc-cccc-cccc-cccccccccccc");
}

internal sealed class UiApiClientRateLimitAdministration : IApiClientRateLimitAdministration
{
    private readonly List<BlockedApiClientRateLimit> _entries;

    public UiApiClientRateLimitAdministration(
        IEnumerable<BlockedApiClientRateLimit>? entries = null)
    {
        _entries = entries?.ToList() ?? [];
    }

    public List<(Guid ApiClientId, AuditRecord Audit)> Unlocks { get; } = [];

    public Task<IReadOnlyList<BlockedApiClientRateLimit>> GetBlockedEntriesAsync(
        CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<BlockedApiClientRateLimit>>(_entries.ToList());

    public Task UnlockAsync(
        Guid apiClientId,
        AuditRecord auditRecord,
        CancellationToken cancellationToken = default)
    {
        Unlocks.Add((apiClientId, auditRecord));
        _entries.RemoveAll(entry => entry.ApiClientId == apiClientId);
        return Task.CompletedTask;
    }
}

internal sealed class UiClientIpAccessor : IClientIpAccessor
{
    public string? ClientIp => "127.0.0.1";
}

/// <summary>
/// Records administrative rate-limit unlocks instead of touching durable
/// storage; the real durability path is covered by the persistence tests.
/// </summary>
internal sealed class UiRateLimitBlockPersistence : IRateLimitBlockPersistence
{
    public List<(RateLimitKind Kind, string Key, AuditRecord Audit)> Unlocks { get; } = [];

    public Task HydrateAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task PersistNewBlocksAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task ClearAfterSuccessAsync(
        IReadOnlyCollection<RateLimitBlockKey> blocks,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    public Task UnlockAsync(
        RateLimitKind kind,
        string key,
        AuditRecord auditRecord,
        CancellationToken cancellationToken = default)
    {
        Unlocks.Add((kind, key, auditRecord));
        return Task.CompletedTask;
    }
}
