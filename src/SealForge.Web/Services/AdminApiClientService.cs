using System.Net;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;

namespace SealForge.Web.Services;

public sealed record ApiClientSettingsUpdateResult(
    bool Succeeded,
    bool Changed,
    string? Error,
    bool Conflict = false)
{
    public static ApiClientSettingsUpdateResult Success(bool changed) => new(true, changed, null);

    public static ApiClientSettingsUpdateResult Failure(string error, bool conflict = false) =>
        new(false, false, error, conflict);
}

/// <summary>
/// Partial client settings update. Only changed fields are sent; expected
/// values are the form's loaded values and guard against overwriting another
/// administrator's edit in the same field. Null values on changed fields mean
/// an intentional clear/inherit.
/// </summary>
public sealed record ApiClientSettingsPatch(
    bool NameChanged = false,
    string? Name = null,
    bool ScopesChanged = false,
    string? Scopes = null,
    bool ExpiryChanged = false,
    DateTimeOffset? ExpiresAt = null,
    bool IpAllowlistChanged = false,
    string? IpAllowlist = null,
    bool RateLimitChanged = false,
    int? RequestsPerMinuteOverride = null,
    string? ExpectedName = null,
    string? ExpectedScopes = null,
    DateTimeOffset? ExpectedExpiresAt = null,
    string? ExpectedIpAllowlist = null,
    int? ExpectedRequestsPerMinuteOverride = null,
    Guid? ExpectedOwnerUserId = null,
    bool OwnerChanged = false,
    Guid? OwnerUserId = null);

/// <summary>
/// Admin service for managing API clients — create, disable/enable, rotate keys.
/// All operations require admin authorization and are audited.
/// </summary>
public sealed class AdminApiClientService
{
    private const string AuthorizationError =
        "A fresh MFA-authenticated administrator session is required.";
    public const string OwnerAssignmentError =
        "Owner could not be assigned. Select an enabled owner and try again.";

    private readonly SealForgeDbContext _db;
    private readonly IApiKeyCredentialService _credentialService;
    private readonly IAdminActionAuthorizationService _authorizationService;
    private readonly ISessionAuthorizationGuard _sessionGuard;
    private readonly IAuditService _auditService;

    public AdminApiClientService(
        SealForgeDbContext db,
        IApiKeyCredentialService credentialService,
        IAdminActionAuthorizationService authorizationService,
        ISessionAuthorizationGuard sessionGuard,
        IAuditService auditService)
    {
        _db = db;
        _credentialService = credentialService;
        _authorizationService = authorizationService;
        _sessionGuard = sessionGuard;
        _auditService = auditService;
    }

    /// <summary>
    /// Creates a new API client with a generated key.
    /// Returns the plaintext key — this is the ONLY time it is available.
    /// </summary>
    public Task<(ApiClient Client, string PlaintextKey)?> CreateAsync(
        string name,
        Guid ownerUserId,
        string? scopes,
        DateTimeOffset? expiresAt,
        string? ipAllowlist,
        CancellationToken cancellationToken = default)
        => CreateAsync(
            name,
            ownerUserId,
            scopes,
            expiresAt,
            ipAllowlist,
            requestsPerMinuteOverride: null,
            cancellationToken);

    public async Task<(ApiClient Client, string PlaintextKey)?> CreateAsync(
        string name,
        Guid ownerUserId,
        string? scopes,
        DateTimeOffset? expiresAt,
        string? ipAllowlist,
        int? requestsPerMinuteOverride,
        CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            "ApiClientManagement", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        if (!guardResult.IsAuthorized)
            return null;

        var authFailure = await AuthorizeAsync(cancellationToken);
        if (authFailure != null)
            return null;

        if (!await IsEligibleOwnerAsync(ownerUserId, cancellationToken))
            return null;

        if (!TryValidateRateLimitOverride(requestsPerMinuteOverride, out var normalizedRateLimit, out _) ||
            !TryNormalizeScopes(scopes, out var normalizedScopes, out _) ||
            !TryNormalizeIpAllowlist(ipAllowlist, out var normalizedIpAllowlist, out _))
        {
            return null;
        }

        var result = _credentialService.CreateKey(name, normalizedScopes);
        var client = result.Client;
        client.AssignOwner(ownerUserId);

        client.SetExpiry(expiresAt);
        client.SetIpAllowlist(normalizedIpAllowlist);
        client.SetRequestsPerMinuteOverride(normalizedRateLimit);

        _db.ApiClients.Add(client);

        var adminUserId = await GetAdminUserIdAsync();
        await SaveWithAuditAsync(new AuditRecord(
            "ApiClientManagement",
            AuditEventTypes.ApiClientCreated,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?>
            {
                ["ApiClientId"] = client.Id,
                ["ApiClientName"] = name,
                ["OwnerUserId"] = ownerUserId,
                ["HasScopes"] = !string.IsNullOrWhiteSpace(normalizedScopes),
                ["HasExpiry"] = expiresAt.HasValue,
                ["HasIpAllowlist"] = !string.IsNullOrWhiteSpace(normalizedIpAllowlist),
                ["RequestsPerMinuteOverride"] = normalizedRateLimit
            }),
            cancellationToken);

        return (client, result.PlaintextKey);
    }

    /// <summary>
    /// Disables an API client. Returns true if the state changed.
    /// </summary>
    public async Task<bool> DisableAsync(Guid clientId, CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            "ApiClientManagement", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        if (!guardResult.IsAuthorized)
            return false;

        var authFailure = await AuthorizeAsync(cancellationToken);
        if (authFailure != null)
            return false;

        var client = await _db.ApiClients
            .SingleOrDefaultAsync(c => c.Id == clientId && c.DeletedAt == null, cancellationToken);
        if (client == null || !client.Enabled)
            return false;

        client.Disable();
        await _db.SaveChangesAsync(cancellationToken);

        var adminUserId = await GetAdminUserIdAsync();
        await _auditService.RecordAuditAsync(new AuditRecord(
            "ApiClientManagement",
            AuditEventTypes.ApiClientDisabled,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?>
            {
                ["ApiClientId"] = clientId,
                ["ApiClientName"] = client.Name
            }),
            cancellationToken);

        return true;
    }

    /// <summary>
    /// Enables an API client. Returns true if the state changed.
    /// </summary>
    public async Task<bool> EnableAsync(Guid clientId, CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            "ApiClientManagement", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        if (!guardResult.IsAuthorized)
            return false;

        var authFailure = await AuthorizeAsync(cancellationToken);
        if (authFailure != null)
            return false;

        var client = await _db.ApiClients
            .SingleOrDefaultAsync(c => c.Id == clientId && c.DeletedAt == null, cancellationToken);
        if (client == null || client.Enabled)
            return false;

        client.Enable();
        await _db.SaveChangesAsync(cancellationToken);

        var adminUserId = await GetAdminUserIdAsync();
        await _auditService.RecordAuditAsync(new AuditRecord(
            "ApiClientManagement",
            AuditEventTypes.ApiClientEnabled,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?>
            {
                ["ApiClientId"] = clientId,
                ["ApiClientName"] = client.Name
            }),
            cancellationToken);

        return true;
    }

    /// <summary>
    /// Assigns the accountable owner for an existing client. This is metadata
    /// only and never changes the client's enabled state or permissions.
    /// </summary>
    public async Task<bool> AssignOwnerAsync(
        Guid clientId,
        Guid ownerUserId,
        CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            "ApiClientManagement", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        if (!guardResult.IsAuthorized)
            return false;

        var authFailure = await AuthorizeAsync(cancellationToken);
        if (authFailure != null)
            return false;

        if (!await IsEligibleOwnerAsync(ownerUserId, cancellationToken))
            return false;

        var client = await _db.ApiClients
            .SingleOrDefaultAsync(c => c.Id == clientId && c.DeletedAt == null, cancellationToken);
        if (client == null || client.OwnerUserId == ownerUserId)
            return false;

        var previousOwnerUserId = client.OwnerUserId;
        client.AssignOwner(ownerUserId);
        await _db.SaveChangesAsync(cancellationToken);

        var adminUserId = await GetAdminUserIdAsync();
        await _auditService.RecordAuditAsync(new AuditRecord(
            "ApiClientManagement",
            AuditEventTypes.ApiClientOwnerAssigned,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?>
            {
                ["ApiClientId"] = clientId,
                ["ApiClientName"] = client.Name,
                ["PreviousOwnerUserId"] = previousOwnerUserId,
                ["OwnerUserId"] = ownerUserId
            }),
            cancellationToken);

        return true;
    }

    /// <summary>
    /// Updates the scopes, expiry and IP allowlist of an existing client.
    /// Validation is fail-closed: unknown scopes and malformed IP entries are
    /// rejected instead of being silently stored.
    /// </summary>
    public Task<ApiClientSettingsUpdateResult> UpdateSettingsAsync(
        Guid clientId,
        string? scopes,
        DateTimeOffset? expiresAt,
        string? ipAllowlist,
        CancellationToken cancellationToken = default)
        => UpdateSettingsCoreAsync(
            clientId,
            name: null,
            scopes,
            expiresAt,
            ipAllowlist,
            updateRateLimit: false,
            requestsPerMinuteOverride: null,
            cancellationToken);

    public Task<ApiClientSettingsUpdateResult> UpdateSettingsAsync(
        Guid clientId,
        string? scopes,
        DateTimeOffset? expiresAt,
        string? ipAllowlist,
        int? requestsPerMinuteOverride,
        CancellationToken cancellationToken = default)
        => UpdateSettingsCoreAsync(
            clientId,
            name: null,
            scopes,
            expiresAt,
            ipAllowlist,
            updateRateLimit: true,
            requestsPerMinuteOverride,
            cancellationToken);

    public Task<ApiClientSettingsUpdateResult> UpdateSettingsAsync(
        Guid clientId,
        string? name,
        string? scopes,
        DateTimeOffset? expiresAt,
        string? ipAllowlist,
        CancellationToken cancellationToken = default)
        => UpdateSettingsCoreAsync(
            clientId,
            name,
            scopes,
            expiresAt,
            ipAllowlist,
            updateRateLimit: false,
            requestsPerMinuteOverride: null,
            cancellationToken);

    public Task<ApiClientSettingsUpdateResult> UpdateSettingsAsync(
        Guid clientId,
        string? name,
        string? scopes,
        DateTimeOffset? expiresAt,
        string? ipAllowlist,
        int? requestsPerMinuteOverride,
        CancellationToken cancellationToken = default)
        => UpdateSettingsCoreAsync(
            clientId,
            name,
            scopes,
            expiresAt,
            ipAllowlist,
            updateRateLimit: true,
            requestsPerMinuteOverride,
            cancellationToken);

    public async Task<ApiClientSettingsUpdateResult> UpdateSettingsAsync(
        Guid clientId,
        ApiClientSettingsPatch patch,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(patch);

        var guardResult = await _sessionGuard.AuthorizeAsync(
            "ApiClientManagement", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        if (!guardResult.IsAuthorized)
            return ApiClientSettingsUpdateResult.Failure(AuthorizationError);

        var authFailure = await AuthorizeAsync(cancellationToken);
        if (authFailure != null)
            return ApiClientSettingsUpdateResult.Failure(authFailure);

        string? normalizedName = null;
        if (patch.NameChanged)
        {
            normalizedName = patch.Name?.Trim();
            if (string.IsNullOrWhiteSpace(normalizedName) || normalizedName.Length > 255)
                return ApiClientSettingsUpdateResult.Failure(
                    "Client name is required and must not exceed 255 characters.");
        }

        string? normalizedScopes = null;
        if (patch.ScopesChanged &&
            !TryNormalizeScopes(patch.Scopes, out normalizedScopes, out var scopeError))
            return ApiClientSettingsUpdateResult.Failure(scopeError!);

        string? normalizedIpAllowlist = null;
        if (patch.IpAllowlistChanged &&
            !TryNormalizeIpAllowlist(patch.IpAllowlist, out normalizedIpAllowlist, out var ipError))
            return ApiClientSettingsUpdateResult.Failure(ipError!);

        if (patch.RateLimitChanged &&
            !TryValidateRateLimitOverride(patch.RequestsPerMinuteOverride, out _, out var rateLimitError))
            return ApiClientSettingsUpdateResult.Failure(rateLimitError!);

        if (patch.OwnerChanged &&
            (patch.OwnerUserId is not Guid requestedOwnerId || requestedOwnerId == Guid.Empty))
            return ApiClientSettingsUpdateResult.Failure(OwnerAssignmentError);

        await using var transaction = _db.Database.IsRelational()
            ? await _db.Database.BeginTransactionAsync(cancellationToken)
            : null;
        try
        {
            if (_db.Database.ProviderName == "Npgsql.EntityFrameworkCore.PostgreSQL")
            {
                // Serialize patches on the client row so the expected-value
                // checks and the write are one atomic decision per field.
                await _db.Database.ExecuteSqlInterpolatedAsync(
                    $"SELECT 1 FROM api_clients WHERE \"Id\" = {clientId} AND \"DeletedAt\" IS NULL FOR UPDATE",
                    cancellationToken);
                if (patch.OwnerChanged)
                {
                    await _db.Database.ExecuteSqlInterpolatedAsync(
                        $"SELECT 1 FROM users WHERE \"Id\" = {patch.OwnerUserId!.Value} AND \"Enabled\" = TRUE FOR SHARE",
                        cancellationToken);
                }
            }

            var current = await _db.ApiClients.AsNoTracking()
                .SingleOrDefaultAsync(c => c.Id == clientId && c.DeletedAt == null, cancellationToken);
            if (current == null)
                return ApiClientSettingsUpdateResult.Failure("Client not found.");

            var conflict =
                (patch.NameChanged && !string.Equals(current.Name, patch.ExpectedName, StringComparison.Ordinal)) ||
                (patch.ScopesChanged && !string.Equals(current.Scopes, patch.ExpectedScopes, StringComparison.Ordinal)) ||
                (patch.ExpiryChanged && current.ExpiresAt != patch.ExpectedExpiresAt) ||
                (patch.IpAllowlistChanged && !string.Equals(current.IpAllowlist, patch.ExpectedIpAllowlist, StringComparison.Ordinal)) ||
                (patch.RateLimitChanged && current.RequestsPerMinuteOverride != patch.ExpectedRequestsPerMinuteOverride) ||
                (patch.OwnerChanged && current.OwnerUserId != patch.ExpectedOwnerUserId);
            if (conflict)
            {
                return ApiClientSettingsUpdateResult.Failure(
                    "Client settings changed by another administrator. Reload and try again.",
                    conflict: true);
            }

            var nameChanged = patch.NameChanged &&
                !string.Equals(current.Name, normalizedName, StringComparison.Ordinal);
            var scopesChanged = patch.ScopesChanged &&
                !string.Equals(current.Scopes, normalizedScopes, StringComparison.Ordinal);
            var expiryChanged = patch.ExpiryChanged && current.ExpiresAt != patch.ExpiresAt;
            var ipChanged = patch.IpAllowlistChanged &&
                !string.Equals(current.IpAllowlist, normalizedIpAllowlist, StringComparison.Ordinal);
            var rateLimitChanged = patch.RateLimitChanged &&
                current.RequestsPerMinuteOverride != patch.RequestsPerMinuteOverride;
            var settingsChanged = nameChanged || scopesChanged || expiryChanged || ipChanged || rateLimitChanged;
            var ownerChanged = patch.OwnerChanged && current.OwnerUserId != patch.OwnerUserId;
            if (!settingsChanged && !ownerChanged)
                return ApiClientSettingsUpdateResult.Success(false);

            if (ownerChanged && !await IsEligibleOwnerAsync(patch.OwnerUserId!.Value, cancellationToken))
                return ApiClientSettingsUpdateResult.Failure(OwnerAssignmentError);

            // Reload any row already tracked by the circuit-scoped context;
            // only this patch's changed fields are written.
            var client = await _db.ApiClients
                .SingleAsync(c => c.Id == clientId && c.DeletedAt == null, cancellationToken);
            await _db.Entry(client).ReloadAsync(cancellationToken);
            var oldName = client.Name;
            var previousOwnerUserId = client.OwnerUserId;
            if (nameChanged)
                client.Rename(normalizedName!);
            if (scopesChanged)
                client.SetScopes(normalizedScopes);
            if (expiryChanged)
                client.SetExpiry(patch.ExpiresAt);
            if (ipChanged)
                client.SetIpAllowlist(normalizedIpAllowlist);
            if (rateLimitChanged)
                client.SetRequestsPerMinuteOverride(patch.RequestsPerMinuteOverride);
            if (ownerChanged)
                client.AssignOwner(patch.OwnerUserId!.Value);
            await _db.SaveChangesAsync(cancellationToken);

            var adminUserId = await GetAdminUserIdAsync();
            if (settingsChanged)
            {
                await _auditService.RecordAuditAsync(new AuditRecord(
                    "ApiClientManagement",
                    AuditEventTypes.ApiClientSettingsUpdated,
                    AuditOutcomes.Success,
                    AuditActorTypes.AdminUser,
                    ActorUserId: adminUserId,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["ApiClientId"] = clientId,
                        ["ApiClientName"] = client.Name,
                        ["OldName"] = oldName,
                        ["NewName"] = client.Name,
                        ["NameChanged"] = nameChanged,
                        ["ScopesChanged"] = scopesChanged,
                        ["ExpiryChanged"] = expiryChanged,
                        ["IpAllowlistChanged"] = ipChanged,
                        ["HasScopes"] = !string.IsNullOrWhiteSpace(client.Scopes),
                        ["HasExpiry"] = client.ExpiresAt.HasValue,
                        ["HasIpAllowlist"] = !string.IsNullOrWhiteSpace(client.IpAllowlist),
                        ["RequestsPerMinuteOverride"] = client.RequestsPerMinuteOverride,
                        ["RateLimitOverrideChanged"] = rateLimitChanged
                    }),
                    cancellationToken);
            }
            if (ownerChanged)
            {
                await _auditService.RecordAuditAsync(new AuditRecord(
                    "ApiClientManagement",
                    AuditEventTypes.ApiClientOwnerAssigned,
                    AuditOutcomes.Success,
                    AuditActorTypes.AdminUser,
                    ActorUserId: adminUserId,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["ApiClientId"] = clientId,
                        ["ApiClientName"] = client.Name,
                        ["PreviousOwnerUserId"] = previousOwnerUserId,
                        ["OwnerUserId"] = patch.OwnerUserId
                    }),
                    cancellationToken);
            }
            if (transaction is not null)
                await transaction.CommitAsync(cancellationToken);

            return ApiClientSettingsUpdateResult.Success(true);
        }
        catch
        {
            if (transaction is not null)
            {
                try
                {
                    await transaction.RollbackAsync(CancellationToken.None);
                }
                catch
                {
                }
            }
            _db.ChangeTracker.Clear();
            throw;
        }
    }

    private async Task<ApiClientSettingsUpdateResult> UpdateSettingsCoreAsync(
        Guid clientId,
        string? name,
        string? scopes,
        DateTimeOffset? expiresAt,
        string? ipAllowlist,
        bool updateRateLimit,
        int? requestsPerMinuteOverride,
        CancellationToken cancellationToken)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            "ApiClientManagement", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        if (!guardResult.IsAuthorized)
            return ApiClientSettingsUpdateResult.Failure(AuthorizationError);

        var authFailure = await AuthorizeAsync(cancellationToken);
        if (authFailure != null)
            return ApiClientSettingsUpdateResult.Failure(authFailure);

        var normalizedName = name?.Trim();
        if (name is not null &&
            (string.IsNullOrWhiteSpace(normalizedName) || normalizedName.Length > 255))
        {
            return ApiClientSettingsUpdateResult.Failure(
                "Client name is required and must not exceed 255 characters.");
        }

        if (updateRateLimit &&
            !TryValidateRateLimitOverride(requestsPerMinuteOverride, out _, out var rateLimitError))
            return ApiClientSettingsUpdateResult.Failure(rateLimitError!);

        if (!TryNormalizeScopes(scopes, out var normalizedScopes, out var scopeError))
            return ApiClientSettingsUpdateResult.Failure(scopeError!);

        if (!TryNormalizeIpAllowlist(ipAllowlist, out var normalizedIpAllowlist, out var ipError))
            return ApiClientSettingsUpdateResult.Failure(ipError!);

        var client = await _db.ApiClients
            .SingleOrDefaultAsync(c => c.Id == clientId && c.DeletedAt == null, cancellationToken);
        if (client == null)
            return ApiClientSettingsUpdateResult.Failure("Client not found.");

        var normalizedRateLimit = updateRateLimit
            ? requestsPerMinuteOverride
            : client.RequestsPerMinuteOverride;
        var nameChanged = normalizedName is not null &&
            !string.Equals(client.Name, normalizedName, StringComparison.Ordinal);
        var rateLimitChanged = client.RequestsPerMinuteOverride != normalizedRateLimit;
        var changed = nameChanged ||
            rateLimitChanged ||
            !string.Equals(client.Scopes, normalizedScopes, StringComparison.Ordinal) ||
            client.ExpiresAt != expiresAt ||
            !string.Equals(client.IpAllowlist, normalizedIpAllowlist, StringComparison.Ordinal);
        if (!changed)
            return ApiClientSettingsUpdateResult.Success(false);

        var oldName = client.Name;
        if (nameChanged)
            client.Rename(normalizedName!);
        client.SetScopes(normalizedScopes);
        client.SetExpiry(expiresAt);
        client.SetIpAllowlist(normalizedIpAllowlist);
        if (updateRateLimit)
            client.SetRequestsPerMinuteOverride(normalizedRateLimit);
        await _db.SaveChangesAsync(cancellationToken);

        var adminUserId = await GetAdminUserIdAsync();
        await _auditService.RecordAuditAsync(new AuditRecord(
            "ApiClientManagement",
            AuditEventTypes.ApiClientSettingsUpdated,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?>
            {
                ["ApiClientId"] = clientId,
                ["ApiClientName"] = client.Name,
                ["OldName"] = oldName,
                ["NewName"] = client.Name,
                ["NameChanged"] = nameChanged,
                ["HasScopes"] = !string.IsNullOrWhiteSpace(normalizedScopes),
                ["HasExpiry"] = expiresAt.HasValue,
                ["HasIpAllowlist"] = !string.IsNullOrWhiteSpace(normalizedIpAllowlist),
                ["RequestsPerMinuteOverride"] = normalizedRateLimit,
                ["RateLimitOverrideChanged"] = rateLimitChanged
            }),
            cancellationToken);

        return ApiClientSettingsUpdateResult.Success(true);
    }

    /// <summary>
    /// Soft-deletes the client: revokes its key, disables access and archives the
    /// row so audit and permission/job history remain resolvable.
    /// </summary>
    public async Task<bool> DeleteAsync(Guid clientId, CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            "ApiClientManagement", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        if (!guardResult.IsAuthorized)
            return false;

        var authFailure = await AuthorizeAsync(cancellationToken);
        if (authFailure != null)
            return false;

        var client = await _db.ApiClients
            .SingleOrDefaultAsync(c => c.Id == clientId && c.DeletedAt == null, cancellationToken);
        if (client == null)
            return false;

        var wasEnabled = client.Enabled;
        client.Delete();
        await _db.SaveChangesAsync(cancellationToken);

        var adminUserId = await GetAdminUserIdAsync();
        await _auditService.RecordAuditAsync(new AuditRecord(
            "ApiClientManagement",
            AuditEventTypes.ApiClientDeleted,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?>
            {
                ["ApiClientId"] = clientId,
                ["ApiClientName"] = client.Name,
                ["WasEnabled"] = wasEnabled
            }),
            cancellationToken);

        return true;
    }

    /// <summary>
    /// Rotates the API key for an existing client.
    /// Returns the new plaintext key — this is the ONLY time it is available.
    /// </summary>
    public async Task<(ApiClient Client, string PlaintextKey)?> RotateKeyAsync(
        Guid clientId,
        CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            "ApiClientManagement", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        if (!guardResult.IsAuthorized)
            return null;

        var authFailure = await AuthorizeAsync(cancellationToken);
        if (authFailure != null)
            return null;

        var client = await _db.ApiClients
            .SingleOrDefaultAsync(c => c.Id == clientId && c.DeletedAt == null, cancellationToken);
        if (client == null)
            return null;

        var result = _credentialService.RotateKey(client);

        var adminUserId = await GetAdminUserIdAsync();
        await SaveWithAuditAsync(new AuditRecord(
            "ApiClientManagement",
            AuditEventTypes.ApiClientKeyRotated,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?>
            {
                ["ApiClientId"] = clientId,
                ["ApiClientName"] = client.Name,
                ["NewKeyPrefix"] = result.KeyPrefix
            }),
            cancellationToken);

        return (client, result.PlaintextKey);
    }

    /// <summary>
    /// Commits the client state change and its audit row atomically. If the
    /// audit write fails, the key change rolls back so no plaintext key can
    /// exist without a corresponding audit event.
    /// </summary>
    private async Task SaveWithAuditAsync(AuditRecord record, CancellationToken cancellationToken)
    {
        await using var transaction = _db.Database.IsRelational()
            ? await _db.Database.BeginTransactionAsync(cancellationToken)
            : null;
        try
        {
            await _db.SaveChangesAsync(cancellationToken);
            await _auditService.RecordAuditAsync(record, cancellationToken);
            if (transaction is not null)
                await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            if (transaction is not null)
                await transaction.RollbackAsync(CancellationToken.None);
            _db.ChangeTracker.Clear();
            throw;
        }
    }

    private static bool TryValidateRateLimitOverride(
        int? requestsPerMinuteOverride,
        out int? normalized,
        out string? error)
    {
        normalized = requestsPerMinuteOverride;
        error = null;
        if (requestsPerMinuteOverride is null)
            return true;

        if (requestsPerMinuteOverride is < ApiClient.RequestsPerMinuteOverrideMinimum
            or > ApiClient.RequestsPerMinuteOverrideMaximum)
        {
            error = $"API traffic override must be between {ApiClient.RequestsPerMinuteOverrideMinimum} and {ApiClient.RequestsPerMinuteOverrideMaximum} requests per minute.";
            return false;
        }

        return true;
    }

    private static bool TryNormalizeScopes(string? scopes, out string? normalized, out string? error)
    {
        normalized = null;
        error = null;

        if (string.IsNullOrWhiteSpace(scopes))
            return true;

        var allowed = Enum.GetValues<ApiScope>()
            .Select(scope => scope.GetName())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var entries = scopes
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var unknown = entries.Where(entry => !allowed.Contains(entry)).ToList();
        if (unknown.Count > 0)
        {
            error = $"Unknown API scope(s): {string.Join(", ", unknown)}.";
            return false;
        }

        normalized = entries.Count == 0 ? null : string.Join(";", entries);
        return true;
    }

    private static bool TryNormalizeIpAllowlist(string? value, out string? normalized, out string? error)
    {
        normalized = null;
        error = null;

        if (string.IsNullOrWhiteSpace(value))
            return true;

        var entries = value
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var entry in entries)
        {
            if (!IPAddress.TryParse(entry, out _))
            {
                error = $"Invalid IP allowlist entry: {entry}. Use individual IPv4 or IPv6 addresses.";
                return false;
            }
        }

        normalized = entries.Length == 0 ? null : string.Join(";", entries);
        return true;
    }

    private Task<bool> IsEligibleOwnerAsync(Guid ownerUserId, CancellationToken cancellationToken)
    {
        if (ownerUserId == Guid.Empty)
            return Task.FromResult(false);

        return _db.Users.AsNoTracking().AnyAsync(
            user => user.Id == ownerUserId && user.Enabled,
            cancellationToken);
    }

    private async Task<Guid?> GetAdminUserIdAsync()
    {
        var authorization = await _authorizationService.GetCurrentAsync();
        return Guid.TryParse(authorization.AdminUserId, out var adminUserId)
            ? adminUserId
            : null;
    }

    private async Task<string?> AuthorizeAsync(CancellationToken cancellationToken)
    {
        var authorization = await _authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin ||
            !authorization.IsMfaAuthenticated ||
            !authorization.IsMfaFresh ||
            !Guid.TryParse(authorization.AdminUserId, out var adminUserId))
        {
            return AuthorizationError;
        }

        var isCurrentAdmin = await _db.Users.AsNoTracking().AnyAsync(
            user => user.Id == adminUserId && user.Enabled && user.IsAdmin,
            cancellationToken);

        return isCurrentAdmin ? null : AuthorizationError;
    }
}
