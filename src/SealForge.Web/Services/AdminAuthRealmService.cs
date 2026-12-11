using System.Data;
using System.Globalization;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Npgsql;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

/// <summary>Form values for creating an LDAP-backed authentication realm.</summary>
public sealed record CreateLdapRealmRequest(
    string? Name,
    string? LdapServer,
    string? Port,
    string? BaseDn,
    string? BindIdentity,
    string? BindSecret,
    string? SearchFilter,
    bool Enabled = true,
    LdapTransportMode? TransportMode = null);

/// <summary>
/// Result of an LDAP realm create attempt. Field errors are keyed by form field
/// name so the page can render them inline without duplicating validation rules.
/// </summary>
public sealed record LdapRealmCreationResult(
    bool Succeeded,
    AuthRealm? Realm,
    string? Error,
    IReadOnlyDictionary<string, string> FieldErrors)
{
    private static readonly IReadOnlyDictionary<string, string> NoFieldErrors =
        new Dictionary<string, string>();

    public static LdapRealmCreationResult Success(AuthRealm realm) =>
        new(true, realm, null, NoFieldErrors);

    public static LdapRealmCreationResult Failure(string error, string? field = null) =>
        new(false, null, error, field is null
            ? NoFieldErrors
            : new Dictionary<string, string> { [field] = error });
}

/// <summary>Form values for editing an LDAP-backed authentication realm.</summary>
public sealed record EditLdapRealmRequest(
    string? Name,
    string? LdapServer,
    string? Port,
    string? BindIdentity,
    string? BindSecret,
    string? SearchFilter,
    LdapTransportMode? TransportMode = null);

/// <summary>
/// Result of an LDAP realm edit attempt. Field errors are keyed by form field
/// name so the page can render them inline without duplicating validation rules.
/// </summary>
public sealed record LdapRealmEditResult(
    bool Succeeded,
    AuthRealm? Realm,
    string? Error,
    IReadOnlyDictionary<string, string> FieldErrors)
{
    private static readonly IReadOnlyDictionary<string, string> NoFieldErrors =
        new Dictionary<string, string>();

    public static LdapRealmEditResult Success(AuthRealm realm) =>
        new(true, realm, null, NoFieldErrors);

    public static LdapRealmEditResult Failure(string error, string? field = null) =>
        new(false, null, error, field is null
            ? NoFieldErrors
            : new Dictionary<string, string> { [field] = error });
}

/// <summary>Live deletion impact for an LDAP realm.</summary>
public sealed record LdapRealmDeletionImpact(
    bool Succeeded,
    int AccountsToDelete,
    int AccountsLosingIdentity,
    string? Error)
{
    public static LdapRealmDeletionImpact Success(int accountsToDelete, int accountsLosingIdentity) =>
        new(true, accountsToDelete, accountsLosingIdentity, null);

    public static LdapRealmDeletionImpact Failure(string error) =>
        new(false, -1, -1, error);
}

/// <summary>Result of an LDAP realm deletion attempt.</summary>
public sealed record LdapRealmDeletionResult(
    bool Succeeded,
    string? Error)
{
    public static LdapRealmDeletionResult Success() =>
        new(true, null);

    public static LdapRealmDeletionResult Failure(string error) =>
        new(false, error);
}

/// <summary>
/// Result of a transient LDAP test authentication. The message is safe to show
/// to the administrator; the test password is never kept or echoed back.
/// </summary>
public sealed record LdapTestAuthenticationResult(
    bool Succeeded,
    string Message,
    bool SearchFilterUsed)
{
    public static LdapTestAuthenticationResult Success(bool searchFilterUsed) =>
        new(true, "LDAP authentication succeeded.", searchFilterUsed);

    public static LdapTestAuthenticationResult Failure(string message, bool searchFilterUsed) =>
        new(false, message, searchFilterUsed);
}

/// <summary>
/// Creates authentication realms. Creation is a high-risk admin action, so the
/// service re-checks fresh MFA itself instead of trusting the caller, validates
/// the unique-name rule, and audits without the bind secret.
/// </summary>
public sealed class AdminAuthRealmService
{
    private const string AuditCategory = "AuthRealmManagement";
    private const string AuthorizationError =
        "A fresh MFA-authenticated administrator session is required.";
    private const string AuthenticationAuthorizationError =
        "An MFA-authenticated administrator session is required.";
    private const string DuplicateNameError = "A realm with this name already exists.";
    private const string SaveError = "The LDAP realm could not be saved. Please try again.";
    private const string ConflictError =
        "The realm was changed by another administrator. Please try again.";
    private const string UniqueViolationSqlState = "23505";
    private const string SerializationFailureSqlState = "40001";
    private const int MaxBindSecretBytes = 1200;

    private readonly SealForgeDbContext _db;
    private readonly IAdminActionAuthorizationService _authorizationService;
    private readonly IAuditService _auditService;
    private readonly ISessionAuthorizationGuard _sessionGuard;
    private readonly ILdapDirectoryService _ldapDirectoryService;
    private readonly ISessionActivityStore _sessionStore;
    private readonly ILdapAuthenticator? _ldapAuthenticator;

    public AdminAuthRealmService(
        SealForgeDbContext db,
        IAdminActionAuthorizationService authorizationService,
        IAuditService auditService,
        ISessionAuthorizationGuard sessionGuard,
        ILdapDirectoryService ldapDirectoryService,
        ISessionActivityStore sessionStore,
        ILdapAuthenticator? ldapAuthenticator = null)
    {
        _db = db;
        _authorizationService = authorizationService;
        _auditService = auditService;
        _sessionGuard = sessionGuard;
        _ldapDirectoryService = ldapDirectoryService;
        _sessionStore = sessionStore;
        _ldapAuthenticator = ldapAuthenticator;
    }

    public async Task<LdapRealmCreationResult> CreateLdapRealmAsync(
        CreateLdapRealmRequest request,
        CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            AuditCategory,
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        if (!guardResult.IsAuthorized)
            return LdapRealmCreationResult.Failure(guardResult.FailureReason ?? AuthorizationError);

        var authorization = await _authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin || !authorization.IsMfaAuthenticated || !authorization.IsMfaFresh)
            return LdapRealmCreationResult.Failure(AuthorizationError);

        var name = request.Name?.Trim() ?? string.Empty;
        var server = request.LdapServer?.Trim() ?? string.Empty;
        var baseDn = request.BaseDn?.Trim() ?? string.Empty;
        var bindIdentity = string.IsNullOrWhiteSpace(request.BindIdentity) ? null : request.BindIdentity.Trim();
        var filter = string.IsNullOrWhiteSpace(request.SearchFilter) ? null : request.SearchFilter.Trim();
        var errors = new Dictionary<string, string>();

        if (name.Length == 0)
            errors["Name"] = "Realm name is required.";
        else if (name.Length > 255)
            errors["Name"] = "Realm name must be 255 characters or fewer.";

        if (server.Length == 0)
            errors["LdapServer"] = "LDAP server is required.";
        else if (server.Length > 255)
            errors["LdapServer"] = "LDAP server must be 255 characters or fewer.";

        if (!int.TryParse(request.Port?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ||
            port is < 1 or > 65535)
            errors["Port"] = "Port must be between 1 and 65535.";

        var transportMode = request.TransportMode ??
            (port == 636 ? LdapTransportMode.Ldaps : LdapTransportMode.StartTls);
        if (!Enum.IsDefined(transportMode))
            errors["TransportMode"] = "Select a valid LDAP transport mode.";

        if (baseDn.Length == 0)
            errors["BaseDn"] = "Base DN is required.";
        else if (baseDn.Length > 500)
            errors["BaseDn"] = "Base DN must be 500 characters or fewer.";

        if (bindIdentity is { Length: > 500 })
            errors["BindIdentity"] = "Bind identity must be 500 characters or fewer.";

        if (!string.IsNullOrEmpty(bindIdentity) && string.IsNullOrEmpty(request.BindSecret))
            errors["BindSecret"] = "Bind secret is required when a bind identity is configured.";
        else if (string.IsNullOrEmpty(bindIdentity) && !string.IsNullOrEmpty(request.BindSecret))
            errors["BindIdentity"] = "Bind identity is required when a bind secret is configured.";
        else if (request.BindSecret is { } bindSecret &&
                 Encoding.UTF8.GetByteCount(bindSecret) > MaxBindSecretBytes)
            errors["BindSecret"] = $"Bind secret must be {MaxBindSecretBytes} bytes or fewer.";

        if (filter is { Length: > 500 })
            errors["SearchFilter"] = "Search filter must be 500 characters or fewer.";
        else if (filter is not null && !filter.Contains("{0}", StringComparison.Ordinal))
            errors["SearchFilter"] = "Search filter must contain the {0} username placeholder.";

        if (errors.Count > 0)
            return new LdapRealmCreationResult(
                false,
                null,
                "Please correct the highlighted fields.",
                errors);

        var realm = new AuthRealm(name, AuthRealmProviderType.Ldap);
        realm.ConfigureLdap(server, port, baseDn, bindIdentity, request.BindSecret, filter, transportMode);
        realm.SetEnabled(request.Enabled);

        // The name check, insert and audit share one serializable transaction on
        // relational providers; InMemory has no transactions and skips this
        // without pretending otherwise.
        IDbContextTransaction? transaction = null;
        if (_db.Database.IsRelational())
            transaction = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable, cancellationToken);

        try
        {
            if (await NameExistsAsync(name, cancellationToken))
                return LdapRealmCreationResult.Failure(DuplicateNameError, "Name");

            _db.AuthRealms.Add(realm);
            await _db.SaveChangesAsync(cancellationToken);

            try
            {
                await _auditService.RecordAuditAsync(new AuditRecord(
                    AuditCategory,
                    AuditEventTypes.AuthRealmCreated,
                    AuditOutcomes.Success,
                    AuditActorTypes.AdminUser,
                    ActorUserId: Guid.TryParse(authorization.AdminUserId, out var adminUserId) ? adminUserId : null,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["RealmId"] = realm.Id,
                        ["RealmName"] = realm.Name,
                        ["LdapServer"] = realm.LdapServer,
                        ["LdapPort"] = realm.LdapPort,
                        ["LdapTransportMode"] = realm.LdapTransportMode.ToString(),
                        ["Enabled"] = realm.Enabled
                    }),
                    cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Disposing without a commit rolls the realm back, so a failure
                // is never reported over a realm that has no audit row.
                _db.Entry(realm).State = EntityState.Detached;
                return LdapRealmCreationResult.Failure(SaveError);
            }

            if (transaction is not null)
                await transaction.CommitAsync(cancellationToken);

            return LdapRealmCreationResult.Success(realm);
        }
        catch (DbUpdateException ex)
            when (FindPostgresException(ex) is { SqlState: UniqueViolationSqlState })
        {
            // The unique Name index lost a race the case-insensitive pre-check
            // could not see.
            _db.Entry(realm).State = EntityState.Detached;
            return LdapRealmCreationResult.Failure(DuplicateNameError, "Name");
        }
        catch (DbUpdateException ex)
            when (FindPostgresException(ex) is { SqlState: SerializationFailureSqlState })
        {
            _db.Entry(realm).State = EntityState.Detached;
            return LdapRealmCreationResult.Failure(ConflictError);
        }
        catch (DbUpdateException)
        {
            _db.Entry(realm).State = EntityState.Detached;
            return LdapRealmCreationResult.Failure(SaveError);
        }
        catch (PostgresException ex) when (ex.SqlState == SerializationFailureSqlState)
        {
            _db.Entry(realm).State = EntityState.Detached;
            return LdapRealmCreationResult.Failure(ConflictError);
        }
        finally
        {
            if (transaction is not null)
                await transaction.DisposeAsync();
        }
    }

    /// <summary>
    /// Updates the visible name, LDAP connection endpoint, bind identity, and
    /// search filter of a live LDAP realm. Same dual-authorization contract as
    /// create: fresh MFA is re-checked, Local/non-LDAP/archived/missing realms are
    /// refused, and the change is audited without the bind secret.
    /// </summary>
    public async Task<LdapRealmEditResult> UpdateLdapRealmAsync(
        Guid realmId,
        EditLdapRealmRequest request,
        CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            AuditCategory,
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        if (!guardResult.IsAuthorized)
            return LdapRealmEditResult.Failure(guardResult.FailureReason ?? AuthorizationError);

        var authorization = await _authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin || !authorization.IsMfaAuthenticated || !authorization.IsMfaFresh)
            return LdapRealmEditResult.Failure(AuthorizationError);

        var realm = await _db.AuthRealms.SingleOrDefaultAsync(r => r.Id == realmId, cancellationToken);
        if (realm is null)
            return LdapRealmEditResult.Failure("The authentication realm no longer exists.");

        if (realm.IsLocal)
            return LdapRealmEditResult.Failure(
                "The built-in local realm cannot be edited.");

        if (!realm.IsLdap)
            return LdapRealmEditResult.Failure(
                "Only live LDAP realms can be updated.");

        if (realm.DeletedAt is not null)
            return LdapRealmEditResult.Failure(
                "Cannot edit an archived realm.");

        var name = request.Name?.Trim() ?? string.Empty;
        var server = request.LdapServer?.Trim() ?? string.Empty;
        var bindIdentity = string.IsNullOrWhiteSpace(request.BindIdentity) ? null : request.BindIdentity.Trim();
        var newSecret = request.BindSecret;
        var filter = string.IsNullOrWhiteSpace(request.SearchFilter) ? null : request.SearchFilter.Trim();
        var errors = new Dictionary<string, string>();

        if (name.Length == 0)
            errors["Name"] = "Realm name is required.";
        else if (name.Length > 255)
            errors["Name"] = "Realm name must be 255 characters or fewer.";

        if (server.Length == 0)
            errors["LdapServer"] = "LDAP server is required.";
        else if (server.Length > 255)
            errors["LdapServer"] = "LDAP server must be 255 characters or fewer.";

        if (!int.TryParse(request.Port?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ||
            port is < 1 or > 65535)
            errors["Port"] = "Port must be between 1 and 65535.";

        var transportMode = request.TransportMode ?? realm.LdapTransportMode;
        if (!Enum.IsDefined(transportMode))
            errors["TransportMode"] = "Select a valid LDAP transport mode.";

        if (bindIdentity is { Length: > 500 })
            errors["BindIdentity"] = "Bind identity must be 500 characters or fewer.";

        if (newSecret is { } && Encoding.UTF8.GetByteCount(newSecret) > MaxBindSecretBytes)
            errors["BindSecret"] = $"Bind secret must be {MaxBindSecretBytes} bytes or fewer.";

        if (filter is { Length: > 500 })
            errors["SearchFilter"] = "Search filter must be 500 characters or fewer.";
        else if (filter is not null && !filter.Contains("{0}", StringComparison.Ordinal))
            errors["SearchFilter"] = "Search filter must contain the {0} username placeholder.";

        // Require a new explicit secret when the destination (host or port) or bind
        // identity changes. If endpoint and bind identity are unchanged and the secret
        // input is empty, retain the stored secret silently.
        var endpointChanged = server.Length > 0 &&
            (server != realm.LdapServer ||
             (request.Port is { } && int.TryParse(request.Port.Trim(), out var newPort) && newPort != realm.LdapPort));
        var transportChanged = transportMode != realm.LdapTransportMode;

        var bindIdentityChanged = bindIdentity != realm.LdapBindIdentity;

        // Require a new explicit secret only for a changed destination or bind
        // identity; unchanged endpoint/bind keeps the stored secret when blank.
        var hasNewSecret = !string.IsNullOrWhiteSpace(newSecret);
        if (bindIdentity is not null && !hasNewSecret && (endpointChanged || transportChanged || bindIdentityChanged))
            errors["BindSecret"] = endpointChanged
                ? "Bind secret is required when the server or port changes."
                : transportChanged
                    ? "Bind secret is required when the transport mode changes."
                    : "Bind secret is required when the bind identity changes.";
        if (bindIdentity is null && hasNewSecret)
            errors["BindIdentity"] = "Bind identity is required when a bind secret is configured.";

        if (errors.Count > 0)
            return new LdapRealmEditResult(
                false,
                null,
                "Please correct the highlighted fields.",
                errors);

        // An explicit new bind secret is always validated against its target,
        // including a rotation on the same endpoint and bind identity.
        if (hasNewSecret)
        {
            var probe = new AuthRealm("probe", AuthRealmProviderType.Ldap);
            probe.ConfigureLdap(
                server,
                port,
                realm.LdapBaseDn!,
                bindIdentity,
                newSecret,
                null,
                transportMode);

            var testResult = await _ldapDirectoryService.TestConnectionAsync(probe, cancellationToken);
            if (!testResult.Reachable)
                return LdapRealmEditResult.Failure(
                    testResult.Message ?? "Cannot connect to the LDAP server. Please check the host, port, and bind credentials.",
                    "LdapServer");
        }

        // Determine which values actually change for the audit log.
        var oldServer = realm.LdapServer;
        var oldPort = realm.LdapPort;
        var oldBindIdentity = realm.LdapBindIdentity;
        var oldFilter = realm.LdapFilter;
        var oldTransportMode = realm.LdapTransportMode;

        var secretChanged = hasNewSecret || (bindIdentity is null && oldBindIdentity is not null);

        IDbContextTransaction? transaction = null;
        var committed = false;
        if (_db.Database.IsRelational())
            transaction = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable, cancellationToken);

        try
        {
            if (await NameExistsAsync(name, cancellationToken, excludeRealmId: realm.Id))
                return LdapRealmEditResult.Failure(DuplicateNameError, "Name");

            // Apply name change only after the duplicate check so a rejected
            // request cannot leave a mutated realm tracked in the circuit.
            if (name.Length > 0 && name != realm.Name)
            {
                realm.SetName(name);
            }

            // Apply LDAP endpoint, bind identity and search filter change. Blank
            // secret keeps the stored value only when the destination and bind
            // identity are unchanged.
            realm.UpdateLdap(server, port, bindIdentity,
                hasNewSecret ? newSecret : (bindIdentity is null ? null : realm.LdapBindSecret),
                filter,
                transportMode);

            await _db.SaveChangesAsync(cancellationToken);

            await _auditService.RecordAuditAsync(new AuditRecord(
                AuditCategory,
                AuditEventTypes.AuthRealmUpdated,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: Guid.TryParse(authorization.AdminUserId, out var adminUserId) ? adminUserId : null,
                Metadata: new Dictionary<string, object?>
                {
                    ["RealmId"] = realm.Id,
                    ["RealmName"] = realm.Name,
                    ["PreviousLdapServer"] = oldServer,
                    ["CurrentLdapServer"] = realm.LdapServer,
                    ["PreviousLdapPort"] = oldPort,
                    ["CurrentLdapPort"] = realm.LdapPort,
                    ["PreviousLdapBindIdentity"] = oldBindIdentity,
                    ["CurrentLdapBindIdentity"] = realm.LdapBindIdentity,
                    ["PreviousLdapFilter"] = oldFilter,
                    ["CurrentLdapFilter"] = realm.LdapFilter,
                    ["PreviousLdapTransportMode"] = oldTransportMode.ToString(),
                    ["CurrentLdapTransportMode"] = realm.LdapTransportMode.ToString(),
                    ["BindSecretChanged"] = secretChanged
                }),
                cancellationToken);

            if (transaction is not null)
                await transaction.CommitAsync(cancellationToken);
            committed = true;
        }
        catch (DbUpdateException ex)
            when (FindPostgresException(ex) is { SqlState: UniqueViolationSqlState })
        {
            return LdapRealmEditResult.Failure(DuplicateNameError, "Name");
        }
        catch (DbUpdateException ex)
            when (FindPostgresException(ex) is { SqlState: SerializationFailureSqlState })
        {
            return LdapRealmEditResult.Failure(ConflictError);
        }
        catch (DbUpdateException)
        {
            return LdapRealmEditResult.Failure(SaveError);
        }
        catch (PostgresException ex) when (ex.SqlState == SerializationFailureSqlState)
        {
            return LdapRealmEditResult.Failure(ConflictError);
        }
        finally
        {
            if (transaction is not null)
                await transaction.DisposeAsync();
            if (!committed)
                _db.ChangeTracker.Clear();
        }

        return LdapRealmEditResult.Success(realm);
    }

    /// <summary>
    /// Enables or disables a live LDAP realm. Same high-risk contract as creation:
    /// fresh MFA is re-checked here, Local, unknown and archived realms are refused,
    /// and the change is audited without login-visibility bits.
    /// </summary>
    public async Task<LdapRealmCreationResult> SetRealmEnabledAsync(
        Guid realmId,
        bool enabled,
        CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            AuditCategory,
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        if (!guardResult.IsAuthorized)
            return LdapRealmCreationResult.Failure(guardResult.FailureReason ?? AuthorizationError);

        var authorization = await _authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin || !authorization.IsMfaAuthenticated || !authorization.IsMfaFresh)
            return LdapRealmCreationResult.Failure(AuthorizationError);

        var realm = await _db.AuthRealms.SingleOrDefaultAsync(r => r.Id == realmId, cancellationToken);
        if (realm is null)
            return LdapRealmCreationResult.Failure("The authentication realm no longer exists.");

        if (realm.IsLocal)
            return LdapRealmCreationResult.Failure(
                "The built-in local realm must stay enabled and visible on the login screen.");

        if (realm.DeletedAt is not null)
            return LdapRealmCreationResult.Failure(
                "Cannot change the state of an archived realm.");

        if (!realm.IsLdap)
            return LdapRealmCreationResult.Failure(
                "Only live LDAP realms can be enabled or disabled.");

        var previousEnabled = realm.Enabled;
        if (previousEnabled == enabled)
            return LdapRealmCreationResult.Success(realm);

        IDbContextTransaction? transaction = null;
        var committed = false;
        if (_db.Database.IsRelational())
            transaction = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable, cancellationToken);

        var affectedUserIds = new List<Guid>();
        try
        {
            if (!enabled)
            {
                // Same admin-survival rule as realm deletion: disabling a realm
                // must not leave an enabled administrator without a usable
                // identity in another enabled, non-deleted realm.
                var affectedAdminIds = await _db.Users
                    .Where(user => user.Enabled && user.IsAdmin && user.DeletedAt == null &&
                        _db.UserIdentities.Any(identity =>
                            identity.UserId == user.Id &&
                            identity.AuthRealmId == realmId &&
                            identity.DeletedAt == null &&
                            identity.Enabled))
                    .Select(user => user.Id)
                    .ToListAsync(cancellationToken);

                if (await AdminsLackUsableIdentityAfterRealmLossAsync(
                        affectedAdminIds, realmId, cancellationToken))
                {
                    return LdapRealmCreationResult.Failure(
                        "Disabling this realm would leave an administrator without a usable identity in an active realm. Aborting.");
                }

                affectedUserIds = await _db.UserIdentities
                    .Where(identity => identity.AuthRealmId == realmId && identity.DeletedAt == null)
                    .Select(identity => identity.UserId)
                    .Distinct()
                    .ToListAsync(cancellationToken);

                // A disabled realm must not leave a surviving cookie usable.
                // Rotating the stamp inside this transaction makes the cookie
                // fail even if the in-memory session store is lost on restart.
                var affectedUsers = await _db.Users
                    .Where(user => affectedUserIds.Contains(user.Id))
                    .ToListAsync(cancellationToken);
                foreach (var affectedUser in affectedUsers)
                    affectedUser.RotateSecurityStamp();
            }

            realm.SetEnabled(enabled);
            await _db.SaveChangesAsync(cancellationToken);

            await _auditService.RecordAuditAsync(new AuditRecord(
                AuditCategory,
                AuditEventTypes.AuthRealmStateChanged,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: Guid.TryParse(authorization.AdminUserId, out var adminUserId) ? adminUserId : null,
                Metadata: new Dictionary<string, object?>
                {
                    ["RealmId"] = realm.Id,
                    ["RealmName"] = realm.Name,
                    ["PreviousEnabled"] = previousEnabled,
                    ["Enabled"] = realm.Enabled
                }), cancellationToken);

            if (transaction is not null)
                await transaction.CommitAsync(cancellationToken);
            committed = true;
        }
        catch (DbUpdateException)
        {
            realm.SetEnabled(previousEnabled);
            return LdapRealmCreationResult.Failure(SaveError);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            realm.SetEnabled(previousEnabled);
            return LdapRealmCreationResult.Failure(SaveError);
        }
        finally
        {
            if (transaction is not null)
                await transaction.DisposeAsync();
            if (!committed)
                _db.ChangeTracker.Clear();
        }

        if (!enabled)
        {
            foreach (var userId in affectedUserIds)
                _sessionStore.RevokeAllForUser(userId, "realm-disabled");
        }

        return LdapRealmCreationResult.Success(realm);
    }

    /// <summary>
    /// Returns true when at least one affected administrator would be left
    /// without a usable identity outside the realm being disabled or deleted.
    /// </summary>
    private async Task<bool> AdminsLackUsableIdentityAfterRealmLossAsync(
        IReadOnlyCollection<Guid> affectedAdminIds,
        Guid realmId,
        CancellationToken cancellationToken)
    {
        if (affectedAdminIds.Count == 0)
            return false;

        var usableAdminIds = await _db.UserIdentities
            .Where(AdminRealmAccessPolicy.UsableIdentity)
            .Where(identity => affectedAdminIds.Contains(identity.UserId) &&
                identity.AuthRealmId != realmId)
            .Select(identity => identity.UserId)
            .Distinct()
            .ToListAsync(cancellationToken);
        var usableSet = new HashSet<Guid>(usableAdminIds);
        return affectedAdminIds.Any(id => !usableSet.Contains(id));
    }

    /// <summary>
    /// Tests LDAP credentials for a configured realm without provisioning, persisting
    /// or auditing anything. A realm with service-bind credentials first resolves
    /// the username through the directory; a realm without them treats the
    /// entered username as the DN/UPN and skips the search filter.
    /// </summary>
    public async Task<LdapTestAuthenticationResult> TestAuthenticationAsync(
        AuthRealm realm,
        string? username,
        string? password,
        CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            AuditCategory,
            requireAdmin: true,
            requireMfaFresh: false,
            cancellationToken);
        if (!guardResult.IsAuthorized)
            return LdapTestAuthenticationResult.Failure(
                guardResult.FailureReason ?? AuthenticationAuthorizationError,
                searchFilterUsed: false);

        var authorization = await _authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin || !authorization.IsMfaAuthenticated)
            return LdapTestAuthenticationResult.Failure(
                AuthenticationAuthorizationError,
                searchFilterUsed: false);

        ArgumentNullException.ThrowIfNull(realm);

        if (_ldapAuthenticator is null)
            return LdapTestAuthenticationResult.Failure(
                "LDAP authentication is unavailable.",
                searchFilterUsed: false);

        if (realm.IsLocal)
            return LdapTestAuthenticationResult.Failure(
                "The built-in local realm cannot be tested.",
                searchFilterUsed: false);

        if (!realm.IsLdap)
            return LdapTestAuthenticationResult.Failure(
                "Only LDAP realms can be tested.",
                searchFilterUsed: false);

        if (realm.DeletedAt is not null)
            return LdapTestAuthenticationResult.Failure(
                "Cannot test an archived realm.",
                searchFilterUsed: false);

        if (!realm.Enabled)
            return LdapTestAuthenticationResult.Failure(
                "Cannot test a disabled realm.",
                searchFilterUsed: false);

        var normalizedUsername = username?.Trim() ?? string.Empty;
        if (normalizedUsername.Length == 0)
            return LdapTestAuthenticationResult.Failure(
                "Username is required.",
                searchFilterUsed: false);

        if (string.IsNullOrEmpty(password))
            return LdapTestAuthenticationResult.Failure(
                "Password is required.",
                searchFilterUsed: false);

        var hasBindIdentity = !string.IsNullOrWhiteSpace(realm.LdapBindIdentity);
        var hasBindSecret = !string.IsNullOrEmpty(realm.LdapBindSecret);
        if (hasBindIdentity != hasBindSecret)
            return LdapTestAuthenticationResult.Failure(
                "Bind identity and Bind Secret must both be configured or both be empty.",
                searchFilterUsed: false);

        var usesServiceBind = hasBindIdentity && hasBindSecret;

        var distinguishedName = normalizedUsername;
        if (usesServiceBind)
        {
            var filter = string.IsNullOrWhiteSpace(realm.LdapFilter)
                ? AuthRealm.DefaultLdapFilter
                : realm.LdapFilter;

            if (filter.Length > 500)
                return LdapTestAuthenticationResult.Failure(
                    "Search filter must be 500 characters or fewer.",
                    searchFilterUsed: true);

            if (!filter.Contains("{0}", StringComparison.Ordinal))
                return LdapTestAuthenticationResult.Failure(
                    "Search filter must contain the {0} username placeholder.",
                    searchFilterUsed: true);

            var directoryResult = await _ldapDirectoryService.ResolveDistinguishedNameAsync(
                realm,
                normalizedUsername,
                cancellationToken);
            if (!directoryResult.Succeeded)
                return LdapTestAuthenticationResult.Failure(
                    directoryResult.FailureReason ?? "The LDAP directory lookup failed.",
                    searchFilterUsed: true);

            if (string.IsNullOrWhiteSpace(directoryResult.DistinguishedName))
                return LdapTestAuthenticationResult.Failure(
                    "The LDAP search did not return a distinguished name.",
                    searchFilterUsed: true);

            distinguishedName = directoryResult.DistinguishedName.Trim();
        }

        var identity = new UserIdentity(normalizedUsername, realm, distinguishedName, isLdap: true);
        var authenticationResult = await _ldapAuthenticator.AuthenticateAsync(
            realm,
            identity,
            password,
            cancellationToken);

        return authenticationResult.Succeeded
            ? LdapTestAuthenticationResult.Success(usesServiceBind)
            : LdapTestAuthenticationResult.Failure(
                authenticationResult.FailureReason ?? "LDAP authentication failed.",
                usesServiceBind);
    }

    private static PostgresException? FindPostgresException(Exception exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current is PostgresException postgres)
                return postgres;
        }

        return null;
    }

    private Task<bool> NameExistsAsync(
        string name,
        CancellationToken cancellationToken,
        Guid? excludeRealmId = null)
    {
        var normalizedName = name.Trim().ToLowerInvariant();
        return _db.AuthRealms.AnyAsync(
            realm => realm.DeletedAt == null &&
                realm.Name.ToLower() == normalizedName &&
                (excludeRealmId == null || realm.Id != excludeRealmId),
            cancellationToken);
    }

    /// <summary>
    /// Computes the live deletion impact for an LDAP realm. Dual fresh-MFA/admin
    /// guard + live-lookup only. No writes.
    /// </summary>
    public async Task<LdapRealmDeletionImpact> GetDeletionImpactAsync(
        Guid realmId,
        CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            AuditCategory,
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        if (!guardResult.IsAuthorized)
            return LdapRealmDeletionImpact.Failure(guardResult.FailureReason ?? AuthorizationError);

        var authorization = await _authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin || !authorization.IsMfaAuthenticated || !authorization.IsMfaFresh)
            return LdapRealmDeletionImpact.Failure(AuthorizationError);

        var realm = await _db.AuthRealms.SingleOrDefaultAsync(r => r.Id == realmId, cancellationToken);
        if (realm is null || realm.IsLocal || !realm.IsLdap || realm.DeletedAt is not null)
            return LdapRealmDeletionImpact.Failure(
                realm is null
                    ? "The authentication realm no longer exists."
                    : realm.IsLocal
                        ? "The built-in local realm cannot be deleted."
                        : realm.DeletedAt is not null
                            ? "Cannot delete an archived realm."
                            : "Only LDAP realms can be deleted.");

        var realmIdGuid = realm.Id;

        var identities = await _db.UserIdentities
            .Where(i => i.AuthRealmId == realmIdGuid && i.DeletedAt == null)
            .Select(i => i.UserId)
            .ToListAsync(cancellationToken);

        if (identities.Count == 0)
            return LdapRealmDeletionImpact.Success(0, 0);

        var userIds = identities.ToArray();
        var otherIdentities = await _db.UserIdentities
            .Where(i => userIds.Contains(i.UserId) && i.AuthRealmId != realmIdGuid && i.DeletedAt == null)
            .Select(i => i.UserId)
            .ToListAsync(cancellationToken);

        var otherUserSet = new HashSet<Guid>(otherIdentities);

        var accountsToDelete = userIds.Count(u => !otherUserSet.Contains(u));
        var accountsLosingIdentity = userIds.Count(u => otherUserSet.Contains(u));

        return LdapRealmDeletionImpact.Success(accountsToDelete, accountsLosingIdentity);
    }

    public async Task<LdapRealmDeletionResult> DeleteLdapRealmAsync(
        Guid realmId,
        int expectedAccountsToDelete,
        int expectedAccountsLosingIdentity,
        CancellationToken cancellationToken = default)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            AuditCategory,
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        if (!guardResult.IsAuthorized)
            return LdapRealmDeletionResult.Failure(guardResult.FailureReason ?? AuthorizationError);

        var authorization = await _authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin || !authorization.IsMfaAuthenticated || !authorization.IsMfaFresh)
            return LdapRealmDeletionResult.Failure(AuthorizationError);

        var adminUserId = Guid.TryParse(authorization.AdminUserId, out var parsed) ? parsed : Guid.Empty;

        // Open serializable transaction on relational providers.
        IDbContextTransaction? transaction = null;
        var committed = false;
        if (_db.Database.IsRelational())
            transaction = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable, cancellationToken);

        try
        {
            // Re-load realm inside transaction.
            var realm = await _db.AuthRealms.SingleOrDefaultAsync(r => r.Id == realmId, cancellationToken);
            if (realm is null)
                return LdapRealmDeletionResult.Failure("The authentication realm no longer exists.");

            if (realm.IsLocal)
                return LdapRealmDeletionResult.Failure("The built-in local realm cannot be deleted.");

            if (!realm.IsLdap)
                return LdapRealmDeletionResult.Failure("Only LDAP realms can be deleted.");

            if (realm.DeletedAt is not null)
                return LdapRealmDeletionResult.Failure("Cannot delete an archived realm.");

            // Recompute impact inside transaction. Allow empty realm (0/0).
            var currentIdentities = await _db.UserIdentities
                .Where(i => i.AuthRealmId == realmId && i.DeletedAt == null)
                .Select(i => i.UserId)
                .ToListAsync(cancellationToken);

            var userIds = currentIdentities.ToArray();
            var otherIdentities = await _db.UserIdentities
                .Where(i => userIds.Contains(i.UserId) && i.AuthRealmId != realmId && i.DeletedAt == null)
                .Select(i => i.UserId)
                .ToListAsync(cancellationToken);

            var otherUserSet = new HashSet<Guid>(otherIdentities);
            var accountsToDelete = userIds.Count(u => !otherUserSet.Contains(u));
            var accountsLosingIdentity = userIds.Count(u => otherUserSet.Contains(u));

            var currentImpact = LdapRealmDeletionImpact.Success(accountsToDelete, accountsLosingIdentity);

            // If counts differ from preview, refuse.
            if (currentImpact.AccountsToDelete != expectedAccountsToDelete ||
                currentImpact.AccountsLosingIdentity != expectedAccountsLosingIdentity)
                return LdapRealmDeletionResult.Failure(
                    "The realm's user impact changed. Review it and confirm again.");

            // Determine pure-deleted user IDs before admin checks.
            var pureDeletedUserIds = userIds.Where(u => !otherUserSet.Contains(u)).ToHashSet();

            // Actor self-check: refuse if actor's own account would be deleted.
            var actorHasIdentityInRealm = await _db.UserIdentities
                .AnyAsync(i => i.DeletedAt == null && i.AuthRealmId == realmId && i.UserId == adminUserId, cancellationToken);
            if (actorHasIdentityInRealm && !otherUserSet.Contains(adminUserId))
                return LdapRealmDeletionResult.Failure("Your own account would be deleted. Aborting.");

            // Admin-survival check: every enabled admin who loses an identity in
            // this realm, and every admin account that would be deleted, must
            // retain one usable identity in another active realm. A disabled
            // identity or a disabled/archived realm is not a usable route.
            var affectedAdminIds = await _db.Users
                .Where(u => u.Enabled && u.IsAdmin &&
                    (pureDeletedUserIds.Contains(u.Id) || userIds.Contains(u.Id)))
                .Select(u => u.Id)
                .ToListAsync(cancellationToken);

            if (affectedAdminIds.Count > 0)
            {
                var adminsWithUsableIdentityAfter = await _db.UserIdentities
                    .Where(AdminRealmAccessPolicy.UsableIdentity)
                    .Where(i => affectedAdminIds.Contains(i.UserId) && i.AuthRealmId != realmId)
                    .Select(i => i.UserId)
                    .ToListAsync(cancellationToken);

                var usableAdminSet = new HashSet<Guid>(adminsWithUsableIdentityAfter);
                if (affectedAdminIds.Any(id => !usableAdminSet.Contains(id)))
                    return LdapRealmDeletionResult.Failure(
                        "Deletion would leave an administrator without a usable identity in an active realm. Aborting.");
            }

            // === Atomic effects ===

            // 1. Archive the realm.
            realm.Archive();

            // 2. Collect all identities to delete (non-deleted ones in this realm).
            var identitiesToDelete = await _db.UserIdentities
                .Where(i => i.AuthRealmId == realmId && i.DeletedAt == null)
                .ToListAsync(cancellationToken);

            // 3. Delete all identities.
            foreach (var identity in identitiesToDelete)
                identity.Delete();

            // 4. For pure-deleted users: soft-delete user, reset MFA, clean up codes.
            var affectedUserIds = new HashSet<Guid>();

            foreach (var userId in pureDeletedUserIds)
            {
                var user = await _db.Users.FindAsync([userId], cancellationToken);
                if (user is null)
                    continue;

                user.Delete();
                affectedUserIds.Add(userId);

                var mfaState = await _db.MfaStates.SingleOrDefaultAsync(
                    state => state.UserId == userId, cancellationToken);
                if (mfaState is not null)
                {
                    mfaState.MarkResetRequired();
                    mfaState.ClearRecoveryCodeReenrollRequired();
                }

                // Delete unused recovery codes.
                var unusedRecoveryCodes = await _db.RecoveryCodes
                    .Where(r => r.UserId == userId && r.UsedAt == null)
                    .ToListAsync(cancellationToken);
                if (unusedRecoveryCodes.Count > 0)
                    _db.RecoveryCodes.RemoveRange(unusedRecoveryCodes);

                // Mark unused password reset codes as used.
                var unusedPasswordResetCodes = await _db.PasswordResetCodes
                    .Where(p => p.UserId == userId && p.UsedAt == null)
                    .ToListAsync(cancellationToken);
                foreach (var prc in unusedPasswordResetCodes)
                    prc.MarkUsed();

                // Audit per-deleted-user.
                await _auditService.RecordAuditAsync(new AuditRecord(
                    AuditCategory,
                    AuditEventTypes.UserDeleted,
                    AuditOutcomes.Success,
                    AuditActorTypes.AdminUser,
                    ActorUserId: adminUserId,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["UserId"] = userId,
                        ["Reason"] = "AuthRealmDeleted",
                        ["RealmId"] = realmId,
                        ["RealmName"] = realm.Name
                    }),
                    cancellationToken);
            }

            // 5. Save all changes.
            await _db.SaveChangesAsync(cancellationToken);

            // 6. Audit realm deletion.
            await _auditService.RecordAuditAsync(new AuditRecord(
                AuditCategory,
                AuditEventTypes.AuthRealmDeleted,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: adminUserId,
                Metadata: new Dictionary<string, object?>
                {
                    ["RealmId"] = realm.Id,
                    ["RealmName"] = realm.Name,
                    ["AccountsToDelete"] = accountsToDelete,
                    ["AccountsLosingIdentity"] = accountsLosingIdentity
                }),
                cancellationToken);

            // Commit transaction.
            if (transaction is not null)
                await transaction.CommitAsync(cancellationToken);
            committed = true;

            // 7. Post-commit: revoke session activity for every affected user.
            foreach (var userId in affectedUserIds)
                _sessionStore.RevokeAllForUser(userId, "realm-deleted");

            // Also revoke for mixed users (they keep their account but lose this identity).
            var mixedUserIds = userIds.Except(pureDeletedUserIds).ToHashSet();
            foreach (var userId in mixedUserIds)
                _sessionStore.RevokeAllForUser(userId, "realm-deleted");

            return LdapRealmDeletionResult.Success();
        }
        catch (DbUpdateException ex)
            when (FindPostgresException(ex) is { SqlState: SerializationFailureSqlState })
        {
            return LdapRealmDeletionResult.Failure(ConflictError);
        }
        catch (DbUpdateException)
        {
            return LdapRealmDeletionResult.Failure(SaveError);
        }
        catch (PostgresException ex) when (ex.SqlState == SerializationFailureSqlState)
        {
            return LdapRealmDeletionResult.Failure(ConflictError);
        }
        finally
        {
            if (transaction is not null)
                await transaction.DisposeAsync();
            if (!committed)
                _db.ChangeTracker.Clear();
        }
    }
}
