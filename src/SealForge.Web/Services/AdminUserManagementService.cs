using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

public sealed class AdminUserManagementService : IUserManagementService
{
    private const string AuthorizationError =
        "A fresh MFA-authenticated administrator session is required.";

    private readonly SealForgeDbContext _db;
    private readonly IAdminActionAuthorizationService _authorizationService;
    private readonly ISessionAuthorizationGuard _sessionGuard;
    private readonly IAuditService _auditService;
    private readonly ISessionActivityStore _sessionStore;
    private readonly ILdapDirectoryService? _ldapDirectoryService;
    private readonly PasswordHasher<User> _passwordHasher = new();

    public AdminUserManagementService(
        SealForgeDbContext db,
        IAdminActionAuthorizationService authorizationService,
        ISessionAuthorizationGuard sessionGuard,
        IAuditService auditService,
        ISessionActivityStore sessionStore,
        ILdapDirectoryService? ldapDirectoryService = null)
    {
        _db = db;
        _authorizationService = authorizationService;
        _sessionGuard = sessionGuard;
        _auditService = auditService;
        _sessionStore = sessionStore;
        _ldapDirectoryService = ldapDirectoryService;
    }

    public async Task<UserManagementResult> SetEnabledAsync(
        Guid targetUserId,
        bool enabled,
        CancellationToken cancellationToken = default)
    {
        var authorizationFailure = await AuthorizeAsync(cancellationToken);
        if (authorizationFailure != null)
            return authorizationFailure;

        await using var adminGuard = await BeginAdminMutationGuardAsync(cancellationToken);

        var target = await _db.Users
            .SingleOrDefaultAsync(user => user.Id == targetUserId && user.DeletedAt == null, cancellationToken);
        if (target == null)
            return UserManagementResult.Failure("Target user was not found.");

        if (target.Enabled == enabled)
            return UserManagementResult.Success(changed: false);

        var adminUserId = await GetAdminUserIdAsync();
        if (!enabled && targetUserId == adminUserId)
            return UserManagementResult.Failure("You cannot disable your own account.");

        if (!enabled && target.IsAdmin &&
            !await HasAnotherEnabledAdminAsync(target.Id, cancellationToken))
        {
            return UserManagementResult.Failure(
                "The last enabled administrator cannot be disabled.");
        }

        if (enabled)
            target.Enable();
        else
            target.Disable();

        await SaveAuditedChangeAsync(new AuditRecord(
            "UserManagement",
            enabled ? AuditEventTypes.UserEnabled : AuditEventTypes.UserDisabled,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?>
            {
                ["TargetUserId"] = targetUserId
            }),
            cancellationToken);

        if (!enabled)
            _sessionStore.RevokeAllForUser(targetUserId, "user-disabled");

        if (adminGuard is not null)
            await adminGuard.CommitAsync(cancellationToken);
        return UserManagementResult.Success(changed: true);
    }

    public async Task<UserManagementResult> SetAdminRoleAsync(
        Guid targetUserId,
        bool isAdmin,
        CancellationToken cancellationToken = default)
    {
        var authorizationFailure = await AuthorizeAsync(cancellationToken);
        if (authorizationFailure != null)
            return authorizationFailure;

        await using var adminGuard = await BeginAdminMutationGuardAsync(cancellationToken);

        var target = await _db.Users
            .SingleOrDefaultAsync(user => user.Id == targetUserId && user.DeletedAt == null, cancellationToken);
        if (target == null)
            return UserManagementResult.Failure("Target user was not found.");

        if (target.IsAdmin == isAdmin)
            return UserManagementResult.Success(changed: false);

        var adminUserId = await GetAdminUserIdAsync();
        if (!isAdmin && targetUserId == adminUserId)
            return UserManagementResult.Failure("You cannot revoke your own administrator role.");

        if (!isAdmin && target.Enabled &&
            !await HasAnotherEnabledAdminAsync(target.Id, cancellationToken))
        {
            return UserManagementResult.Failure(
                "The last enabled administrator cannot be demoted.");
        }

        target.SetIsAdmin(isAdmin);
        await SaveAuditedChangeAsync(new AuditRecord(
            "UserManagement",
            isAdmin ? AuditEventTypes.UserAdminRoleGranted : AuditEventTypes.UserAdminRoleRevoked,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?>
            {
                ["TargetUserId"] = targetUserId
            }),
            cancellationToken);

        if (adminGuard is not null)
            await adminGuard.CommitAsync(cancellationToken);
        return UserManagementResult.Success(changed: true);
    }

    public async Task<UserManagementResult> DeleteAsync(
        Guid targetUserId,
        CancellationToken cancellationToken = default)
    {
        var authorizationFailure = await AuthorizeAsync(cancellationToken);
        if (authorizationFailure != null)
            return authorizationFailure;

        await using var adminGuard = await BeginAdminMutationGuardAsync(cancellationToken);

        var adminUserId = await GetAdminUserIdAsync();
        if (targetUserId == adminUserId)
            return UserManagementResult.Failure("You cannot delete your own account.");

        var target = await _db.Users.Include(user => user.Identities)
            .SingleOrDefaultAsync(user => user.Id == targetUserId && user.DeletedAt == null, cancellationToken);
        if (target == null)
            return UserManagementResult.Failure("Target user was not found.");

        if (target.Enabled && target.IsAdmin &&
            !await HasAnotherEnabledAdminAsync(targetUserId, cancellationToken))
            return UserManagementResult.Failure("The last enabled administrator cannot be deleted.");

        target.Delete();
        var mfaState = await _db.MfaStates.SingleOrDefaultAsync(state => state.UserId == targetUserId, cancellationToken);
        mfaState?.MarkResetRequired();
        mfaState?.ClearRecoveryCodeReenrollRequired();
        var recoveryCodes = await _db.RecoveryCodes
            .Where(code => code.UserId == targetUserId && code.UsedAt == null)
            .ToListAsync(cancellationToken);
        _db.RecoveryCodes.RemoveRange(recoveryCodes);
        var resetCodes = await _db.PasswordResetCodes
            .Where(code => code.UserId == targetUserId && code.UsedAt == null)
            .ToListAsync(cancellationToken);
        foreach (var code in resetCodes)
            code.MarkUsed();

        await SaveAuditedChangeAsync(new AuditRecord(
            "UserManagement",
            AuditEventTypes.UserDeleted,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: adminUserId,
            Metadata: new Dictionary<string, object?> { ["TargetUserId"] = targetUserId }),
            cancellationToken);
        if (adminGuard is not null)
            await adminGuard.CommitAsync(cancellationToken);
        _sessionStore.RevokeAllForUser(targetUserId, "user-deleted");
        return UserManagementResult.Success(changed: true);
    }

    public async Task<UserManagementResult> ResetMfaAsync(
        Guid targetUserId,
        CancellationToken cancellationToken = default)
    {
        var authorizationFailure = await AuthorizeAsync(cancellationToken);
        if (authorizationFailure != null)
            return authorizationFailure;

        var target = await _db.Users
            .SingleOrDefaultAsync(user => user.Id == targetUserId && user.DeletedAt == null, cancellationToken);
        if (target == null)
            return UserManagementResult.Failure("Target user was not found.");

        var state = await _db.MfaStates
            .SingleOrDefaultAsync(state => state.UserId == targetUserId, cancellationToken);
        if (state == null)
        {
            state = new MfaState(targetUserId);
            _db.MfaStates.Add(state);
        }

        state.MarkResetRequired();
        state.ClearRecoveryCodeReenrollRequired();

        var codes = await _db.RecoveryCodes
            .Where(code => code.UserId == targetUserId && code.UsedAt == null)
            .ToListAsync(cancellationToken);
        _db.RecoveryCodes.RemoveRange(codes);
        target.RotateSecurityStamp();
        await SaveAuditedChangeAsync(new AuditRecord(
            "MfaReset",
            AuditEventTypes.MfaResetSucceeded,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: await GetAdminUserIdAsync(),
            Metadata: new Dictionary<string, object?>
            {
                ["TargetUserId"] = targetUserId,
                ["InvalidatedRecoveryCodeCount"] = codes.Count
            }), cancellationToken);
        _sessionStore.RevokeAllForUser(targetUserId, "mfa-reset");
        return UserManagementResult.Success(changed: true);
    }

    /// <summary>
    /// Updates the display name for any live user and, when a local identity
    /// exists, the local username. LDAP usernames remain directory-owned;
    /// when <paramref name="refreshLdapIdentity"/> is set, the linked DN is
    /// re-resolved from the directory before the save.
    /// A username change rotates the security stamp and revokes sessions.
    /// </summary>
    public async Task<UserManagementResult> UpdateUserAsync(
        Guid targetUserId,
        string displayName,
        string? username,
        bool refreshLdapIdentity = false,
        CancellationToken cancellationToken = default)
    {
        var authorizationFailure = await AuthorizeAsync(cancellationToken);
        if (authorizationFailure != null)
            return authorizationFailure;

        var normalizedDisplayName = displayName?.Trim();
        if (string.IsNullOrWhiteSpace(normalizedDisplayName) || normalizedDisplayName.Length > 255)
        {
            return UserManagementResult.Failure(
                "Display name is required and must not exceed 255 characters.");
        }

        var target = await _db.Users
            .Include(user => user.Identities)
            .ThenInclude(identity => identity.AuthRealm)
            .SingleOrDefaultAsync(user => user.Id == targetUserId && user.DeletedAt == null, cancellationToken);
        if (target == null)
            return UserManagementResult.Failure("Target user was not found.");

        var localIdentity = target.Identities
            .FirstOrDefault(identity => identity.DeletedAt == null && identity.AuthRealm?.IsLocal == true);
        var ldapIdentity = target.Identities
            .FirstOrDefault(identity => identity.DeletedAt == null && identity.AuthRealm?.IsLdap == true);

        string? refreshedDistinguishedName = null;
        if (refreshLdapIdentity && ldapIdentity is not null)
        {
            if (_ldapDirectoryService is null)
            {
                return UserManagementResult.Failure(
                    "LDAP directory lookups are not available.");
            }

            var lookup = await _ldapDirectoryService.ResolveDistinguishedNameAsync(
                ldapIdentity.AuthRealm!, ldapIdentity.Username, cancellationToken);
            if (!lookup.Succeeded || string.IsNullOrWhiteSpace(lookup.DistinguishedName))
            {
                return UserManagementResult.Failure(
                    lookup.FailureReason ?? "The LDAP directory account could not be refreshed.");
            }

            refreshedDistinguishedName = lookup.DistinguishedName.Trim();
        }

        var distinguishedNameChanged = refreshedDistinguishedName is not null &&
            ldapIdentity is not null &&
            !string.Equals(
                ldapIdentity.DistinguishedName, refreshedDistinguishedName, StringComparison.OrdinalIgnoreCase);

        var normalizedUsername = username?.Trim();
        var usernameChanged = false;
        var displayNameChanged = !string.Equals(
            target.DisplayName, normalizedDisplayName, StringComparison.Ordinal);

        if (!string.IsNullOrWhiteSpace(normalizedUsername))
        {
            if (normalizedUsername.Length > 255)
            {
                return UserManagementResult.Failure(
                    "Username is required and must not exceed 255 characters.");
            }

            if (localIdentity is null)
            {
                return UserManagementResult.Failure(
                    "Username can only be changed for a local identity.");
            }

            var usernameLookup = normalizedUsername.ToLowerInvariant();
            var duplicate = await _db.UserIdentities.AsNoTracking().AnyAsync(
                identity => identity.AuthRealmId == localIdentity.AuthRealmId &&
                    identity.Id != localIdentity.Id &&
                    identity.DeletedAt == null &&
                    identity.Username.ToLower() == usernameLookup,
                cancellationToken);
            if (duplicate)
                return UserManagementResult.Failure(DuplicateIdentityError(localIdentity.AuthRealm!.Name));

            usernameChanged = !string.Equals(
                localIdentity.Username, normalizedUsername, StringComparison.Ordinal);
        }

        if (!displayNameChanged && !usernameChanged && !distinguishedNameChanged)
            return UserManagementResult.Success(changed: false);

        var adminUserId = await GetAdminUserIdAsync();
        var auditRecords = new List<AuditRecord>();
        var metadataBase = new Dictionary<string, object?>
        {
            ["TargetUserId"] = targetUserId
        };

        if (displayNameChanged)
        {
            var previousDisplayName = target.DisplayName;
            target.ChangeDisplayName(normalizedDisplayName);
            auditRecords.Add(new AuditRecord(
                "UserManagement",
                AuditEventTypes.UserDisplayNameChanged,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: adminUserId,
                Metadata: new Dictionary<string, object?>(metadataBase)
                {
                    ["OldDisplayName"] = previousDisplayName,
                    ["NewDisplayName"] = normalizedDisplayName
                }));
        }

        if (usernameChanged && localIdentity is not null)
        {
            var previousUsername = localIdentity.Username;
            localIdentity.ChangeUsername(normalizedUsername!);
            target.RotateSecurityStamp();
            auditRecords.Add(new AuditRecord(
                "UserManagement",
                AuditEventTypes.UserUsernameChanged,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: adminUserId,
                Metadata: new Dictionary<string, object?>(metadataBase)
                {
                    ["OldUsername"] = previousUsername,
                    ["NewUsername"] = normalizedUsername,
                    ["AuthRealmId"] = localIdentity.AuthRealmId
                }));
        }

        if (distinguishedNameChanged && ldapIdentity is not null)
        {
            var previousDistinguishedName = ldapIdentity.DistinguishedName;
            ldapIdentity.ChangeDistinguishedName(refreshedDistinguishedName!);
            auditRecords.Add(new AuditRecord(
                "UserManagement",
                AuditEventTypes.UserDirectoryIdentityRefreshed,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: adminUserId,
                Metadata: new Dictionary<string, object?>(metadataBase)
                {
                    ["OldDistinguishedName"] = previousDistinguishedName,
                    ["NewDistinguishedName"] = refreshedDistinguishedName,
                    ["AuthRealmId"] = ldapIdentity.AuthRealmId
                }));
        }

        try
        {
            await SaveAuditedChangesAsync(auditRecords, cancellationToken);
        }
        catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException
            { SqlState: Npgsql.PostgresErrorCodes.UniqueViolation,
              ConstraintName: "IX_user_identities_AuthRealmId_NormalizedUsername" })
        {
            return UserManagementResult.Failure(
                DuplicateIdentityError(localIdentity?.AuthRealm?.Name ?? "local"));
        }

        if (usernameChanged)
            _sessionStore.RevokeAllForUser(targetUserId, "username-changed");

        return UserManagementResult.Success(changed: true);
    }

    /// <summary>
    /// Creates a user and its realm identity and initializes an unenrolled MFA
    /// state. The local realm stores a password hash; LDAP realms link an
    /// existing directory account by distinguished name and never store a
    /// password. When no local password is supplied, a random strong password
    /// is generated and returned once so the administrator can hand it over;
    /// there is no self-service activation flow.
    /// </summary>
    public async Task<UserManagementResult> CreateUserAsync(
        string displayName,
        string username,
        string? initialPassword,
        bool isAdmin,
        Guid realmId,
        string? distinguishedName = null,
        CancellationToken cancellationToken = default)
    {
        var authorizationFailure = await AuthorizeAsync(cancellationToken);
        if (authorizationFailure != null)
            return authorizationFailure;

        var normalizedDisplayName = displayName?.Trim();
        var normalizedUsername = username?.Trim();
        if (string.IsNullOrWhiteSpace(normalizedUsername))
            return UserManagementResult.Failure("Username is required.");

        var realm = await _db.AuthRealms
            .SingleOrDefaultAsync(
                candidate => candidate.Id == realmId
                    && candidate.Enabled
                    && candidate.DeletedAt == null
                    && (candidate.ProviderType == AuthRealmProviderType.Local
                        || candidate.ProviderType == AuthRealmProviderType.Ldap),
                cancellationToken);
        if (realm == null)
        {
            return UserManagementResult.Failure(
                "The requested authentication realm is not available.");
        }

        var usernameLookup = normalizedUsername.ToLowerInvariant();
        if (await _db.UserIdentities.AnyAsync(
                identity => identity.AuthRealmId == realm.Id && identity.DeletedAt == null &&
                    identity.Username.ToLower() == usernameLookup,
                cancellationToken))
        {
            return UserManagementResult.Failure(DuplicateIdentityError(realm.Name));
        }

        var user = new User(
            string.IsNullOrWhiteSpace(normalizedDisplayName)
                ? normalizedUsername
                : normalizedDisplayName,
            isAdmin);
        UserIdentity identity;
        string? generatedPassword = null;

        if (realm.IsLdap)
        {
            if (!string.IsNullOrWhiteSpace(initialPassword))
                return UserManagementResult.Failure("LDAP users do not have a local password.");

            // The directory is the only authority for the DN. A client-supplied
            // DN is accepted only as an assertion that must match the live
            // server-side lookup.
            if (_ldapDirectoryService is null)
                return UserManagementResult.Failure("LDAP directory lookups are not available.");

            var lookup = await _ldapDirectoryService.ResolveDistinguishedNameAsync(
                realm, normalizedUsername, cancellationToken);
            if (!lookup.Succeeded || string.IsNullOrWhiteSpace(lookup.DistinguishedName))
            {
                return UserManagementResult.Failure(
                    lookup.FailureReason ?? "The LDAP directory account could not be resolved.");
            }

            var resolvedDistinguishedName = lookup.DistinguishedName.Trim();
            var suppliedDistinguishedName = distinguishedName?.Trim();
            if (!string.IsNullOrEmpty(suppliedDistinguishedName) &&
                !string.Equals(suppliedDistinguishedName, resolvedDistinguishedName, StringComparison.OrdinalIgnoreCase))
            {
                return UserManagementResult.Failure(
                    "The supplied LDAP distinguished name does not match the directory lookup.");
            }

            var directoryUsername = string.IsNullOrWhiteSpace(lookup.Username)
                ? normalizedUsername
                : lookup.Username.Trim();
            user.ChangeDisplayName(
                string.IsNullOrWhiteSpace(lookup.DisplayName)
                    ? directoryUsername
                    : lookup.DisplayName.Trim());
            identity = new UserIdentity(
                directoryUsername, realm, resolvedDistinguishedName, isLdap: true);
            identity.SetDirectoryObjectId(lookup.DirectoryObjectId);
        }
        else
        {
            if (string.IsNullOrWhiteSpace(normalizedDisplayName))
                return UserManagementResult.Failure("Display name is required.");

            var password = initialPassword;
            if (string.IsNullOrWhiteSpace(password))
            {
                password = GenerateInitialPassword();
                generatedPassword = password;
            }
            else
            {
                var passwordError = PasswordPolicy.ValidateNewPassword(password);
                if (passwordError != null)
                    return UserManagementResult.Failure(passwordError);
            }

            var passwordHash = _passwordHasher.HashPassword(user, password);
            identity = new UserIdentity(normalizedUsername, realm, passwordHash);
        }

        user.AddIdentity(identity);
        _db.Users.Add(user);
        _db.UserIdentities.Add(identity);
        _db.MfaStates.Add(new MfaState(user.Id));

        var adminUserId = await GetAdminUserIdAsync();
        try
        {
            await SaveAuditedChangeAsync(new AuditRecord(
                "UserManagement",
                AuditEventTypes.UserCreated,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: adminUserId,
                Metadata: new Dictionary<string, object?>
                {
                    ["TargetUserId"] = user.Id,
                    ["AuthRealm"] = realm.Name,
                    ["IsAdmin"] = isAdmin
                }),
                cancellationToken);
        }
        catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException
            { SqlState: Npgsql.PostgresErrorCodes.UniqueViolation,
              ConstraintName: "IX_user_identities_AuthRealmId_NormalizedUsername" })
        {
            return UserManagementResult.Failure(DuplicateIdentityError(realm.Name));
        }

        return generatedPassword is null
            ? UserManagementResult.Created(user)
            : UserManagementResult.Created(user) with { InitialPassword = generatedPassword };
    }

    private static string DuplicateIdentityError(string realmName) =>
        $"An identity with this username already exists in the '{realmName}' realm.";

    private static string GenerateInitialPassword() =>
        RandomNumberGenerator.GetHexString(20);

    private async Task<Guid?> GetAdminUserIdAsync()
    {
        var authorization = await _authorizationService.GetCurrentAsync();
        return Guid.TryParse(authorization.AdminUserId, out var adminUserId)
            ? adminUserId
            : null;
    }

    private async Task<UserManagementResult?> AuthorizeAsync(CancellationToken cancellationToken)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            "UserManagement", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        if (!guardResult.IsAuthorized)
            return UserManagementResult.Failure(guardResult.FailureReason ?? AuthorizationError);

        var authorization = await _authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin ||
            !authorization.IsMfaAuthenticated ||
            !authorization.IsMfaFresh ||
            !Guid.TryParse(authorization.AdminUserId, out var adminUserId))
        {
            return UserManagementResult.Failure(AuthorizationError);
        }

        var isCurrentAdmin = await _db.Users.AsNoTracking().AnyAsync(
            user => user.Id == adminUserId && user.Enabled && user.IsAdmin && user.DeletedAt == null,
            cancellationToken);

        return isCurrentAdmin
            ? null
            : UserManagementResult.Failure(AuthorizationError);
    }

    private Task<bool> HasAnotherEnabledAdminAsync(
        Guid targetUserId,
        CancellationToken cancellationToken) =>
        _db.Users.AsNoTracking().AnyAsync(
            user => user.Id != targetUserId &&
                user.Enabled &&
                user.IsAdmin &&
                user.DeletedAt == null &&
                _db.UserIdentities
                    .Where(AdminRealmAccessPolicy.UsableIdentity)
                    .Any(identity => identity.UserId == user.Id),
            cancellationToken);

    /// <summary>
    /// Serializes the last-admin check with the write. The advisory lock is
    /// transaction-scoped, so the count re-read after it sees every committed
    /// disable/demote/delete that entered this critical section first.
    /// </summary>
    private async Task<Microsoft.EntityFrameworkCore.Storage.IDbContextTransaction?> BeginAdminMutationGuardAsync(
        CancellationToken cancellationToken)
    {
        if (!_db.Database.IsRelational())
            return null;

        var transaction = await _db.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            await _db.Database.ExecuteSqlRawAsync(
                "SELECT pg_advisory_xact_lock(hashtext('sealforge:admin-user-management'))",
                cancellationToken);
            return transaction;
        }
        catch
        {
            await transaction.DisposeAsync();
            throw;
        }
    }

    private Task SaveAuditedChangeAsync(AuditRecord record, CancellationToken cancellationToken) =>
        SaveAuditedChangesAsync([record], cancellationToken);

    private async Task SaveAuditedChangesAsync(
        IReadOnlyCollection<AuditRecord> records,
        CancellationToken cancellationToken)
    {
        await using var transaction = _db.Database.IsRelational() && _db.Database.CurrentTransaction is null
            ? await _db.Database.BeginTransactionAsync(cancellationToken)
            : null;
        try
        {
            await _db.SaveChangesAsync(cancellationToken);
            foreach (var record in records)
                await _auditService.RecordAuditAsync(record, cancellationToken);
            if (transaction != null)
                await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            if (transaction != null)
                await transaction.RollbackAsync(CancellationToken.None);
            _db.ChangeTracker.Clear();
            throw;
        }
    }
}
