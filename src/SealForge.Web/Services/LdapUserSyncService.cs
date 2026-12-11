using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

/// <summary>
/// Synchronizes LDAP-owned identity fields (username, DN, display name and
/// immutable directory ID) from the directory. New directory accounts are
/// never auto-provisioned; unmatched or ambiguous identities are reported.
/// </summary>
public sealed class LdapUserSyncService(
    SealForgeDbContext db,
    ILdapDirectoryService directory,
    IAdminActionAuthorizationService authorizationService,
    IAuditService auditService,
    ISessionActivityStore sessionStore) : ILdapUserSyncService
{
    public Task<LdapSyncResult> SyncRealmAsync(
        Guid realmId,
        CancellationToken cancellationToken = default) =>
        SyncAsync(realmId, userId: null, cancellationToken: cancellationToken);

    public Task<LdapSyncResult> SyncUserAsync(
        Guid userId,
        CancellationToken cancellationToken = default) =>
        SyncAsync(realmId: null, userId, cancellationToken: cancellationToken);

    private async Task<LdapSyncResult> SyncAsync(
        Guid? realmId,
        Guid? userId,
        CancellationToken cancellationToken)
    {
        var authorization = await authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin ||
            !authorization.IsMfaAuthenticated ||
            !authorization.IsMfaFresh)
        {
            return LdapSyncResult.Failure(
                "A fresh MFA-authenticated administrator session is required.");
        }

        var users = await db.Users
            .Include(user => user.Identities)
            .ThenInclude(identity => identity.AuthRealm)
            .Where(user => user.DeletedAt == null)
            .ToListAsync(cancellationToken);
        var identities = users
            .SelectMany(user => user.Identities
                .Where(identity => identity.DeletedAt == null && identity.AuthRealm?.IsLdap == true)
                .Select(identity => (User: user, Identity: identity)))
            .Where(pair => realmId is null || pair.Identity.AuthRealmId == realmId)
            .Where(pair => userId is null || pair.User.Id == userId)
            .ToList();
        if (identities.Count == 0)
            return LdapSyncResult.Failure("No live LDAP identity was found to synchronize.");

        var updated = 0;
        var unchanged = 0;
        var missing = 0;
        var conflicts = 0;
        var usernameChangedUserIds = new HashSet<Guid>();

        foreach (var realmGroup in identities.GroupBy(pair => pair.Identity.AuthRealm!))
        {
            var listing = await directory.ListAccountsAsync(realmGroup.Key, cancellationToken);
            if (!listing.Succeeded)
                return LdapSyncResult.Failure(
                    listing.FailureReason ?? "LDAP directory listing failed.");

            var accounts = listing.Accounts;
            var byObjectId = accounts
                .Where(account => !string.IsNullOrWhiteSpace(account.DirectoryObjectId))
                .GroupBy(account => account.DirectoryObjectId!, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);
            var byDn = accounts
                .GroupBy(account => account.DistinguishedName, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);
            var byUsername = accounts
                .GroupBy(account => account.Username, StringComparer.OrdinalIgnoreCase)
                .Where(group => group.Count() == 1)
                .ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);
            var usedAccounts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var assignments = new List<(User User, UserIdentity Identity, LdapDirectoryAccount Account)>();

            foreach (var (user, identity) in realmGroup)
            {
                var account = FindAccount(identity, byObjectId, byDn, byUsername);
                if (account is null)
                {
                    if (DirectoryIdentityChanged(identity, byDn, byUsername))
                        conflicts++;
                    else
                        missing++;
                    continue;
                }

                if (!usedAccounts.Add(AccountKey(account)))
                {
                    conflicts++;
                    continue;
                }

                assignments.Add((user, identity, account));
            }

            // Resolve usernames after all matches so a rename swap is not
            // misreported as a collision. Every identity that is not updated
            // keeps its current username and reserves it.
            var finalUsernames = realmGroup.ToDictionary(
                pair => pair.Identity.Id,
                pair => pair.Identity.Username);
            foreach (var assignment in assignments)
                finalUsernames[assignment.Identity.Id] = assignment.Account.Username;
            var duplicateUsernames = finalUsernames
                .GroupBy(pair => pair.Value, StringComparer.OrdinalIgnoreCase)
                .Where(group => group.Count() > 1)
                .SelectMany(group => group.Select(pair => pair.Key))
                .ToHashSet();

            foreach (var (user, identity, account) in assignments)
            {
                if (duplicateUsernames.Contains(identity.Id))
                {
                    conflicts++;
                    continue;
                }

                if (ApplyAccount(user, identity, account, out var usernameChanged))
                    updated++;
                else
                    unchanged++;

                if (usernameChanged)
                    usernameChangedUserIds.Add(user.Id);
            }
        }

        if (updated > 0)
        {
            try
            {
                await db.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException
                { SqlState: Npgsql.PostgresErrorCodes.UniqueViolation })
            {
                db.ChangeTracker.Clear();
                return LdapSyncResult.Failure(
                    "A directory identity or username collides with another local identity. " +
                    "Resolve the duplicate mapping in the directory and retry.");
            }
        }

        foreach (var userIdWithRename in usernameChangedUserIds)
            sessionStore.RevokeAllForUser(userIdWithRename, "ldap-username-synced");

        await auditService.RecordAuditAsync(new AuditRecord(
            "UserManagement",
            AuditEventTypes.LdapRealmUsersSynchronized,
            AuditOutcomes.Success,
            AuditActorTypes.AdminUser,
            ActorUserId: Guid.TryParse(authorization.AdminUserId, out var adminId) ? adminId : null,
            Metadata: new Dictionary<string, object?>
            {
                ["realmId"] = realmId,
                ["userId"] = userId,
                ["updated"] = updated,
                ["unchanged"] = unchanged,
                ["missing"] = missing,
                ["conflicts"] = conflicts
            }), cancellationToken);

        return new LdapSyncResult(true, updated, unchanged, missing, conflicts);
    }

    private static LdapDirectoryAccount? FindAccount(
        UserIdentity identity,
        IReadOnlyDictionary<string, LdapDirectoryAccount> byObjectId,
        IReadOnlyDictionary<string, LdapDirectoryAccount> byDn,
        IReadOnlyDictionary<string, LdapDirectoryAccount> byUsername)
    {
        // Once an immutable directory ID is known, it is the only safe key.
        // Falling back to DN or username could silently link a recreated or
        // reassigned directory object to the existing SealForge user.
        if (!string.IsNullOrWhiteSpace(identity.DirectoryObjectId))
            return byObjectId.GetValueOrDefault(identity.DirectoryObjectId);

        if (!string.IsNullOrWhiteSpace(identity.DistinguishedName) &&
            byDn.TryGetValue(identity.DistinguishedName, out var byDistinguishedName))
        {
            return byDistinguishedName;
        }

        return byUsername.GetValueOrDefault(identity.Username);
    }

    private static bool DirectoryIdentityChanged(
        UserIdentity identity,
        IReadOnlyDictionary<string, LdapDirectoryAccount> byDn,
        IReadOnlyDictionary<string, LdapDirectoryAccount> byUsername)
    {
        if (string.IsNullOrWhiteSpace(identity.DirectoryObjectId))
            return false;

        foreach (var candidate in new[]
                 {
                     byDn.GetValueOrDefault(identity.DistinguishedName ?? string.Empty),
                     byUsername.GetValueOrDefault(identity.Username)
                 })
        {
            if (candidate?.DirectoryObjectId is { Length: > 0 } directoryObjectId &&
                !string.Equals(
                    identity.DirectoryObjectId, directoryObjectId, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string AccountKey(LdapDirectoryAccount account) =>
        string.IsNullOrWhiteSpace(account.DirectoryObjectId)
            ? account.DistinguishedName
            : account.DirectoryObjectId;

    private static bool ApplyAccount(
        User user,
        UserIdentity identity,
        LdapDirectoryAccount account,
        out bool usernameChanged)
    {
        var changed = false;
        usernameChanged = false;

        if (!string.IsNullOrWhiteSpace(account.DirectoryObjectId) &&
            !string.Equals(identity.DirectoryObjectId, account.DirectoryObjectId, StringComparison.OrdinalIgnoreCase))
        {
            identity.SetDirectoryObjectId(account.DirectoryObjectId);
            changed = true;
        }

        if (!string.Equals(identity.Username, account.Username, StringComparison.Ordinal))
        {
            identity.ChangeUsername(account.Username);
            user.RotateSecurityStamp();
            usernameChanged = true;
            changed = true;
        }

        if (!string.Equals(identity.DistinguishedName, account.DistinguishedName, StringComparison.Ordinal))
        {
            identity.ChangeDistinguishedName(account.DistinguishedName);
            changed = true;
        }

        if (!string.IsNullOrWhiteSpace(account.DisplayName) &&
            !string.Equals(user.DisplayName, account.DisplayName, StringComparison.Ordinal))
        {
            user.ChangeDisplayName(account.DisplayName);
            changed = true;
        }

        return changed;
    }
}
