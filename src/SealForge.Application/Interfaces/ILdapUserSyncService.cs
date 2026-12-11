namespace SealForge.Application.Interfaces;

/// <summary>
/// Result of synchronizing LDAP-owned identity fields from the directory.
/// </summary>
public sealed record LdapSyncResult(
    bool Succeeded,
    int Updated,
    int Unchanged,
    int Missing,
    int Conflicts,
    string? Error = null)
{
    public static LdapSyncResult Failure(string error) =>
        new(false, 0, 0, 0, 0, error);
}

public interface ILdapUserSyncService
{
    Task<LdapSyncResult> SyncRealmAsync(
        Guid realmId,
        CancellationToken cancellationToken = default);

    Task<LdapSyncResult> SyncUserAsync(
        Guid userId,
        CancellationToken cancellationToken = default);
}
