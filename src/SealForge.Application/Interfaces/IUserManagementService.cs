using SealForge.Domain.Entities;

namespace SealForge.Application.Interfaces;

public sealed record UserManagementResult(bool Succeeded, bool Changed, string? Error)
{
    /// <summary>
    /// The user created by a successful create operation, when applicable.
    /// Existing enable/role operations leave this property null.
    /// </summary>
    public User? User { get; init; }

    /// <summary>
    /// The generated local password, returned once when the caller left the
    /// initial password blank. Null when the caller supplied the password.
    /// </summary>
    public string? InitialPassword { get; init; }

    /// <summary>Compatibility alias for callers that use the created-user terminology.</summary>
    public User? CreatedUser => User;

    public static UserManagementResult Success(bool changed) => new(true, changed, null);

    public static UserManagementResult Created(User user) =>
        new(true, true, null) { User = user };

    public static UserManagementResult Failure(string error) => new(false, false, error);
}

public interface IUserManagementService
{
    Task<UserManagementResult> DeleteAsync(
        Guid targetUserId,
        CancellationToken cancellationToken = default);

    Task<UserManagementResult> ResetMfaAsync(
        Guid targetUserId,
        CancellationToken cancellationToken = default);

    Task<UserManagementResult> SetEnabledAsync(
        Guid targetUserId,
        bool enabled,
        CancellationToken cancellationToken = default);

    Task<UserManagementResult> SetAdminRoleAsync(
        Guid targetUserId,
        bool isAdmin,
        CancellationToken cancellationToken = default);

    Task<UserManagementResult> UpdateUserAsync(
        Guid targetUserId,
        string displayName,
        string? username,
        bool refreshLdapIdentity = false,
        CancellationToken cancellationToken = default);

    Task<UserManagementResult> CreateUserAsync(
        string displayName,
        string username,
        string? initialPassword,
        bool isAdmin,
        Guid realmId,
        string? distinguishedName = null,
        CancellationToken cancellationToken = default);
}
