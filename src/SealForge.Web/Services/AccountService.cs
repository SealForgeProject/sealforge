using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;

namespace SealForge.Web.Services;

/// <summary>
/// Safe account information exposed to the authenticated profile page.
/// </summary>
public sealed record AccountProfile(
    Guid UserId,
    string DisplayName,
    string Username,
    string AuthRealm,
    bool IsAdmin,
    bool CanChangePassword);

/// <summary>Result of an authenticated password change attempt.</summary>
public sealed record ChangePasswordResult(bool Success, string? FailureReason);

/// <summary>JSON request body for the account password-change endpoint.</summary>
public sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword);

/// <summary>
/// Handles authenticated account profile reads and local password changes.
/// Blazor components use this scoped service directly; the same operation is also
/// exposed through the JSON endpoint for non-circuit clients.
/// </summary>
public sealed class AccountService
{
    public const string ChangePasswordEndpoint = "/api/account/change-password";

    private readonly SealForgeDbContext _db;
    private readonly PasswordHasher<User> _passwordHasher;
    private readonly IAuditService _auditService;
    private readonly ILogger<AccountService> _logger;

    public AccountService(
        SealForgeDbContext db,
        IAuditService auditService,
        ILogger<AccountService> logger)
    {
        _db = db;
        _passwordHasher = new PasswordHasher<User>();
        _auditService = auditService;
        _logger = logger;
    }

    /// <summary>
    /// Loads only the current user's account data and the identity selected for
    /// the current session. Password hashes are never returned to the UI.
    /// </summary>
    public async Task<AccountProfile?> GetCurrentProfileAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default)
    {
        var userId = TryGetUserId(principal);
        if (!userId.HasValue)
        {
            return null;
        }

        var user = await _db.Users
            .AsNoTracking()
            .SingleOrDefaultAsync(candidate => candidate.Id == userId.Value, cancellationToken);
        if (user is null)
        {
            return null;
        }

        var identities = await _db.UserIdentities
            .AsNoTracking()
            .Include(identity => identity.AuthRealm)
            .Where(identity => identity.UserId == user.Id && identity.Enabled)
            .ToListAsync(cancellationToken);
        var identity = SelectSessionIdentity(principal, identities);

        return new AccountProfile(
            user.Id,
            user.DisplayName,
            identity?.Username ?? principal.Identity?.Name ?? "—",
            identity?.AuthRealm?.Name
                ?? principal.FindFirst(AuthConstants.AuthRealmNameClaim)?.Value
                ?? "—",
            user.IsAdmin,
            identity?.AuthRealm?.IsLocal == true && !string.IsNullOrWhiteSpace(identity.PasswordHash));
    }

    /// <summary>
    /// Changes the password for the local identity used by the current session.
    /// LDAP identities are deliberately rejected because their password is owned
    /// by the directory provider.
    /// </summary>
    public async Task<ChangePasswordResult> ChangePasswordAsync(
        ClaimsPrincipal principal,
        string? currentPassword,
        string? newPassword,
        CancellationToken cancellationToken = default)
    {
        var userId = TryGetUserId(principal);
        if (!userId.HasValue)
        {
            return await FailureAsync(null, "The current user session is invalid.", cancellationToken);
        }

        if (string.IsNullOrWhiteSpace(currentPassword))
        {
            return await FailureAsync(userId, "Current password is required.", cancellationToken);
        }

        var passwordError = PasswordPolicy.ValidateNewPassword(newPassword);
        if (passwordError is not null)
        {
            return await FailureAsync(userId, passwordError, cancellationToken);
        }

        var user = await _db.Users
            .SingleOrDefaultAsync(candidate => candidate.Id == userId.Value, cancellationToken);
        if (user is null || !user.Enabled)
        {
            return await FailureAsync(userId, "The user account is unavailable.", cancellationToken);
        }

        var identities = await _db.UserIdentities
            .Include(identity => identity.AuthRealm)
            .Where(identity => identity.UserId == user.Id && identity.Enabled)
            .ToListAsync(cancellationToken);
        var identity = SelectSessionIdentity(principal, identities);
        if (identity is null || identity.AuthRealm?.IsLocal != true || string.IsNullOrWhiteSpace(identity.PasswordHash))
        {
            return await FailureAsync(
                user.Id,
                "Password changes are available only for local accounts.",
                cancellationToken);
        }

        var verification = _passwordHasher.VerifyHashedPassword(
            user,
            identity.PasswordHash,
            currentPassword);
        if (verification == PasswordVerificationResult.Failed)
        {
            return await FailureAsync(user.Id, "The current password is incorrect.", cancellationToken);
        }

        identity.ChangePasswordHash(_passwordHasher.HashPassword(user, newPassword!));
        // A password change revokes all previously issued sessions, including
        // sessions on other devices. The current UI asks the user to sign in again.
        user.RotateSecurityStamp();
        await _db.SaveChangesAsync(cancellationToken);

        await RecordAuditSafelyAsync(
            new AuditRecord(
                "Account",
                AuditEventTypes.PasswordChanged,
                AuditOutcomes.Success,
                AuditActorTypes.User,
                ActorUserId: user.Id),
            cancellationToken);

        return new ChangePasswordResult(true, null);
    }

    private async Task<ChangePasswordResult> FailureAsync(
        Guid? userId,
        string reason,
        CancellationToken cancellationToken)
    {
        await RecordAuditSafelyAsync(
            new AuditRecord(
                "Account",
                AuditEventTypes.PasswordChangeFailed,
                AuditOutcomes.Failure,
                userId.HasValue ? AuditActorTypes.User : AuditActorTypes.Anonymous,
                ActorUserId: userId,
                Metadata: new Dictionary<string, object?>
                {
                    ["Reason"] = reason
                }),
            cancellationToken);

        return new ChangePasswordResult(false, reason);
    }

    private async Task RecordAuditSafelyAsync(
        AuditRecord record,
        CancellationToken cancellationToken)
    {
        try
        {
            await _auditService.RecordAuditAsync(record, cancellationToken);
        }
        catch (Exception ex)
        {
            // Account operations must not report a false failure after the
            // password has already been persisted because the audit store is down.
            _logger.LogError(ex, "Failed to persist account audit event {EventType}.", record.EventType);
        }
    }

    private static UserIdentity? SelectSessionIdentity(
        ClaimsPrincipal principal,
        IReadOnlyCollection<UserIdentity> identities)
    {
        var realmId = TryGetRealmId(principal);
        if (realmId.HasValue)
        {
            return identities.FirstOrDefault(identity => identity.AuthRealmId == realmId.Value);
        }

        return identities.FirstOrDefault(identity => identity.AuthRealm?.IsLocal == true)
            ?? identities.FirstOrDefault();
    }

    private static Guid? TryGetUserId(ClaimsPrincipal principal)
    {
        var rawUserId = principal.FindFirst(AuthConstants.AdminUserIdClaim)?.Value
            ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        return Guid.TryParse(rawUserId, out var userId) ? userId : null;
    }

    private static Guid? TryGetRealmId(ClaimsPrincipal principal)
    {
        var rawRealmId = principal.FindFirst(AuthConstants.AuthRealmIdClaim)?.Value;
        return Guid.TryParse(rawRealmId, out var realmId) ? realmId : null;
    }
}
