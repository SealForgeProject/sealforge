using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Web.Auth;

/// <summary>
/// Result of generating a password reset code.
/// </summary>
public record GenerateResetCodeResult(string PlaintextCode, PasswordResetCode Code);

/// <summary>
/// Result of consuming a password reset code.
/// </summary>
public record ConsumeResetCodeResult(bool Success, string? FailureReason);

/// <summary>
/// Admin-assisted password reset / activation code flow.
/// Admins generate high-entropy, single-use, short-lived codes for local users.
/// Users consume the code on a public page to set or reset their password.
/// Only hashes are stored; plaintext is shown once to the admin.
///
/// The interactive issuance path validates the live administrator session and
/// fresh MFA at this service boundary. The operator recovery path is separate so
/// the CLI can issue a recovery code without an HTTP session.
/// </summary>
public class AdminPasswordResetService
{
    private const string AuthorizationError =
        "A fresh MFA-authenticated administrator session is required.";
    private const string RateLimitError =
        "Too many password reset requests. Please try again later.";
    private const string PersistenceError =
        "Password reset code generation is temporarily unavailable. Please try again later.";

    private static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(30);
    private const int CodeByteLength = 32; // 256 bits -> 64 hex characters

    private readonly SealForgeDbContext _db;
    private readonly PasswordHasher<User> _passwordHasher = new();
    private readonly IAuditService _auditService;
    private readonly IAdminActionAuthorizationService _authorizationService;
    private readonly ISessionAuthorizationGuard _sessionGuard;
    private readonly IPasswordResetRateLimiter _rateLimiter;
    private readonly IRateLimitBlockPersistence _rateLimitPersistence;
    private readonly ILogger<AdminPasswordResetService> _logger;

    public AdminPasswordResetService(
        SealForgeDbContext db,
        IAuditService auditService,
        IAdminActionAuthorizationService authorizationService,
        ISessionAuthorizationGuard sessionGuard,
        IPasswordResetRateLimiter rateLimiter,
        IRateLimitBlockPersistence rateLimitPersistence,
        ILogger<AdminPasswordResetService> logger)
    {
        _db = db;
        _auditService = auditService;
        _authorizationService = authorizationService;
        _sessionGuard = sessionGuard;
        _rateLimiter = rateLimiter;
        _rateLimitPersistence = rateLimitPersistence;
        _logger = logger;
    }

    /// <summary>
    /// Interactive issuance path used by the admin UI. The live session and
    /// fresh MFA are checked here, not only in the component.
    /// </summary>
    public async Task<GenerateResetCodeResult> GenerateResetCodeAsync(
        Guid targetUserId,
        string? clientIp,
        CancellationToken cancellationToken = default)
    {
        var authorization = await AuthorizeAdminAsync(cancellationToken);
        if (authorization.AdminUserId is not { } adminUserId)
        {
            await AuditGenerationDeniedAsync(
                authorization.FailureReason ?? AuthorizationError,
                clientIp,
                adminUserId: null,
                cancellationToken);
            throw new InvalidOperationException(authorization.FailureReason ?? AuthorizationError);
        }

        var rateLimitKey = $"admin:{adminUserId}";
        if (!_rateLimiter.IsGenerateAllowed(rateLimitKey))
        {
            await AuditGenerationDeniedAsync(
                "Password reset code generation rate limit reached.",
                clientIp,
                adminUserId,
                cancellationToken);
            throw new InvalidOperationException(RateLimitError);
        }

        // Persist a newly crossed threshold before creating a code. If the
        // durable write fails, no plaintext code can be left unseen by the admin.
        var rateStatus = _rateLimiter.RecordCodeGeneration(rateLimitKey);
        if (rateStatus.NewlyBlocked)
        {
            try
            {
                await _rateLimitPersistence.PersistNewBlocksAsync(cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    ex,
                    "Failed to persist password reset code generation rate limit for {AdminUserId}.",
                    adminUserId);
                throw new InvalidOperationException(PersistenceError);
            }
        }

        return await GenerateResetCodeCoreAsync(
            adminUserId,
            targetUserId,
            clientIp,
            purpose: null,
            cancellationToken);
    }

    /// <summary>
    /// Trusted operator recovery path used by <c>recover-admin</c>. It does not
    /// require an HTTP session or consume the interactive generation limit.
    /// </summary>
    public async Task<GenerateResetCodeResult> GenerateOperatorResetCodeAsync(
        Guid adminUserId,
        Guid targetUserId,
        string? purpose = null,
        CancellationToken cancellationToken = default)
    {
        var adminIsUsable = await _db.Users.AsNoTracking().AnyAsync(
            user => user.Id == adminUserId &&
                user.Enabled &&
                user.IsAdmin &&
                user.DeletedAt == null,
            cancellationToken);
        if (!adminIsUsable)
            throw new InvalidOperationException("An enabled administrator is required.");

        return await GenerateResetCodeCoreAsync(
            adminUserId,
            targetUserId,
            clientIp: null,
            purpose,
            cancellationToken);
    }

    /// <summary>
    /// Validates and consumes a password reset code. Rate limiting and failure
    /// auditing live here so a non-UI caller cannot bypass them.
    /// </summary>
    public async Task<ConsumeResetCodeResult> ConsumeResetCodeAsync(
        string code,
        string newPassword,
        string? clientIp = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(code))
            return new ConsumeResetCodeResult(false, "Reset code is required.");

        if (string.IsNullOrWhiteSpace(newPassword))
            return new ConsumeResetCodeResult(false, "New password is required.");

        var passwordError = PasswordPolicy.ValidateNewPassword(newPassword);
        if (passwordError is not null)
        {
            await RecordConsumeFailureAsync(
                passwordError,
                clientIp,
                targetUserId: null,
                cancellationToken);
            return new ConsumeResetCodeResult(false, passwordError);
        }

        var clientKey = NormalizeClientKey(clientIp);
        if (clientKey is not null && !_rateLimiter.IsConsumeAllowed(clientKey))
        {
            await AuditConsumeFailureAsync(
                "Password reset code consumption rate limit reached.",
                clientIp,
                targetUserId: null,
                cancellationToken);
            return new ConsumeResetCodeResult(false, RateLimitError);
        }

        var result = await ConsumeResetCodeCoreAsync(
            code,
            newPassword,
            clientIp,
            cancellationToken);

        if (result.Success)
        {
            if (clientKey is null)
                return result;

            try
            {
                await _rateLimitPersistence.ClearAfterSuccessAsync(
                    [new RateLimitBlockKey(RateLimitKind.PasswordResetConsume, clientKey)],
                    cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    ex,
                    "Password reset succeeded but the durable consume rate-limit clear failed for {ClientKey}.",
                    clientKey);
            }
        }
        else
        {
            await RecordConsumeFailureAsync(
                result.FailureReason ?? "Password reset code consumption failed.",
                clientIp,
                targetUserId: null,
                cancellationToken);
        }

        return result;
    }

    private async Task<GenerateResetCodeResult> GenerateResetCodeCoreAsync(
        Guid adminUserId,
        Guid targetUserId,
        string? clientIp,
        string? purpose,
        CancellationToken cancellationToken)
    {
        var targetUser = await _db.Users
            .SingleOrDefaultAsync(user => user.Id == targetUserId && user.DeletedAt == null, cancellationToken);
        if (targetUser == null)
            throw new InvalidOperationException("Target user not found.");

        var localRealm = await _db.AuthRealms
            .FirstOrDefaultAsync(
                realm => realm.ProviderType == AuthRealmProviderType.Local &&
                    realm.Enabled &&
                    realm.DeletedAt == null,
                cancellationToken);
        if (localRealm == null)
            throw new InvalidOperationException("Local authentication realm not configured.");

        var localIdentity = await _db.UserIdentities
            .FirstOrDefaultAsync(identity =>
                identity.UserId == targetUserId &&
                identity.AuthRealmId == localRealm.Id &&
                identity.DeletedAt == null,
                cancellationToken);
        if (localIdentity == null)
            throw new InvalidOperationException(
                "Target user has no local identity — cannot generate password reset code.");

        var bytes = new byte[CodeByteLength];
        RandomNumberGenerator.Fill(bytes);
        var plaintextCode = Convert.ToHexString(bytes).ToLowerInvariant();
        var codeHash = _passwordHasher.HashPassword(targetUser, plaintextCode);
        var lookupHash = PasswordResetCode.ComputeLookupHash(plaintextCode);
        var resetCode = new PasswordResetCode(
            targetUserId,
            codeHash,
            adminUserId,
            CodeLifetime,
            purpose,
            lookupHash);

        await using var transaction = _db.Database.IsRelational()
            ? await _db.Database.BeginTransactionAsync(cancellationToken)
            : null;
        try
        {
            var now = DateTimeOffset.UtcNow;
            var previousCodes = await _db.PasswordResetCodes
                .Where(code => code.UserId == targetUserId &&
                    code.UsedAt == null &&
                    code.ExpiresAt > now)
                .ToListAsync(cancellationToken);
            foreach (var previousCode in previousCodes)
                previousCode.MarkUsed();

            _db.PasswordResetCodes.Add(resetCode);
            await _db.SaveChangesAsync(cancellationToken);
            await _auditService.RecordAuditAsync(new AuditRecord(
                "AdminPasswordReset",
                AuditEventTypes.PasswordResetCodeGenerated,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: adminUserId,
                SourceIp: clientIp,
                Metadata: new Dictionary<string, object?>
                {
                    ["TargetUserId"] = targetUserId,
                    ["Purpose"] = purpose ?? "password_reset",
                    ["InvalidatedPreviousCodeCount"] = previousCodes.Count
                }),
                cancellationToken);
            if (transaction != null)
                await transaction.CommitAsync(cancellationToken);

            return new GenerateResetCodeResult(plaintextCode, resetCode);
        }
        catch
        {
            if (transaction != null)
                await transaction.RollbackAsync(CancellationToken.None);
            _db.ChangeTracker.Clear();
            throw;
        }
    }

    private async Task<ConsumeResetCodeResult> ConsumeResetCodeCoreAsync(
        string code,
        string newPassword,
        string? clientIp,
        CancellationToken cancellationToken)
    {
        var lookupHash = PasswordResetCode.ComputeLookupHash(code);
        var now = DateTimeOffset.UtcNow;

        var matchedCode = await _db.PasswordResetCodes
            .AsNoTracking()
            .SingleOrDefaultAsync(candidate => candidate.CodeLookupHash == lookupHash, cancellationToken);
        User? targetUser = null;

        if (matchedCode is not null)
        {
            if (matchedCode.IsUsed)
                return new ConsumeResetCodeResult(false, "This reset code has already been used.");

            if (matchedCode.IsExpired)
                return new ConsumeResetCodeResult(false, "This reset code has expired.");

            targetUser = await _db.Users
                .AsNoTracking()
                .SingleOrDefaultAsync(
                    user => user.Id == matchedCode.UserId && user.DeletedAt == null,
                    cancellationToken);
            if (targetUser is null ||
                _passwordHasher.VerifyHashedPassword(targetUser, matchedCode.CodeHash, code) ==
                    PasswordVerificationResult.Failed)
            {
                return new ConsumeResetCodeResult(false, "Invalid or expired reset code.");
            }
        }
        else
        {
            // Compatibility for rows created before the lookup column existed.
            // A successfully matched legacy row receives the lookup hash when
            // it is consumed, so this scan happens at most once per old code.
            var legacyCodes = await _db.PasswordResetCodes
                .AsNoTracking()
                .Where(candidate => candidate.CodeLookupHash == null &&
                    candidate.UsedAt == null &&
                    candidate.ExpiresAt > now)
                .ToListAsync(cancellationToken);

            foreach (var candidate in legacyCodes)
            {
                var candidateUser = await _db.Users
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        user => user.Id == candidate.UserId && user.DeletedAt == null,
                        cancellationToken);
                if (candidateUser is null)
                    continue;

                if (_passwordHasher.VerifyHashedPassword(
                        candidateUser, candidate.CodeHash, code) == PasswordVerificationResult.Failed)
                {
                    continue;
                }

                matchedCode = candidate;
                targetUser = candidateUser;
                break;
            }

            if (matchedCode is null || targetUser is null)
                return new ConsumeResetCodeResult(false, "Invalid or expired reset code.");
        }

        await using var transaction = _db.Database.IsRelational()
            ? await _db.Database.BeginTransactionAsync(cancellationToken)
            : null;
        try
        {
            var claimedCode = await _db.PasswordResetCodes
                .SingleOrDefaultAsync(candidate =>
                    candidate.Id == matchedCode.Id &&
                    candidate.UsedAt == null &&
                    candidate.ExpiresAt > now,
                    cancellationToken);
            if (claimedCode is null)
            {
                if (transaction != null)
                    await transaction.RollbackAsync(CancellationToken.None);
                return new ConsumeResetCodeResult(false, "This reset code has already been used or expired.");
            }

            var trackedUser = await _db.Users
                .SingleOrDefaultAsync(
                    user => user.Id == matchedCode.UserId && user.DeletedAt == null,
                    cancellationToken);
            if (trackedUser is null)
            {
                if (transaction != null)
                    await transaction.RollbackAsync(CancellationToken.None);
                return new ConsumeResetCodeResult(false, "Invalid or expired reset code.");
            }

            var identity = await _db.UserIdentities
                .Include(candidate => candidate.AuthRealm)
                .FirstOrDefaultAsync(candidate =>
                    candidate.UserId == trackedUser.Id &&
                    candidate.DeletedAt == null &&
                    candidate.AuthRealm != null &&
                    candidate.AuthRealm.ProviderType == AuthRealmProviderType.Local,
                    cancellationToken);
            if (identity is null)
            {
                if (transaction != null)
                    await transaction.RollbackAsync(CancellationToken.None);
                return new ConsumeResetCodeResult(false, "This account has no local password to reset.");
            }

            if (claimedCode.CodeLookupHash is null)
                claimedCode.SetLookupHash(lookupHash);

            identity.ChangePasswordHash(_passwordHasher.HashPassword(trackedUser, newPassword));
            trackedUser.RotateSecurityStamp();
            claimedCode.MarkUsed();

            await _db.SaveChangesAsync(cancellationToken);
            await _auditService.RecordAuditAsync(new AuditRecord(
                "PasswordReset",
                AuditEventTypes.PasswordResetCodeConsumed,
                AuditOutcomes.Success,
                AuditActorTypes.User,
                ActorUserId: trackedUser.Id,
                SourceIp: clientIp,
                Metadata: new Dictionary<string, object?>
                {
                    ["TargetUserId"] = trackedUser.Id,
                    ["CodeId"] = claimedCode.Id,
                    ["CreatedByAdminUserId"] = claimedCode.CreatedByAdminUserId,
                    ["Purpose"] = claimedCode.Purpose ?? "password_reset"
                }),
                cancellationToken);
            if (transaction != null)
                await transaction.CommitAsync(cancellationToken);

            return new ConsumeResetCodeResult(true, null);
        }
        catch (DbUpdateConcurrencyException)
        {
            if (transaction != null)
                await transaction.RollbackAsync(CancellationToken.None);
            _db.ChangeTracker.Clear();
            return new ConsumeResetCodeResult(false, "This reset code has already been used.");
        }
        catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException
            { SqlState: Npgsql.PostgresErrorCodes.SerializationFailure })
        {
            if (transaction != null)
                await transaction.RollbackAsync(CancellationToken.None);
            _db.ChangeTracker.Clear();
            return new ConsumeResetCodeResult(false, "This reset code has already been used.");
        }
        catch
        {
            if (transaction != null)
                await transaction.RollbackAsync(CancellationToken.None);
            _db.ChangeTracker.Clear();
            throw;
        }
    }

    private async Task<(Guid? AdminUserId, string? FailureReason)> AuthorizeAdminAsync(
        CancellationToken cancellationToken)
    {
        var guardResult = await _sessionGuard.AuthorizeAsync(
            "PasswordReset",
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        if (!guardResult.IsAuthorized)
            return (null, guardResult.FailureReason ?? AuthorizationError);

        var authorization = await _authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin ||
            !authorization.IsMfaAuthenticated ||
            !authorization.IsMfaFresh ||
            !Guid.TryParse(authorization.AdminUserId, out var adminUserId))
        {
            return (null, AuthorizationError);
        }

        var isCurrentAdmin = await _db.Users.AsNoTracking().AnyAsync(
            user => user.Id == adminUserId &&
                user.Enabled &&
                user.IsAdmin &&
                user.DeletedAt == null,
            cancellationToken);

        return isCurrentAdmin
            ? (adminUserId, null)
            : (null, AuthorizationError);
    }

    private async Task AuditGenerationDeniedAsync(
        string reason,
        string? clientIp,
        Guid? adminUserId,
        CancellationToken cancellationToken)
    {
        try
        {
            await _auditService.RecordAuditAsync(new AuditRecord(
                "AdminPasswordReset",
                AuditEventTypes.PasswordResetCodeGeneratedDenied,
                AuditOutcomes.Denied,
                adminUserId.HasValue ? AuditActorTypes.AdminUser : AuditActorTypes.Anonymous,
                ActorUserId: adminUserId,
                SourceIp: clientIp,
                Metadata: new Dictionary<string, object?>
                {
                    ["Reason"] = reason
                }),
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to audit denied password reset code generation.");
        }
    }

    private async Task RecordConsumeFailureAsync(
        string reason,
        string? clientIp,
        Guid? targetUserId,
        CancellationToken cancellationToken)
    {
        var clientKey = NormalizeClientKey(clientIp);
        if (clientKey is not null)
        {
            var status = _rateLimiter.RecordFailedConsume(clientKey);
            if (status.NewlyBlocked)
            {
                try
                {
                    await _rateLimitPersistence.PersistNewBlocksAsync(cancellationToken);
                }
                catch (Exception ex)
                {
                    _logger.LogError(
                        ex,
                        "Failed to persist password reset code consumption rate limit for {ClientKey}.",
                        clientKey);
                }
            }
        }

        await AuditConsumeFailureAsync(reason, clientIp, targetUserId, cancellationToken);
    }

    private async Task AuditConsumeFailureAsync(
        string reason,
        string? clientIp,
        Guid? targetUserId,
        CancellationToken cancellationToken)
    {
        try
        {
            await _auditService.RecordAuditAsync(new AuditRecord(
                "PasswordReset",
                AuditEventTypes.PasswordResetCodeConsumeFailed,
                AuditOutcomes.Failure,
                AuditActorTypes.Anonymous,
                ActorUserId: targetUserId,
                SourceIp: clientIp,
                Metadata: new Dictionary<string, object?>
                {
                    ["Reason"] = reason
                }),
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to audit failed password reset code consumption.");
        }
    }

    // Missing client IP never becomes a shared rate-limit bucket. The reset
    // code itself is 256-bit material, so skipping the IP counter is safe.
    private static string? NormalizeClientKey(string? clientIp) =>
        string.IsNullOrWhiteSpace(clientIp) ? null : clientIp.Trim();
}
