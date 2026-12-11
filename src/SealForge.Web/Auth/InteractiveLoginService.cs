using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Application.Policies;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Infrastructure.Services;

namespace SealForge.Web.Auth;

/// <summary>
/// Result of an interactive login attempt.
/// </summary>
public record InteractiveLoginResult(bool Success, string? FailureReason, ClaimsPrincipal? Principal);

/// <summary>
/// Result of validating the password stage of an interactive login.
/// No authenticated principal is created until MFA verification succeeds.
/// </summary>
public record InteractiveCredentialValidationResult(
    bool Success,
    string? FailureReason,
    bool RequiresMfaEnrollment = false);

/// <summary>Safe realm option exposed to the login UI.</summary>
public sealed record LoginRealmOption(Guid Id, string Name);

/// <summary>
/// Result of a passkey (FIDO2) assertion attempt. **Future capability — NOT available in V1.0.0.**
/// V1 MFA is TOTP-only per user decision. This type is a stub to ensure the contract
/// surface compiles; it always fails closed.
/// </summary>
public record PasskeyAssertionResult(bool Success, string? FailureReason);

/// <summary>
/// V1 interactive login service providing password+TOTP authentication
/// and recovery code handling.
///
/// Passkey/FIDO2 is a **future capability only** — V1 MFA is exclusively TOTP
/// per user decision. The <see cref="PasskeyAssertionResult"/> type and
/// <see cref="AssertPasskey"/> method are contract surface stubs that always
/// fail closed; they are NOT usable in V1.0.0.
///
/// Password hashing uses ASP.NET Core <see cref="PasswordHasher{TUser}"/>.
/// TOTP secrets are stored encrypted at rest via <see cref="ISecretProtector"/>.
/// Recovery codes are hashed and stored in the <see cref="RecoveryCode"/> table.
///
/// All login outcomes (success, failure, TOTP failure, denied) are audited via
/// <see cref="IAuditService"/> with secret-free metadata.
/// </summary>
public class InteractiveLoginService
{
    private readonly SealForgeDbContext _db;
    private readonly PasswordHasher<User> _passwordHasher;
    private readonly IInteractiveMfaPolicy _mfaPolicy;
    private readonly ISecretProtector _secretProtector;
    private readonly ILogger<InteractiveLoginService> _logger;
    private readonly IAuditService _auditService;
    private readonly ILdapLoginPolicy _ldapLoginPolicy;
    private readonly ILdapAuthenticator _ldapAuthenticator;
    private readonly IInteractiveLoginRateLimiter _rateLimiter;
    private readonly ILoginRateLimitAuditPublisher _rateLimitAuditPublisher;
    private readonly IRateLimitBlockPersistence? _blockPersistence;
    private readonly ITotpVerificationService _totpVerificationService;

    /// <summary>
    /// Server-authoritative session store. Every newly minted sid must be
    /// registered here; otherwise the 30s revalidating auth-state provider
    /// fails closed (EntryNotFound) and the session is dropped within 30s.
    /// </summary>
    private readonly ISessionActivityStore? _sessionActivityStore;

    private const string RateLimitedFailureMessage = "Too many login attempts. Please try again later.";
    private const string InMemoryProviderName = "Microsoft.EntityFrameworkCore.InMemory";
    private static readonly ConcurrentDictionary<Guid, SemaphoreSlim> NonRelationalRecoveryCodeConsumptionLocks = new();

    /// <summary>
    /// Formats a rate-limit failure message with the remaining block time.
    /// </summary>
    private static string RateLimitedMessage(TimeSpan blockDuration)
    {
        var totalSeconds = (int)Math.Ceiling(blockDuration.TotalSeconds);
        if (totalSeconds <= 0)
            return RateLimitedFailureMessage;

        if (totalSeconds < 60)
            return $"Too many attempts. Try again in {totalSeconds} second{(totalSeconds == 1 ? "" : "s")}.";

        var minutes = totalSeconds / 60;
        var remainderSeconds = totalSeconds % 60;
        return remainderSeconds > 0
            ? $"Too many attempts. Try again in {minutes} minute{(minutes == 1 ? "" : "s")} and {remainderSeconds} second{(remainderSeconds == 1 ? "" : "s")}."
            : $"Too many attempts. Try again in {minutes} minute{(minutes == 1 ? "" : "s")}.";
    }
    private sealed record CredentialValidation(
        bool Success,
        string? FailureReason,
        User? User,
        AuthRealm? Realm);

    public InteractiveLoginService(
        SealForgeDbContext db,
        IInteractiveMfaPolicy mfaPolicy,
        ISecretProtector secretProtector,
        ILogger<InteractiveLoginService> logger,
        IAuditService auditService,
        ILdapLoginPolicy? ldapLoginPolicy = null,
        ILdapAuthenticator? ldapAuthenticator = null,
        IInteractiveLoginRateLimiter? rateLimiter = null,
        ILoginRateLimitAuditPublisher? rateLimitAuditPublisher = null,
        ITotpVerificationService? totpVerificationService = null,
        ISessionActivityStore? sessionActivityStore = null,
        IRateLimitBlockPersistence? blockPersistence = null)
    {
        _db = db;
        _passwordHasher = new PasswordHasher<User>();
        _mfaPolicy = mfaPolicy;
        _secretProtector = secretProtector;
        _logger = logger;
        _auditService = auditService;
        _ldapLoginPolicy = ldapLoginPolicy ?? new LdapLoginPolicy();
        _ldapAuthenticator = ldapAuthenticator ?? new UnavailableLdapAuthenticator();
        _rateLimiter = rateLimiter ?? new InMemoryInteractiveLoginRateLimiter();
        _rateLimitAuditPublisher = rateLimitAuditPublisher ?? new LoginRateLimitAuditPublisher(_auditService);
        _totpVerificationService = totpVerificationService ?? new TotpVerificationService(
            _db,
            _secretProtector,
            TimeProvider.System);
        _sessionActivityStore = sessionActivityStore;
        _blockPersistence = blockPersistence;
    }

    /// <summary>
    /// Backwards-compatible local-realm login entry point. The login UI uses the
    /// realm-selecting overload below; this overload is retained for callers that
    /// explicitly target the built-in local realm.
    /// </summary>
    public async Task<InteractiveLoginResult> LoginWithPasswordAsync(
        string username,
        string password,
        string? totpCode = null,
        string? clientIp = null)
    {
        var localRealm = await FindLocalRealmAsync();
        if (localRealm == null)
        {
            return Failure("Local authentication realm not configured");
        }

        return await LoginWithPasswordAsync(
            localRealm.Id,
            username,
            password,
            totpCode,
            clientIp: clientIp);
    }

    /// <summary>
    /// Attempts login against the realm selected by the user. No global LDAP/local
    /// mode exists: the selected realm determines the authentication mechanism.
    /// </summary>
    public async Task<InteractiveLoginResult> LoginWithPasswordAsync(
        Guid realmId,
        string username,
        string password,
        string? totpCode = null,
        CancellationToken cancellationToken = default,
        string? clientIp = null)
    {
        var validation = await ValidateCredentialsCoreAsync(
            realmId,
            username,
            password,
            clientIp,
            cancellationToken);

        if (!validation.Success || validation.User is null || validation.Realm is null)
        {
            return Failure(validation.FailureReason ?? "Invalid username or password");
        }

        return await CompleteInteractiveLoginAsync(
            validation.User,
            validation.Realm,
            username,
            clientIp,
            totpCode,
            cancellationToken);
    }

    /// <summary>
    /// Validates only the selected realm, username, and password for the first
    /// step of the interactive login UI. This method deliberately does not
    /// validate TOTP, create claims, or complete an authenticated session.
    /// </summary>
    public async Task<InteractiveCredentialValidationResult> ValidateCredentialsAsync(
        Guid realmId,
        string username,
        string password,
        CancellationToken cancellationToken = default,
        string? clientIp = null)
    {
        var validation = await ValidateCredentialsCoreAsync(
            realmId,
            username,
            password,
            clientIp,
            cancellationToken);

        var validatedUser = validation.User;
        if (!validation.Success || validatedUser is null)
        {
            return new InteractiveCredentialValidationResult(
                validation.Success,
                validation.FailureReason);
        }

        var mfaState = await _db.MfaStates
            .AsNoTracking()
            .FirstOrDefaultAsync(
                state => state.UserId == validatedUser.Id,
                cancellationToken);
        var requiresMfaEnrollment = mfaState is not null &&
            (mfaState.ResetRequired || mfaState.RecoveryCodeReenrollRequired || !mfaState.Enrolled);

        return new InteractiveCredentialValidationResult(
            validation.Success,
            validation.FailureReason,
            requiresMfaEnrollment);
    }

    /// <summary>
    /// Returns only enabled, available login realms. Bind settings and secrets are
    /// deliberately not projected into this DTO.
    /// </summary>
    private IQueryable<AuthRealm> AvailableLoginRealms()
        => _db.AuthRealms
            .AsNoTracking()
            .Where(r =>
                r.Enabled &&
                r.DeletedAt == null &&
                (r.ProviderType == AuthRealmProviderType.Local || r.ProviderType == AuthRealmProviderType.Ldap));

    /// <summary>
    /// Returns only enabled, available login realms. Bind settings and secrets are
    /// deliberately not projected into this DTO.
    /// </summary>
    public async Task<IReadOnlyList<LoginRealmOption>> GetLoginRealmsAsync(
        CancellationToken cancellationToken = default)
    {
        return await AvailableLoginRealms()
            .OrderByDescending(r => r.ProviderType == AuthRealmProviderType.Local)
            .ThenBy(r => r.Name)
            .Select(r => new LoginRealmOption(r.Id, r.Name))
            .ToListAsync(cancellationToken);
    }

    private async Task<AuthRealm?> FindLoginRealmAsync(
        Guid realmId,
        CancellationToken cancellationToken)
    {
        return await AvailableLoginRealms()
            .FirstOrDefaultAsync(r => r.Id == realmId, cancellationToken);
    }

    private Task<AuthRealm?> FindLocalRealmAsync()
        => AvailableLoginRealms()
            .FirstOrDefaultAsync(r => r.ProviderType == AuthRealmProviderType.Local);

    private async Task<CredentialValidation> ValidateCredentialsCoreAsync(
        Guid realmId,
        string username,
        string password,
        string? clientIp,
        CancellationToken cancellationToken,
        bool recoveryLogin = false)
    {
        var rateLimitFailure = await GetRateLimitFailureAsync(clientIp, username, null, cancellationToken);
        if (rateLimitFailure != null)
        {
            return new CredentialValidation(false, rateLimitFailure.FailureReason, null, null);
        }

        var realm = await FindLoginRealmAsync(realmId, cancellationToken);
        if (realm is not null)
        {
            switch (realm.ProviderType)
            {
                case AuthRealmProviderType.Local:
                    return await ValidateLocalCredentialsAsync(realm, username, password, clientIp, cancellationToken, recoveryLogin);
                case AuthRealmProviderType.Ldap:
                    return await ValidateLdapCredentialsAsync(realm, username, password, clientIp, cancellationToken, recoveryLogin);
            }
        }

        var failure = await RecordLoginFailureAndReturnAsync(
            clientIp,
            username,
            null,
            "RealmUnavailable",
            "Selected authentication realm is unavailable",
            cancellationToken, recoveryLogin);
        return new CredentialValidation(false, failure.FailureReason, null, null);
    }

    private async Task<CredentialValidation> ValidateLocalCredentialsAsync(
        AuthRealm realm,
        string username,
        string password,
        string? clientIp,
        CancellationToken cancellationToken,
        bool recoveryLogin = false)
    {
        var usernameLookup = username?.Trim().ToLowerInvariant();
        var identity = await _db.UserIdentities
            .Include(ui => ui.AuthRealm)
            .FirstOrDefaultAsync(ui =>
                ui.AuthRealmId == realm.Id &&
                ui.Username.ToLower() == usernameLookup &&
                ui.Enabled && ui.DeletedAt == null,
                cancellationToken);

        if (identity == null || string.IsNullOrWhiteSpace(identity.PasswordHash))
        {
            var failure = await RecordLoginFailureAndReturnAsync(
                clientIp,
                username,
                null,
                "UserNotFoundOrDisabled",
                "Invalid username or password",
                cancellationToken, recoveryLogin);
            return new CredentialValidation(false, failure.FailureReason, null, null);
        }

        var user = await _db.Users
            .FirstOrDefaultAsync(u => u.Id == identity.UserId, cancellationToken);
        if (user == null || !user.Enabled || user.DeletedAt.HasValue)
        {
            var failure = await RecordLoginFailureAndReturnAsync(
                clientIp,
                username,
                identity.UserId,
                "UserDisabled",
                "User account is disabled",
                cancellationToken, recoveryLogin);
            return new CredentialValidation(false, failure.FailureReason, null, null);
        }

        var passwordResult = _passwordHasher.VerifyHashedPassword(user, identity.PasswordHash, password);
        if (passwordResult == PasswordVerificationResult.Failed)
        {
            var failure = await RecordLoginFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "InvalidPassword",
                "Invalid username or password",
                cancellationToken, recoveryLogin);
            return new CredentialValidation(false, failure.FailureReason, null, null);
        }

        return new CredentialValidation(true, null, user, realm);
    }

    private async Task<CredentialValidation> ValidateLdapCredentialsAsync(
        AuthRealm realm,
        string username,
        string password,
        string? clientIp,
        CancellationToken cancellationToken,
        bool recoveryLogin = false)
    {
        var usernameLookup = username?.Trim().ToLowerInvariant();
        // Lookup is intentionally constrained to the selected realm and an
        // existing identity. There is no LDAP auto-provision or username merge.
        var identity = await _db.UserIdentities
            .Include(ui => ui.AuthRealm)
            .FirstOrDefaultAsync(ui =>
                ui.AuthRealmId == realm.Id &&
                ui.Username.ToLower() == usernameLookup &&
                ui.Enabled && ui.DeletedAt == null,
                cancellationToken);

        if (identity == null)
        {
            var failure = await RecordLoginFailureAndReturnAsync(
                clientIp,
                username,
                null,
                "LdapIdentityNotFound",
                "Invalid username or password",
                cancellationToken, recoveryLogin);
            return new CredentialValidation(false, failure.FailureReason, null, null);
        }

        var user = await _db.Users
            .FirstOrDefaultAsync(u => u.Id == identity.UserId, cancellationToken);
        var policyResult = _ldapLoginPolicy.CanLogin(user, identity);
        if (!policyResult.Allowed || user == null || user.DeletedAt.HasValue)
        {
            var failure = await RecordLoginFailureAndReturnAsync(
                clientIp,
                username,
                user?.Id,
                "LdapIdentityDenied",
                policyResult.Reason,
                cancellationToken, recoveryLogin);
            return new CredentialValidation(false, failure.FailureReason, null, null);
        }

        // The provider is fail-closed when LDAP is unavailable. Crucially, this
        // path never falls back to PasswordHash, even if legacy data is malformed.
        var ldapResult = await _ldapAuthenticator.AuthenticateAsync(
            realm,
            identity,
            password,
            cancellationToken);
        if (!ldapResult.Succeeded)
        {
            var failureMessage = ldapResult.FailureReason ?? "LDAP authentication failed";
            var failure = await RecordLoginFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "LdapAuthenticationFailed",
                failureMessage,
                cancellationToken, recoveryLogin);
            return new CredentialValidation(false, failure.FailureReason, null, null);
        }

        // A provider must not silently authenticate a different directory object
        // than the one explicitly linked to this SealForge identity.
        if (!string.IsNullOrWhiteSpace(ldapResult.DistinguishedName) &&
            !string.Equals(
                ldapResult.DistinguishedName,
                identity.DistinguishedName,
                StringComparison.OrdinalIgnoreCase))
        {
            var failure = await RecordLoginFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "LdapIdentityMismatch",
                "LDAP identity does not match the linked SealForge identity",
                cancellationToken, recoveryLogin);
            return new CredentialValidation(false, failure.FailureReason, null, null);
        }

        return new CredentialValidation(true, null, user, realm);
    }

    private async Task<InteractiveLoginResult> CompleteInteractiveLoginAsync(
        User user,
        AuthRealm realm,
        string username,
        string? clientIp,
        string? totpCode,
        CancellationToken cancellationToken)
    {
        var mfaState = await _db.MfaStates
            .FirstOrDefaultAsync(ms => ms.UserId == user.Id, cancellationToken);

        // MFA is mandatory for every interactive realm, including LDAP. A missing
        // state is not an enrollment session; login must fail closed.
        if (mfaState == null)
        {
            return await RecordTotpFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "MfaNotEnrolled",
                "MFA enrollment is required",
                cancellationToken);
        }

        if (mfaState.ResetRequired ||
            mfaState.RecoveryCodeReenrollRequired ||
            !mfaState.Enrolled)
        {
            return await CreateMfaEnrollmentSessionAsync(
                user,
                realm,
                mfaState,
                username,
                clientIp,
                cancellationToken);
        }

        var mfaResult = _mfaPolicy.CanProceed(mfaState);
        if (!mfaResult.Allowed || !mfaState.Enrolled)
        {
            var reason = mfaResult.Allowed
                ? "MFA enrollment is required"
                : mfaResult.Reason;
            return await RecordTotpFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "MfaPolicyDenied",
                reason,
                cancellationToken);
        }

        if (string.IsNullOrWhiteSpace(totpCode))
        {
            return await RecordTotpFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "TotpMissing",
                "TOTP code is required",
                cancellationToken);
        }

        var totpVerification = await _totpVerificationService.VerifyAndConsumeAsync(
            mfaState.Id,
            totpCode,
            cancellationToken);
        if (totpVerification.Outcome != TotpVerificationOutcome.Accepted)
        {
            return await RecordTotpFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "InvalidTotp",
                "Invalid TOTP code",
                cancellationToken);
        }

        var isMfaEnrolledAndValid = true;
        var now = DateTimeOffset.UtcNow;
        var sid = GenerateSessionId();
        _sessionActivityStore?.Register(sid, user.Id, now);
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, user.DisplayName),
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(AuthConstants.AdminUserIdClaim, user.Id.ToString()),
            new(AuthConstants.MfaStateIdClaim, mfaState.Id.ToString()),
            new(AuthConstants.DisplayNameClaim, user.DisplayName),
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new(AuthConstants.AuthRealmIdClaim, realm.Id.ToString()),
            new(AuthConstants.AuthRealmNameClaim, realm.Name),
            new(ClaimTypes.Role, "InteractiveUser"),
            new(AuthConstants.SecurityStampClaim, user.SecurityStamp),
            new(AuthConstants.SessionCreatedAtClaim, now.ToString("O")),
            new(AuthConstants.SessionIdClaim, sid),
            new(AuthConstants.LastActivityAtClaim, now.ToString("O")),
        };

        if (isMfaEnrolledAndValid)
        {
            claims.Add(new(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue));
            claims.Add(new(AuthConstants.MfaVerifiedAtClaim, now.ToString("O")));
        }

        if (user.IsAdmin && isMfaEnrolledAndValid)
        {
            claims.Add(new(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue));
        }

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);

        await _auditService.RecordAuditAsync(new AuditRecord(
            "InteractiveLogin",
            AuditEventTypes.InteractiveLoginSuccess,
            AuditOutcomes.Success,
            AuditActorTypes.User,
            ActorUserId: user.Id,
            Metadata: new Dictionary<string, object?>
            {
                ["Realm"] = realm.Name,
                ["MfaEnrolled"] = isMfaEnrolledAndValid,
                ["IsAdmin"] = user.IsAdmin
            }),
            cancellationToken);

        _logger.LogInformation(
            "Interactive login success for user {UserId} in realm {Realm} (Admin: {IsAdmin}, MFA: {MfaEnrolled})",
            user.Id, realm.Name, user.IsAdmin, isMfaEnrolledAndValid);

        await ResetRateLimitAsync(clientIp, username, cancellationToken);

        return new InteractiveLoginResult(true, null, principal);
    }

    /// <summary>
    /// Creates a short-lived, limited interactive session for a user who has
    /// passed the password stage but has not enrolled MFA yet. The session has
    /// no MFA or admin claims, so it can only reach the enrollment flow.
    /// </summary>
    private async Task<InteractiveLoginResult> CreateMfaEnrollmentSessionAsync(
        User user,
        AuthRealm realm,
        MfaState mfaState,
        string username,
        string? clientIp,
        CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var sid = GenerateSessionId();
        _sessionActivityStore?.Register(sid, user.Id, now);
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, user.DisplayName),
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(AuthConstants.AdminUserIdClaim, user.Id.ToString()),
            new(AuthConstants.MfaStateIdClaim, mfaState.Id.ToString()),
            new(AuthConstants.DisplayNameClaim, user.DisplayName),
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new(AuthConstants.AuthRealmIdClaim, realm.Id.ToString()),
            new(AuthConstants.AuthRealmNameClaim, realm.Name),
            new(ClaimTypes.Role, "InteractiveUser"),
            new(AuthConstants.SecurityStampClaim, user.SecurityStamp),
            new(AuthConstants.SessionCreatedAtClaim, now.ToString("O")),
            new(AuthConstants.SessionIdClaim, sid),
            new(AuthConstants.LastActivityAtClaim, now.ToString("O")),
        };

        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            claims,
            CookieAuthenticationDefaults.AuthenticationScheme));

        await _auditService.RecordAuditAsync(new AuditRecord(
            "InteractiveLogin",
            AuditEventTypes.InteractiveLoginSuccess,
            AuditOutcomes.Success,
            AuditActorTypes.User,
            ActorUserId: user.Id,
            Metadata: new Dictionary<string, object?>
            {
                ["Realm"] = realm.Name,
                ["MfaEnrolled"] = false,
                ["MfaEnrollmentRequired"] = true,
                ["LimitedEnrollmentSession"] = true
            }),
            cancellationToken);

        await ResetRateLimitAsync(clientIp, username, cancellationToken);
        return new InteractiveLoginResult(
            true,
            "MFA enrollment is required",
            principal);
    }

    /// <summary>
    /// Handles recovery code usage for the built-in local realm. Recovery login is
    /// a limited re-enrollment session and does not grant MFA/admin claims.
    /// </summary>
    public async Task<InteractiveLoginResult> LoginWithRecoveryCodeAsync(
        string username,
        string password,
        string recoveryCode,
        string? clientIp = null)
    {
        var localRealm = await FindLocalRealmAsync();
        if (localRealm == null)
        {
            return await RecordRecoveryFailureAndReturnAsync(
                clientIp,
                username,
                null,
                "RealmUnavailable",
                "Local authentication realm not configured",
                CancellationToken.None);
        }

        return await LoginWithRecoveryCodeAsync(
            localRealm.Id,
            username,
            password,
            recoveryCode,
            clientIp: clientIp);
    }

    /// <summary>
    /// Handles recovery login after validating the selected realm's credentials.
    /// LDAP passwords are always verified by the directory, never locally.
    /// </summary>
    public async Task<InteractiveLoginResult> LoginWithRecoveryCodeAsync(
        Guid realmId,
        string username,
        string password,
        string recoveryCode,
        CancellationToken cancellationToken = default,
        string? clientIp = null)
    {
        var validation = await ValidateCredentialsCoreAsync(
            realmId, username, password, clientIp, cancellationToken, recoveryLogin: true);
        if (!validation.Success || validation.User is null || validation.Realm is null)
            return Failure(validation.FailureReason ?? "Invalid username or password");

        var user = validation.User;
        var realm = validation.Realm;

        if (string.IsNullOrWhiteSpace(recoveryCode))
        {
            return await RecordRecoveryFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "RecoveryCodeMissing",
                "Recovery code is required",
                cancellationToken);
        }

        var storedCodes = await _db.RecoveryCodes
            .AsNoTracking()
            .Where(rc => rc.UserId == user.Id && rc.UsedAt == null)
            .ToListAsync(cancellationToken);

        if (storedCodes.Count == 0)
        {
            return await RecordRecoveryFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "NoValidRecoveryCodes",
                "No valid recovery code is available — contact an administrator",
                cancellationToken);
        }

        RecoveryCode? matchedCode = null;
        foreach (var storedCode in storedCodes)
        {
            var result = _passwordHasher.VerifyHashedPassword(user, storedCode.CodeHash, recoveryCode);
            if (result != PasswordVerificationResult.Failed)
            {
                matchedCode = storedCode;
                break;
            }
        }

        if (matchedCode == null)
        {
            _logger.LogWarning("Invalid recovery code attempt for user {UserId}", user.Id);
            return await RecordRecoveryFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "InvalidRecoveryCode",
                "Invalid recovery code",
                cancellationToken);
        }

        if (!await ConsumeRecoveryCodeAndStartMfaReenrollmentAsync(
                matchedCode,
                user,
                realm,
                cancellationToken))
        {
            return await RecordRecoveryFailureAndReturnAsync(
                clientIp,
                username,
                user.Id,
                "RecoveryCodeAlreadyConsumed",
                "Invalid recovery code",
                cancellationToken);
        }

        var now = DateTimeOffset.UtcNow;
        var sid = GenerateSessionId();
        _sessionActivityStore?.Register(sid, user.Id, now);
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, user.DisplayName),
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(AuthConstants.AdminUserIdClaim, user.Id.ToString()),
            new(AuthConstants.DisplayNameClaim, user.DisplayName),
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new(AuthConstants.AuthRealmIdClaim, realm.Id.ToString()),
            new(AuthConstants.AuthRealmNameClaim, realm.Name),
            new(ClaimTypes.Role, "InteractiveUser"),
            new(AuthConstants.SecurityStampClaim, user.SecurityStamp),
            new(AuthConstants.SessionCreatedAtClaim, now.ToString("O")),
            new(AuthConstants.SessionIdClaim, sid),
            new(AuthConstants.LastActivityAtClaim, now.ToString("O")),
            // Intentionally no MfaAuthenticatedClaim or AdminRoleClaim.
        };

        var identity_ = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity_);

        await ResetRateLimitAsync(clientIp, username, cancellationToken);

        _logger.LogWarning("Recovery code used for user {UserId} in realm {Realm} — MFA re-enrollment required", user.Id, realm.Name);

        return new InteractiveLoginResult(true, "MFA re-enrollment required after recovery code use", principal);
    }

    private async Task<bool> ConsumeRecoveryCodeAndStartMfaReenrollmentAsync(
        RecoveryCode matchedCode,
        User user,
        AuthRealm realm,
        CancellationToken cancellationToken)
    {
        // EF Core's InMemory provider does not implement ExecuteUpdate. Preserve
        // deterministic unit-test behavior without weakening relational production
        // semantics, where the guarded update below is the authoritative operation.
        if (string.Equals(_db.Database.ProviderName, InMemoryProviderName, StringComparison.Ordinal))
        {
            return await ConsumeRecoveryCodeForInMemoryProviderAsync(
                matchedCode,
                user,
                realm,
                cancellationToken);
        }

        // A non-relational provider cannot make this one-time-use operation safe
        // across application instances, so fail closed rather than issuing access.
        if (!_db.Database.IsRelational())
        {
            return false;
        }

        await using var transaction = await _db.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            var usedAt = DateTimeOffset.UtcNow;
            var consumed = await _db.RecoveryCodes
                .Where(code =>
                    code.Id == matchedCode.Id &&
                    code.UserId == user.Id &&
                    code.UsedAt == null)
                .ExecuteUpdateAsync(
                    setters => setters.SetProperty(code => code.UsedAt, (DateTimeOffset?)usedAt),
                    cancellationToken);
            if (consumed != 1)
            {
                return false;
            }

            await StartMfaReenrollmentAndRotateSecurityStampAsync(user, cancellationToken);
            await _db.SaveChangesAsync(cancellationToken);
            await RecordRecoverySuccessAsync(user, realm, cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            return true;
        }
        catch
        {
            await transaction.RollbackAsync(CancellationToken.None);
            throw;
        }
    }

    private async Task<bool> ConsumeRecoveryCodeForInMemoryProviderAsync(
        RecoveryCode matchedCode,
        User user,
        AuthRealm realm,
        CancellationToken cancellationToken)
    {
        var consumptionLock = NonRelationalRecoveryCodeConsumptionLocks.GetOrAdd(
            matchedCode.Id,
            _ => new SemaphoreSlim(1, 1));
        await consumptionLock.WaitAsync(cancellationToken);
        try
        {
            var currentCode = await _db.RecoveryCodes.SingleOrDefaultAsync(
                code =>
                    code.Id == matchedCode.Id &&
                    code.UserId == user.Id &&
                    code.UsedAt == null,
                cancellationToken);
            if (currentCode == null)
            {
                return false;
            }

            currentCode.MarkUsed();
            await StartMfaReenrollmentAndRotateSecurityStampAsync(user, cancellationToken);
            await _db.SaveChangesAsync(cancellationToken);
            await RecordRecoverySuccessAsync(user, realm, cancellationToken);
            return true;
        }
        finally
        {
            consumptionLock.Release();
        }
    }

    private async Task StartMfaReenrollmentAndRotateSecurityStampAsync(
        User user,
        CancellationToken cancellationToken)
    {
        var mfaState = await _db.MfaStates
            .FirstOrDefaultAsync(state => state.UserId == user.Id, cancellationToken);
        if (mfaState == null)
        {
            mfaState = new MfaState(user.Id);
            _db.MfaStates.Add(mfaState);
        }

        mfaState.ClearProtectedTotpData();
        mfaState.MarkRecoveryCodeReenrollRequired();
        user.RotateSecurityStamp();
    }

    private Task RecordRecoverySuccessAsync(
        User user,
        AuthRealm realm,
        CancellationToken cancellationToken)
    {
        return _auditService.RecordAuditAsync(new AuditRecord(
            "InteractiveLogin",
            AuditEventTypes.InteractiveLoginRecoveryCodeSuccess,
            AuditOutcomes.Success,
            AuditActorTypes.User,
            ActorUserId: user.Id,
            Metadata: new Dictionary<string, object?>
            {
                ["Realm"] = realm.Name,
                ["RecoveryCodeUsed"] = true
            }),
            cancellationToken);
    }

    private async Task RecordRecoveryFailureAsync(
        Guid? userId,
        string reason,
        CancellationToken cancellationToken)
    {
        await _auditService.RecordAuditAsync(new AuditRecord(
            "InteractiveLogin",
            AuditEventTypes.InteractiveLoginRecoveryCodeFailure,
            AuditOutcomes.Failure,
            userId.HasValue ? AuditActorTypes.User : AuditActorTypes.Anonymous,
            ActorUserId: userId,
            Metadata: new Dictionary<string, object?>
            {
                ["Reason"] = reason
            }),
            cancellationToken);
    }

    private async Task<InteractiveLoginResult> RecordRecoveryFailureAndReturnAsync(
        string? clientIp,
        string? username,
        Guid? userId,
        string reason,
        string failureMessage,
        CancellationToken cancellationToken)
    {
        await RecordRecoveryFailureAsync(userId, reason, cancellationToken);
        return await RegisterLoginFailureAsync(clientIp, username, userId, cancellationToken)
            ?? Failure(failureMessage);
    }


    /// <summary>
    /// **Future capability placeholder — NOT available in V1.0.0.**
    /// V1 MFA is TOTP-only per user decision. This method always fails closed
    /// to prevent any accidental use.
    /// </summary>
    public PasskeyAssertionResult AssertPasskey(string credentialId)
    {
        // Fail closed — no passkey support in V1
        return new PasskeyAssertionResult(false, "Passkey/FIDO2 login is not supported in V1.0.0");
    }

    /// <summary>
    /// Creates cookie authentication properties with the session's fixed absolute
    /// lifetime. When the original creation time is supplied, a session refresh
    /// cannot extend that absolute lifetime.
    /// </summary>
    public static AuthenticationProperties CreateSessionProperties(
        DateTimeOffset? sessionCreatedAt = null,
        TimeSpan? absoluteLifetime = null)
    {
        var sessionStart = sessionCreatedAt ?? DateTimeOffset.UtcNow;
        return new AuthenticationProperties
        {
            IsPersistent = false,
            ExpiresUtc = sessionStart.Add(absoluteLifetime ?? AuthConstants.SessionAbsoluteLifetime),
            AllowRefresh = false,
        };
    }

    private async Task<InteractiveLoginResult> RecordLoginFailureAndReturnAsync(
        string? clientIp,
        string? username,
        Guid? userId,
        string reason,
        string failureMessage,
        CancellationToken cancellationToken,
        bool recoveryLogin = false)
    {
        if (recoveryLogin)
            await RecordRecoveryFailureAsync(userId, reason, cancellationToken);
        else
            await AuditLoginFailure(userId, reason, failureMessage, cancellationToken);
        return await RegisterLoginFailureAsync(clientIp, username, userId, cancellationToken)
            ?? Failure(failureMessage);
    }

    private async Task<InteractiveLoginResult> RecordTotpFailureAndReturnAsync(
        string? clientIp,
        string? username,
        Guid userId,
        string reason,
        string failureMessage,
        CancellationToken cancellationToken)
    {
        await AuditTotpFailure(userId, reason, failureMessage, cancellationToken);
        return await RegisterLoginFailureAsync(clientIp, username, userId, cancellationToken)
            ?? Failure(failureMessage);
    }

    private async Task<InteractiveLoginResult?> RegisterLoginFailureAsync(
        string? clientIp,
        string? username,
        Guid? userId,
        CancellationToken cancellationToken)
    {
        var normalizedClientIp = NormalizeClientIp(clientIp);
        var normalizedUsername = NormalizeUsername(username);

        if (normalizedClientIp != null)
            _rateLimiter.IncrementIpFailure(normalizedClientIp);
        if (normalizedUsername != null)
        {
            _rateLimiter.IncrementUsernameFailure(normalizedUsername);
        }

        // A block that just became active must be durable before this request
        // is answered; a failed write propagates and rejects the request.
        if (_blockPersistence != null)
        {
            await _blockPersistence.PersistNewBlocksAsync(cancellationToken);
        }

        return await GetRateLimitFailureAsync(normalizedClientIp, normalizedUsername, userId, cancellationToken);
    }

    private async Task<InteractiveLoginResult?> GetRateLimitFailureAsync(
        string? clientIp,
        string? username,
        Guid? userId,
        CancellationToken cancellationToken)
    {
        var normalizedClientIp = NormalizeClientIp(clientIp);
        var normalizedUsername = NormalizeUsername(username);
        var ipBlockDuration = normalizedClientIp == null
            ? TimeSpan.Zero
            : _rateLimiter.GetRemainingIpBlockTime(normalizedClientIp);
        var usernameBlockDuration = normalizedUsername == null
            ? TimeSpan.Zero
            : _rateLimiter.GetRemainingUsernameBlockTime(normalizedUsername);

        var isIpBlocked = ipBlockDuration > TimeSpan.Zero;
        var isUsernameBlocked = usernameBlockDuration > TimeSpan.Zero;
        if (!isIpBlocked && !isUsernameBlocked)
        {
            return null;
        }

        var blockType = isIpBlocked && isUsernameBlocked
            ? "IpAndUsername"
            : isIpBlocked
                ? "Ip"
                : "Username";
        var blockDuration = ipBlockDuration >= usernameBlockDuration
            ? ipBlockDuration
            : usernameBlockDuration;

        await _rateLimitAuditPublisher.PublishAsync(
            new LoginRateLimitTriggered(
                normalizedClientIp,
                normalizedUsername,
                blockDuration,
                DateTimeOffset.UtcNow)
            {
                BlockType = blockType,
                ActorUserId = userId
            },
            cancellationToken);

        return Failure(RateLimitedMessage(blockDuration));
    }

    private async Task ResetRateLimitAsync(
        string? clientIp,
        string? username,
        CancellationToken cancellationToken)
    {
        var normalizedUsername = NormalizeUsername(username);
        if (normalizedUsername == null)
            return;

        var normalizedClientIp = NormalizeClientIp(clientIp);
        if (_blockPersistence == null)
        {
            if (normalizedClientIp != null)
                _rateLimiter.Reset(normalizedClientIp, normalizedUsername);
            else
                _rateLimiter.Unlock(normalizedUsername, BlockedEntryType.Username);
            return;
        }

        var keys = new List<RateLimitBlockKey>();
        if (normalizedClientIp != null)
            keys.Add(new RateLimitBlockKey(RateLimitKind.LoginIp, normalizedClientIp));
        keys.Add(new RateLimitBlockKey(RateLimitKind.LoginUsername, normalizedUsername));

        await _blockPersistence.ClearAfterSuccessAsync(keys, cancellationToken);
    }

    // A missing IP must never fall into a shared "unknown" bucket: the IP
    // limiter is skipped and the username limiter remains authoritative.
    private static string? NormalizeClientIp(string? clientIp)
        => string.IsNullOrWhiteSpace(clientIp) ? null : clientIp.Trim();

    private static string? NormalizeUsername(string? username)
        => string.IsNullOrWhiteSpace(username) ? null : username.Trim();

    private async Task AuditLoginFailure(
        Guid? userId,
        string reason,
        string failureMessage,
        CancellationToken cancellationToken)
    {
        await _auditService.RecordAuditAsync(new AuditRecord(
            "InteractiveLogin",
            AuditEventTypes.InteractiveLoginFailure,
            AuditOutcomes.Failure,
            userId.HasValue ? AuditActorTypes.User : AuditActorTypes.Anonymous,
            ActorUserId: userId,
            Metadata: new Dictionary<string, object?>
            {
                ["Reason"] = reason,
                ["FailureMessage"] = failureMessage
            }),
            cancellationToken);
    }

    private async Task AuditTotpFailure(
        Guid userId,
        string reason,
        string failureMessage,
        CancellationToken cancellationToken)
    {
        await _auditService.RecordAuditAsync(new AuditRecord(
            "InteractiveLogin",
            AuditEventTypes.InteractiveLoginTotpFailure,
            AuditOutcomes.Failure,
            AuditActorTypes.User,
            ActorUserId: userId,
            Metadata: new Dictionary<string, object?>
            {
                ["Reason"] = reason,
                ["FailureMessage"] = failureMessage
            }),
            cancellationToken);
    }

    private static InteractiveLoginResult Failure(string reason)
        => new(false, reason, null);

    /// <summary>
    /// Generates a cryptographically random session identifier (32 bytes, base64url-encoded).
    /// </summary>
    internal static string GenerateSessionId()
    {
        var bytes = new byte[32];
        RandomNumberGenerator.Fill(bytes);
        return Base64UrlTextEncoder.Encode(bytes);
    }
}
