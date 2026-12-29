using System.Text.RegularExpressions;
using Microsoft.Extensions.Localization;

namespace SealForge.Web.Localization;

/// <summary>
/// Translates the canonical English messages produced by Web services into the
/// selected UI language. Services keep emitting stable English text because API
/// responses, audit records, and unit tests depend on it; this catalog maps
/// those messages to SharedResource keys at the UI boundary. Unknown messages
/// pass through unchanged.
/// </summary>
public static class ServiceMessageCatalog
{
    private static readonly Dictionary<string, string> StaticMessages = new(StringComparer.Ordinal)
    {
        ["A blocked key is required."] = "AdminLoginLimit.Service.BlockedKeyRequired",
        ["A certificate cannot be reactivated and mapped at the same time."] = "AdminTokenMigration.Service.ReactivateAndMapConflict",
        ["A certificate is missing its public DER data. Enrollment was not changed."] = "AdminTokens.Service.CertificateMissingDerEnrollment",
        ["A certificate is missing its public DER data. Migration was not applied."] = "AdminTokenMigration.Service.CertificateMissingDer",
        ["A certificate that is being replaced cannot be a mapping target. Choose a certificate that remains active."] = "AdminTokenMigration.Service.ReplacedCertificateAsTarget",
        ["A current administrator account is required."] = "Jobs.Service.CurrentAdminRequired",
        ["A directory identity or username collides with another local identity. Resolve the duplicate mapping in the directory and retry."] = "AdminUsers.Service.DirectoryIdentityCollision",
        ["A fresh MFA-authenticated administrator session is required."] = "Common.MfaFreshAdminSessionRequired",
        ["A mapping is missing its target certificate."] = "AdminTokenMigration.Service.MappingMissingTarget",
        ["A mapping references a certificate outside the source registration."] = "AdminTokenMigration.Service.MappingOutsideSource",
        ["A migration identifier is required."] = "AdminTokens.Service.MigrationIdRequired",
        ["A reactivation target is not a retired certificate of this registration."] = "AdminTokenMigration.Service.ReactivationNotRetired",
        ["A reactivation target is not present on the token."] = "AdminTokenMigration.Service.ReactivationNotOnToken",
        ["A realm with this name already exists."] = "AdminLdap.Service.RealmNameExists",
        ["A refreshed certificate is invalid. Migration was not applied."] = "AdminTokenMigration.Service.RefreshedCertificateInvalid",
        ["A target certificate is invalid. Migration was not applied."] = "AdminTokenMigration.Service.TargetCertificateInvalid",
        ["API key sessions are not authorized for this action."] = "Session.Service.ApiKeyNotAllowed",
        ["Administrator authorization changed during certificate migration. No changes were saved."] = "AdminTokenMigration.Service.AuthorizationChangedCertificates",
        ["Administrator authorization changed during certificate validation."] = "AdminPermissions.Service.AuthorizationChanged",
        ["Administrator authorization changed during token migration. No changes were saved."] = "AdminTokenMigration.Service.AuthorizationChanged",
        ["Administrator role is required."] = "Session.Service.AdminRequired",
        ["An MFA-authenticated administrator session is required to provision the token PIN."] = "AdminTokens.MfaSessionPinRequired",
        ["An MFA-authenticated administrator session is required."] = "Common.MfaAdminSessionRequired",
        ["An administrator session is required."] = "Common.AdminSessionRequired",
        ["An enabled administrator is required."] = "PasswordReset.Service.EnabledAdminRequired",
        ["Another action changed this job. Refresh and try again."] = "Jobs.Service.ChangedConcurrently",
        ["Assigned client was not found, is disabled or has expired."] = "AdminPermissions.Service.ClientUnavailable",
        ["Assigned user was not found or is disabled."] = "AdminPermissions.Service.UserUnavailable",
        ["Authenticated token inventory failed."] = "AdminTokens.Service.InventoryFailed",
        ["Base DN is required."] = "AdminLdap.BaseDnRequired",
        ["Base DN must be 500 characters or fewer."] = "AdminLdap.Service.BaseDnTooLong",
        ["Bind identity and Bind Secret must both be configured or both be empty."] = "AdminLdap.Service.BindPairIncomplete",
        ["Bind identity is required when a bind secret is configured."] = "AdminLdap.BindIdentityRequired",
        ["Bind identity must be 500 characters or fewer."] = "AdminLdap.Service.BindIdentityTooLong",
        ["Bind secret is required when a bind identity is configured."] = "AdminLdap.BindSecretRequired",
        ["Bind secret is required when the bind identity changes."] = "AdminLdap.Service.BindSecretRequiredIdentityChanged",
        ["Bind secret is required when the server or port changes."] = "AdminLdap.Service.BindSecretRequiredServerPortChanged",
        ["Bind secret is required when the transport mode changes."] = "AdminLdap.Service.BindSecretRequiredTransportChanged",
        ["Cannot change the state of an archived realm."] = "AdminLdap.Service.ArchivedStateChange",
        ["Cannot connect to the LDAP server. Please check the host, port, and bind credentials."] = "AdminLdap.Service.ConnectFailed",
        ["Cannot delete an archived realm."] = "AdminLdap.Service.ArchivedNotDeletable",
        ["Cannot edit an archived realm."] = "AdminLdap.Service.ArchivedNotEditable",
        ["Cannot test a disabled realm."] = "AdminLdap.Service.DisabledNotTestable",
        ["Cannot test an archived realm."] = "AdminLdap.Service.ArchivedNotTestable",
        ["Certificate inventory fingerprint validation failed."] = "AdminTokens.Service.FingerprintValidationFailed",
        ["Certificate inventory fingerprint validation failed. Migration was not applied."] = "AdminTokenMigration.Service.FingerprintValidationFailed",
        ["Certificate key validation returned no result."] = "AdminPermissions.Service.KeyValidationNoResult",
        ["Certificate key validation with the supplied PIN: timed out."] = "AdminPermissions.Service.KeyValidationPinTimeout",
        ["Certificate key validation: timed out."] = "AdminPermissions.Service.KeyValidationTimeout",
        ["Client name is required and must not exceed 255 characters."] = "AdminClients.Service.NameLength",
        ["Client not found."] = "AdminClients.Service.ClientNotFound",
        ["Client settings changed by another administrator. Reload and try again."] = "AdminClients.Service.SettingsChangedConcurrently",
        ["Current administrator authentication is required to provision the token PIN."] = "AdminHardwareToken.AuthenticationRequired",
        ["Current password is required."] = "Profile.Validation.CurrentRequired",
        ["Deletion would leave an administrator without a usable identity in an active realm. Aborting."] = "AdminLdap.Service.DeleteWouldOrphanAdmin",
        ["Disabling this realm would leave an administrator without a usable identity in an active realm. Aborting."] = "AdminLdap.Service.DisableWouldOrphanAdmin",
        ["Display name is required and must not exceed 255 characters."] = "AdminUsers.Service.DisplayNameLength",
        ["Display name is required."] = "AdminUsers.DisplayNameRequired",
        ["Exactly one user or client must be assigned."] = "AdminPermissions.Service.SinglePrincipal",
        ["Fresh MFA verification is required to provision the token PIN."] = "AdminTokens.FreshMfaPinRequired",
        ["Fresh MFA verification is required to unlock a rate limit."] = "AdminLoginLimit.Service.MfaRequired",
        ["Invalid TOTP code"] = "Login.Service.TotpInvalid",
        ["Invalid or expired reset code."] = "PasswordReset.Service.CodeInvalidOrExpired",
        ["Invalid recovery code"] = "Login.Service.RecoveryCodeInvalid",
        ["Invalid username or password"] = "Login.Service.InvalidCredentials",
        ["LDAP authentication failed"] = "Login.Service.LdapAuthFailed",
        ["LDAP authentication failed."] = "AdminLdap.Service.LdapAuthFailed",
        ["LDAP authentication is unavailable."] = "AdminLdap.Service.LdapAuthUnavailable",
        ["LDAP authentication succeeded."] = "AdminLdap.Service.LdapAuthSucceeded",
        ["LDAP directory listing failed."] = "AdminUsers.Service.DirectoryListingFailed",
        ["LDAP directory lookups are not available."] = "AdminUsers.Service.DirectoryLookupUnavailable",
        ["LDAP identity does not match the linked SealForge identity"] = "Login.Service.LdapIdentityMismatch",
        ["LDAP port must be between 1 and 65535."] = "AdminLdap.Service.DomainPortRange",
        ["LDAP server is required."] = "AdminLdap.ServerRequired",
        ["LDAP server must be 255 characters or fewer."] = "AdminLdap.Service.LdapServerTooLong",
        ["LDAP users do not have a local password."] = "AdminUsers.Service.LdapNoLocalPassword",
        ["Local authentication realm not configured"] = "Login.Service.LocalRealmNotConfigured",
        ["Local authentication realm not configured."] = "PasswordReset.Service.LocalRealmMissing",
        ["MFA enrollment is required"] = "Login.Service.MfaEnrollmentRequired",
        ["MFA re-enrollment required after recovery code use"] = "Login.Service.ReenrollmentRequired",
        ["MFA re-verification is required for this action."] = "Session.Service.MfaReverificationRequired",
        ["MFA-authenticated session is required."] = "Session.Service.MfaRequired",
        ["New password is required."] = "PasswordReset.Validation.NewPasswordRequired",
        ["No certificate change detected."] = "AdminTokenMigration.NoCertificateChange",
        ["No certificate change was applied."] = "AdminTokenMigration.Service.NoChangeApplied",
        ["No enabled token registration is available."] = "AdminTokens.Service.NoEnabledRegistration",
        ["No live LDAP identity was found to synchronize."] = "AdminUsers.Service.NoLiveLdapIdentity",
        ["No private key identity is present."] = "AdminTokenMigration.Service.NoPrivateKeyIdentity",
        ["No valid recovery code is available — contact an administrator"] = "Login.Service.NoValidRecoveryCode",
        ["Not authenticated."] = "Session.Service.NotAuthenticated",
        ["Only LDAP realms can be deleted."] = "AdminLdap.Service.OnlyLdapDeletable",
        ["Only LDAP realms can be tested."] = "AdminLdap.Service.OnlyLdapTestable",
        ["Only an administrator can approve or reject a signing job."] = "Jobs.Service.AdminApprovalOnly",
        ["Only live LDAP realms can be enabled or disabled."] = "AdminLdap.Service.OnlyLiveLdapToggle",
        ["Only live LDAP realms can be updated."] = "AdminLdap.Service.OnlyLiveLdapUpdatable",
        ["Owner could not be assigned. Select an enabled owner and try again."] = "AdminClients.OwnerAssignFailed",
        ["Passkey/FIDO2 login is not supported in this release"] = "Login.Service.PasskeyUnsupported",
        ["Password changes are available only for local accounts."] = "Profile.Service.LocalAccountsOnly",
        ["Password is required."] = "Common.PasswordRequiredError",
        ["Password reset code consumption failed."] = "PasswordReset.Service.ConsumeFailed",
        ["Password reset code consumption rate limit reached."] = "PasswordReset.Service.ConsumeRateLimited",
        ["Password reset code generation is temporarily unavailable. Please try again later."] = "PasswordReset.Service.GenerationUnavailable",
        ["Password reset code generation rate limit reached."] = "PasswordReset.Service.GenerationRateLimited",
        ["Permission could not be deleted. Reload and retry."] = "AdminPermissions.Service.DeleteFailed",
        ["Permission name is required and must not exceed 255 characters."] = "AdminPermissions.Service.NameLength",
        ["Permission update conflicted with another operation. Reload and retry."] = "AdminPermissions.Service.UpdateConflict",
        ["Permission update is invalid."] = "AdminPermissions.Service.UpdateInvalid",
        ["Please correct the highlighted fields."] = "AdminLdap.Service.CorrectHighlightedFields",
        ["Port must be between 1 and 65535."] = "AdminLdap.PortRange",
        ["Realm name is required."] = "AdminLdap.NameRequired",
        ["Realm name must be 255 characters or fewer."] = "AdminLdap.Service.RealmNameTooLong",
        ["Recovery code is required"] = "Login.Service.RecoveryCodeRequired",
        ["Reset code is required."] = "PasswordReset.Validation.ResetCodeRequired",
        ["Search filter must be 500 characters or fewer."] = "AdminLdap.Service.SearchFilterTooLong",
        ["Search filter must contain the {0} username placeholder."] = "AdminLdap.FilterPlaceholderRequired",
        ["Select a valid LDAP transport mode."] = "AdminLdap.Service.TransportModeInvalid",
        ["Select an enrolled certificate."] = "AdminPermissions.Service.SelectEnrolledCertificate",
        ["Selected authentication realm is unavailable"] = "Login.Service.RealmUnavailable",
        ["Session entry not found — sign in again."] = "Session.Service.EntryNotFound",
        ["Session has expired — sign in again."] = "Session.Service.Expired",
        ["Session identifier is missing — sign in again."] = "Session.Service.SessionIdMissing",
        ["Session idle timeout exceeded — sign in again."] = "Session.Service.IdleTimeout",
        ["Session security stamp is invalid — sign in again."] = "Session.Service.SecurityStampInvalid",
        ["Session security stamp mismatch — sign in again."] = "Session.Service.SecurityStampMismatch",
        ["Session validation failed — try again or sign in."] = "Session.Service.ValidationFailedRetry",
        ["Session validation failed."] = "Session.Service.ValidationFailed",
        ["Session was revoked — sign in again."] = "Session.Service.Revoked",
        ["Signing job not found."] = "Jobs.Service.NotFound",
        ["Signing permission was not found."] = "AdminPermissions.Service.PermissionNotFound",
        ["Signing permission was removed by another operation. Reload and retry."] = "AdminPermissions.Service.PermissionRemovedConcurrently",
        ["Signing worker returned an empty module candidate list."] = "AdminTokens.Service.ModuleListEmpty",
        ["Signing worker returned an empty token enrollment inventory."] = "AdminTokens.Service.EnrollmentInventoryEmpty",
        ["Signing worker returned an empty token enrollment preview."] = "AdminTokens.Service.EnrollmentPreviewEmpty",
        ["Signing worker returned an empty token inventory."] = "AdminTokens.Service.InventoryEmpty",
        ["TOTP code is required"] = "Login.Service.TotpRequired",
        ["Target user has no local identity — cannot generate password reset code."] = "PasswordReset.Service.TargetNoLocalIdentity",
        ["Target user not found."] = "PasswordReset.Service.TargetUserNotFound",
        ["Target user was not found."] = "AdminUsers.Service.TargetNotFound",
        ["The LDAP directory account could not be refreshed."] = "AdminUsers.Service.DirectoryAccountRefreshFailed",
        ["The LDAP directory account could not be resolved."] = "AdminUsers.LdapResolveFailed",
        ["The LDAP directory lookup failed."] = "AdminLdap.Service.DirectoryLookupFailed",
        ["The LDAP realm could not be saved. Please try again."] = "AdminLdap.Service.RealmSaveFailed",
        ["The LDAP search did not return a distinguished name."] = "AdminLdap.Service.NoDistinguishedName",
        ["The administrator identity could not be resolved."] = "AdminLoginLimit.Service.IdentityUnresolved",
        ["The authenticated target token inventory failed."] = "AdminTokenMigration.Service.TargetInventoryFailed",
        ["The authenticated token inventory failed."] = "AdminTokenMigration.Service.SourceInventoryFailed",
        ["The authentication realm no longer exists."] = "AdminLdap.Service.RealmNotFound",
        ["The built-in local realm cannot be archived."] = "AdminLdap.Service.LocalRealmNotArchived",
        ["The built-in local realm cannot be configured as an LDAP realm."] = "AdminLdap.Service.LocalRealmNotLdap",
        ["The built-in local realm cannot be deleted."] = "AdminLdap.Service.LocalRealmNotDeletable",
        ["The built-in local realm cannot be disabled."] = "AdminLdap.Service.LocalRealmNotDisable",
        ["The built-in local realm cannot be edited."] = "AdminLdap.Service.LocalRealmNotEditable",
        ["The built-in local realm cannot be tested."] = "AdminLdap.Service.LocalRealmNotTestable",
        ["The built-in local realm must stay enabled and visible on the login screen."] = "AdminLdap.Service.LocalRealmMustStayEnabled",
        ["The built-in local realm name is immutable."] = "AdminLdap.Service.LocalRealmNameImmutable",
        ["The certificate has no usable enrolled token/key identity."] = "AdminPermissions.Service.CertificateNoKeyIdentity",
        ["The certificate migration conflicted with another operation. Migration was not applied."] = "AdminTokenMigration.Service.CertificateMigrationConflict",
        ["The current password is incorrect."] = "Profile.Service.CurrentPasswordIncorrect",
        ["The current token registration is stale. Reload and retry."] = "AdminTokenMigration.Service.CurrentRegistrationStale",
        ["The current user session is invalid."] = "Profile.Service.SessionInvalid",
        ["The encrypted PIN could not be delivered to the worker."] = "AdminTokens.PinDeliveryFailed",
        ["The last enabled administrator cannot be deleted."] = "AdminUsers.Service.LastAdminDelete",
        ["The last enabled administrator cannot be demoted."] = "AdminUsers.Service.LastAdminDemote",
        ["The last enabled administrator cannot be disabled."] = "AdminUsers.Service.LastAdminDisable",
        ["The mapping would create duplicate permissions for the same principal and certificate. Choose a different target."] = "AdminTokenMigration.Service.DuplicateMapping",
        ["The matching private key could not be verified."] = "AdminPermissions.Service.PrivateKeyUnverified",
        ["The new token PIN could not be staged."] = "AdminTokenMigration.Service.PinStageFailed",
        ["The realm was changed by another administrator. Please try again."] = "AdminLdap.Service.RealmConcurrencyConflict",
        ["The realm's user impact changed. Review it and confirm again."] = "AdminLdap.Service.DeleteImpactChanged",
        ["The registration or permission set changed during validation. Review again."] = "AdminTokenMigration.Service.ChangedDuringValidation",
        ["The registration, certificate inventory, or permission set changed since preview. Review again."] = "AdminTokenMigration.Service.ChangedSincePreview",
        ["The requested authentication realm is not available."] = "AdminUsers.Service.RealmUnavailable",
        ["The selected target is the current registered token. Use the current-token certificate path."] = "AdminTokenMigration.Service.TargetIsCurrent",
        ["The selected token could not be inventoried with PIN authentication."] = "AdminTokens.Service.EnrollmentInventoryPinFailed",
        ["The selected token could not be inventoried with the supplied PIN."] = "AdminTokens.Service.EnrollmentPreviewPinFailed",
        ["The signing permission changed or is unavailable."] = "Jobs.Service.PermissionChanged",
        ["The stored PIN could not be cleared safely. Migration was not applied."] = "AdminTokenMigration.Service.PinClearFailed",
        ["The supplied LDAP distinguished name does not match the directory lookup."] = "AdminUsers.Service.DistinguishedNameMismatch",
        ["The target token has no code-signing-eligible certificate for the permissions that need mapping."] = "AdminTokenMigration.NoEligibleCertificate",
        ["The target token identity is incomplete. Scan again."] = "AdminTokenMigration.Service.TargetIdentityIncomplete",
        ["The target token identity is invalid. Migration was not applied."] = "AdminTokenMigration.Service.TargetIdentityInvalid",
        ["The timestamp authority URL cannot be cleared once configured."] = "AdminTokens.Service.TimestampUrlCannotClear",
        ["The timestamp authority URL is invalid."] = "AdminTokens.Service.TimestampUrlInvalid",
        ["The token certificate inventory changed since preview. Review again."] = "AdminTokenMigration.Service.InventoryChangedSincePreview",
        ["The token configuration could not be saved."] = "AdminTokens.SaveFailed",
        ["The token exposes ambiguous duplicate certificate objects."] = "AdminTokens.Service.DuplicateCertificates",
        ["The token exposes ambiguous duplicate certificate objects. Migration was not applied."] = "AdminTokenMigration.Service.DuplicateCertificates",
        ["The token has no complete readable X.509 inventory."] = "AdminTokens.Service.InventoryIncomplete",
        ["The token has no readable certificate inventory."] = "AdminTokenMigration.Service.NoReadableInventory",
        ["The token identity or certificate inventory is invalid. Enrollment was not changed."] = "AdminTokens.Service.IdentityOrInventoryInvalid",
        ["The token lock state changed concurrently. Reload and retry."] = "AdminTokens.Service.LockStateConcurrent",
        ["The token lock state is stale or belongs to another registration. Reload and retry."] = "AdminTokens.Service.LockStateStale",
        ["The token migration conflicted with another operation. Migration was not applied."] = "AdminTokenMigration.Service.MigrationConflict",
        ["The token migration conflicted with another operation. The stored PIN was cleared; re-enter it before signing."] = "AdminTokenMigration.Service.ConflictPinCleared",
        ["The token migration could not be completed. Migration was not applied."] = "AdminTokenMigration.Service.MigrationFailed",
        ["The token migration could not be completed. The stored PIN was cleared; re-enter it before signing."] = "AdminTokenMigration.Service.FailedPinCleared",
        ["The user account is unavailable."] = "Profile.Service.AccountUnavailable",
        ["The worker returned a different physical token identity. Migration was not applied."] = "AdminTokenMigration.Service.PhysicalIdentityMismatch",
        ["This account has no local password to reset."] = "PasswordReset.Service.NoLocalPassword",
        ["This job has been picked up by a worker or is no longer cancellable."] = "Jobs.Service.NotCancellable",
        ["This job is no longer awaiting approval."] = "Jobs.Service.NotAwaitingApproval",
        ["This principal already has a permission for this certificate. Edit the existing permission."] = "AdminPermissions.Service.DuplicatePrincipalCertificate",
        ["This reset code has already been used or expired."] = "PasswordReset.Service.CodeUsedOrExpired",
        ["This reset code has already been used."] = "PasswordReset.Service.CodeAlreadyUsed",
        ["This reset code has expired."] = "PasswordReset.Service.CodeExpired",
        ["Token registration conflicted with another operation. Reload and retry."] = "AdminTokens.Service.RegistrationConflict",
        ["Token registration is stale. Reload and retry."] = "AdminTokens.StaleRegistration",
        ["Token settings changed or registration is stale. Reload and retry."] = "AdminTokens.Service.SettingsChanged",
        ["Too many login attempts. Please try again later."] = "Login.Service.TooManyAttempts",
        ["Too many password reset requests. Please try again later."] = "PasswordReset.Service.TooManyRequests",
        ["Unable to reach token status endpoint."] = "AdminHealth.Service.TokenStatusUnreachable",
        ["Unknown LDAP transport mode."] = "AdminLdap.Service.DomainTransportUnknown",
        ["User account is disabled"] = "Login.Service.AccountDisabled",
        ["User account is disabled."] = "Session.Service.AccountDisabled",
        ["User account not found."] = "Session.Service.UserNotFound",
        ["User identifier is invalid."] = "Session.Service.UserIdInvalid",
        ["Username can only be changed for a local identity."] = "AdminUsers.Service.UsernameLocalOnly",
        ["Username is required and must not exceed 255 characters."] = "AdminUsers.Service.UsernameLength",
        ["Username is required."] = "Common.UsernameRequiredError",
        ["V1 supports one registered signing token. Remove it before enrolling another."] = "AdminTokens.Service.SingleTokenOnly",
        ["Worker PIN cleanup could not reach the worker. Re-enter the PIN before signing, or restart the worker."] = "AdminTokens.Service.CleanupUnreachable",
        ["Worker PIN cleanup timed out. Re-enter the PIN before signing, or restart the worker."] = "AdminTokens.Service.CleanupTimedOut",
        ["Worker PIN cleanup was rejected. Re-enter the PIN before signing, or restart the worker."] = "AdminTokens.Service.CleanupRejected",
        ["Worker encrypted PIN store is unavailable."] = "AdminHardwareToken.PinStoreUnavailable",
        ["Worker encrypted PIN store returned an empty response."] = "AdminTokens.Service.PinStoreEmpty",
        ["Worker encrypted PIN store timed out."] = "AdminTokens.Service.PinStoreTimedOut",
        ["Worker encrypted PIN store: timed out."] = "AdminTokens.Service.PinStoreTimeout",
        ["Worker module discovery: timed out."] = "AdminTokens.Service.ModuleDiscoveryTimeout",
        ["Worker status endpoint returned an empty response."] = "AdminTokens.Service.StatusEmpty",
        ["Worker token enrollment inventory: timed out."] = "AdminTokens.Service.EnrollmentInventoryTimeout",
        ["Worker token enrollment preview: timed out."] = "AdminTokens.Service.EnrollmentPreviewTimeout",
        ["Worker token inventory: timed out."] = "AdminTokens.Service.InventoryTimeout",
        ["Worker token status: timed out."] = "AdminTokens.Service.StatusTimeout",
        ["Worker trust bundle endpoint returned an empty response."] = "AdminHealth.Service.TrustBundleEmpty",
        ["Worker trust bundle: timed out."] = "AdminHealth.Service.TrustBundleTimeout",
        ["You are not authorized for this action."] = "Jobs.Service.NotAuthorized",
        ["You cannot delete your own account."] = "AdminUsers.Service.CannotDeleteSelf",
        ["You cannot disable your own account."] = "AdminUsers.Service.CannotDisableSelf",
        ["You cannot revoke your own administrator role."] = "AdminUsers.Service.CannotRevokeOwnAdmin",
        ["Your own account would be deleted. Aborting."] = "AdminLdap.Service.DeleteOwnAccount",

        // Health page descriptions, health warnings and worker-provided token
        // reasons. Health checks keep emitting canonical English descriptions
        // (used by the /health API); the admin UI localizes them here.
        ["1 signing token key access instance is soft-locked and requires admin review for re-enablement."] = "AdminHealth.Warning.TokenSoftLockAdminReviewOne",
        ["A different PKCS#11 token is attached and the registered token is not present. Attach only the registered token."] = "AdminHealth.Reason.TokenDifferent",
        ["A required PKCS#11 module dependency is unavailable."] = "AdminHealth.Reason.ModuleDependencyMissing",
        ["Active swap detected on the deployment host. Container swap is restricted via cgroup memory limits, but host swap may still page out process memory (including PIN plaintext) to disk under memory pressure."] = "AdminHealth.Warning.SwapDetected",
        ["An enabled LDAP realm uses unencrypted transport. Bind credentials travel in clear text; switch the realm to LDAPS or StartTLS."] = "AdminHealth.Warning.LdapInsecureTransport",
        ["Configured PKCS#11 module does not expose the required PKCS#11 entry point."] = "AdminHealth.Reason.ModuleEntryPointMissing",
        ["Configured PKCS#11 module file cannot be read."] = "AdminHealth.Reason.ModuleFileUnreadable",
        ["Configured PKCS#11 module file was not found."] = "AdminHealth.Reason.ModuleFileNotFound",
        ["Configured PKCS#11 module is not a valid native library."] = "AdminHealth.Reason.ModuleInvalidBinary",
        ["Debug-level artifact retention is enabled (artifacts.debug_retention). Artifacts are never cleaned up — review retention settings to mitigate storage and compliance risk."] = "AdminHealth.Warning.DebugRetentionEnabled",
        ["Hardware token not detected. Ensure the device is connected and accessible to the PKCS#11 module."] = "AdminHealth.Warning.TokenNotDetected",
        ["Jsign signing tool (jsign) is not found or not executable on the worker. Artifact signing is unavailable."] = "AdminHealth.Warning.JsignUnavailable",
        ["Jsign signing tool is not available on the worker."] = "AdminHealth.Reason.JsignUnavailable",
        ["Multiple PKCS#11 tokens report the registered serial and manufacturer. Remove the duplicate token."] = "AdminHealth.Reason.TokenDuplicate",
        ["No initialized PKCS#11 token is present."] = "AdminHealth.Reason.TokenNotInitialized",
        ["No PKCS#11 token is present in the configured module."] = "AdminHealth.Reason.TokenNotPresent",
        ["One or more clients have no IP allowlist configured. Consider restricting their access by source IP."] = "AdminHealth.Warning.ApiClientIpAllowlistMissing",
        ["One or more signing token key access instances are soft-locked."] = "AdminHealth.Reason.TokenSoftLocked",
        ["PKCS#11 module architecture does not match worker architecture."] = "AdminHealth.Reason.ModuleArchitectureMismatch",
        ["PKCS#11 module could not be loaded."] = "AdminHealth.Reason.ModuleLoadFailed",
        ["PKCS#11 module initialization failed."] = "AdminHealth.Reason.ModuleInitializationFailed",
        ["PKCS#11 module is missing, unloadable, or does not expose the expected interface. Key access via hardware token is unavailable."] = "AdminHealth.Warning.Pkcs11ModuleMissingUnloadable",
        ["PKCS#11 module is unavailable. No OpenSC library was found in the worker image."] = "AdminHealth.Reason.ModuleUnavailableNoOpenSc",
        ["PKCS#11 module is unavailable."] = "AdminHealth.Reason.ModuleUnavailable",
        ["PKCS#11 module slot information could not be queried."] = "AdminHealth.Reason.ModuleSlotQueryFailed",
        ["PKCS#11 module is unavailable. Enable the bundled OpenSC module or select a vendor module in Settings → PKCS#11 Modules."] = "AdminHealth.Reason.ModuleUnavailableDisabled",
        ["PKCS#11 token is not initialized."] = "AdminHealth.Reason.TokenSlotNotInitialized",
        ["PKCS#11 token information could not be queried."] = "AdminHealth.Reason.TokenQueryFailed",
        ["PKCS#11 token requires PIN authentication for certificate metadata."] = "AdminHealth.Reason.TokenSlotPinAuthRequired",
        ["PKCS#11 certificate metadata could not be queried."] = "AdminHealth.Reason.TokenSlotCertificateQueryFailed",
        ["PKCS#11 certificate metadata could not be read."] = "AdminHealth.Reason.TokenSlotCertificateReadFailed",
        ["PKCS#11 token state was not queried."] = "AdminHealth.Reason.TokenStateNotQueried",
        ["PKCS#11 token status could not be queried."] = "AdminHealth.Warning.TokenStatusQueryFailed",
        ["PIN required — persisted PIN key/blob could not be opened; re-enter it in the token review panel."] = "AdminHealth.Reason.PinRequiredPersisted",
        ["PIN required — re-enter it in the token review panel. The worker has no usable encrypted PIN material."] = "AdminHealth.Warning.PinRequiredReentry",
        ["PIN required — re-enter."] = "AdminHealth.Reason.PinReentryRequired",
        ["PIN required — worker restarted with an ephemeral RSA key; re-enter it in the token review panel."] = "AdminHealth.Reason.PinRequiredRestart",
        ["PIN re-entry required — persisted key/blob is unavailable."] = "AdminHealth.Reason.PinReentryPersistedUnavailable",
        ["PIN re-entry required after worker restart — key persistence is disabled."] = "AdminHealth.Reason.PinReentryRestart",
        ["PIN secret file permissions are too broad — tighten them to owner-only. The file must be readable only by the worker process owner."] = "AdminHealth.Warning.PinPermissionsTooBroad",
        ["PIN secret file permissions are too broad."] = "AdminHealth.Reason.PinPermissionsTooBroad",
        ["PIN secret provider is not configured or the secret file is inaccessible. Signing operations that require PIN will fail."] = "AdminHealth.Warning.PinSecretMissing",
        ["PIN secret provider is not configured or the secret file is inaccessible."] = "AdminHealth.Reason.PinSecretMissing",
        ["PIN stored (persist)."] = "AdminHealth.Reason.PinStoredPersist",
        ["PIN stored for this worker session."] = "AdminHealth.Reason.PinStoredSession",
        ["PIN zeroized — re-enter it in the token review panel."] = "AdminHealth.Reason.PinZeroizedReview",
        ["PIN zeroized — re-enter required."] = "AdminHealth.Reason.PinZeroized",
        ["Permission to load the PKCS#11 module was denied."] = "AdminHealth.Reason.ModulePermissionDenied",
        ["Signing token configuration is incomplete."] = "AdminHealth.Warning.TokenNotConfigured",
        ["Signing worker component metadata is unavailable."] = "AdminHealth.CheckDescription.TokenMetadataUnavailable",
        ["Timed out after 5 seconds."] = "AdminHealth.Service.TimestampProbeTimeout",
        ["Timestamp authority (TSA) is not configured. Set it in Admin → Tokens → Details; signing remains blocked without mandatory timestamping."] = "AdminHealth.Warning.TimestampNotConfigured",
        ["Timestamp authority (TSA) is unreachable. Signed artifacts cannot be timestamped until it responds."] = "AdminHealth.Warning.TimestampUnavailable",
        ["Timestamp authority is not configured. Configure it in Token Configuration before signing."] = "AdminHealth.Reason.TimestampNotConfigured",
        ["Timestamp authority is unreachable."] = "AdminHealth.CheckDescription.TokenTsaUnreachable",
        ["Token health provider is unavailable."] = "AdminHealth.Warning.TokenProviderUnavailable",
        ["Unable to reach token status endpoint — hardware token health cannot be assessed."] = "AdminHealth.Warning.TokenStatusUnreachableDetail",
        ["Verification tool is unavailable on the worker (neither osslsigncode nor dotnet verification is usable). Post-sign verification cannot be performed."] = "AdminHealth.Warning.VerificationUnavailable",
        ["Verification tool is not available on the worker."] = "AdminHealth.Reason.VerificationUnavailable",
        ["Worker token status returned an empty response body."] = "AdminHealth.Service.TokenStatusEmptyBody",
    };

    private static readonly Dictionary<string, string> OperationKeys = new(StringComparer.Ordinal)
    {
        ["Worker encrypted PIN store"] = "AdminTokens.Service.OpPinStore",
        ["Worker token inventory"] = "AdminTokens.Service.OpTokenInventory",
        ["Worker module discovery"] = "AdminTokens.Service.OpModuleDiscovery",
        ["Worker token enrollment inventory"] = "AdminTokens.Service.OpEnrollmentInventory",
        ["Worker token enrollment preview"] = "AdminTokens.Service.OpEnrollmentPreview",
        ["Worker token status"] = "AdminTokens.Service.OpTokenStatus",
        ["Worker trust bundle"] = "AdminHealth.Service.OpTrustBundle",
        ["Certificate key validation"] = "AdminPermissions.Service.OpKeyValidation",
        ["Certificate key validation with the supplied PIN"] = "AdminPermissions.Service.OpKeyValidationPin",
    };

    private static readonly Regex BindSecretLimit = new(
        @"^Bind secret must be (?<bytes>\d+) bytes or fewer\.$",
        RegexOptions.CultureInvariant);
    private static readonly Regex RateLimitMinutesSeconds = new(
        @"^Too many attempts\. Try again in (?<minutes>\d+) minutes? and (?<seconds>\d+) seconds?\.$",
        RegexOptions.CultureInvariant);
    private static readonly Regex RateLimitMinutes = new(
        @"^Too many attempts\. Try again in (?<minutes>\d+) minutes?\.$",
        RegexOptions.CultureInvariant);
    private static readonly Regex RateLimitSeconds = new(
        @"^Too many attempts\. Try again in (?<seconds>\d+) seconds?\.$",
        RegexOptions.CultureInvariant);
    private static readonly Regex BlockRemovalFailed = new(
        @"^The block could not be removed: (?<detail>.+)$",
        RegexOptions.CultureInvariant | RegexOptions.Singleline);
    private static readonly Regex TokenReplaced = new(
        @"^Token replaced: (?<added>\d+) certificate\(s\) added, (?<updated>\d+) permission\(s\) updated\.(?<pinActivation> PIN activation failed; the new token is active but signing is blocked until the PIN is re-entered\.)?$",
        RegexOptions.CultureInvariant);
    private static readonly Regex BlockedJobsRequeued = new(
        @"^(?<count>\d+) token-blocked job\(s\) requeued\.$",
        RegexOptions.CultureInvariant);
    private static readonly Regex HttpDiagnostic = new(
        @"^(?<operation>[A-Za-z][A-Za-z0-9 /]*): HTTP (?<code>\d+) (?<reason>[^.]+)\.$",
        RegexOptions.CultureInvariant);

    private static readonly Regex NupkgEntryLimit = new(
        @"^The NUPKG entry limit must be between (?<min>\d+) and (?<max>\d+)\.$",
        RegexOptions.CultureInvariant);
    private static readonly Regex NupkgSelectedFileLimit = new(
        @"^The NUPKG selected-file limit must be between (?<min>\d+) and (?<max>\d+)\.$",
        RegexOptions.CultureInvariant);
    private static readonly Regex NupkgPerFileLimit = new(
        @"^The NUPKG per-file limit must be between (?<min>\d+) and (?<max>\d+) MiB\.$",
        RegexOptions.CultureInvariant);
    private static readonly Regex NupkgTotalLimit = new(
        @"^The NUPKG total limit must be between (?<min>\d+) and (?<max>\d+) MiB\.$",
        RegexOptions.CultureInvariant);
    private static readonly Regex SoftLockedInstances = new(
        @"^(?<count>\d+) signing token key access instances are soft-locked and require admin review for re-enablement\.$",
        RegexOptions.CultureInvariant);

    /// <summary>Canonical English service message to SharedResource key.</summary>
    public static IReadOnlyDictionary<string, string> StaticMessageKeys => StaticMessages;

    public static string? Localize(IStringLocalizer<SharedResource> localizer, string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
            return message;

        if (StaticMessages.TryGetValue(message, out var key))
            return localizer[key].Value;

        return LocalizeDynamic(localizer, message);
    }

    private static string LocalizeDynamic(IStringLocalizer<SharedResource> localizer, string message)
    {
        Match match;
        if ((match = BindSecretLimit.Match(message)).Success)
            return localizer["AdminLdap.Service.BindSecretTooLong", match.Groups["bytes"].Value].Value;

        if ((match = RateLimitMinutesSeconds.Match(message)).Success)
            return localizer["Login.Service.RateLimitedMinutesSeconds", match.Groups["minutes"].Value, match.Groups["seconds"].Value].Value;
        if ((match = RateLimitMinutes.Match(message)).Success)
            return localizer["Login.Service.RateLimitedMinutes", match.Groups["minutes"].Value].Value;
        if ((match = RateLimitSeconds.Match(message)).Success)
            return localizer["Login.Service.RateLimitedSeconds", match.Groups["seconds"].Value].Value;

        if ((match = BlockRemovalFailed.Match(message)).Success)
            return localizer["AdminLoginLimit.Service.RemoveFailed", match.Groups["detail"].Value].Value;

        if ((match = TokenReplaced.Match(message)).Success)
        {
            var added = match.Groups["added"].Value;
            var updated = match.Groups["updated"].Value;
            var tokenReplacedKey = (added == "1", updated == "1") switch
            {
                (true, true) => "AdminTokenMigration.Service.TokenReplacedOneEach",
                (true, false) => "AdminTokenMigration.Service.TokenReplacedOneCertificate",
                (false, true) => "AdminTokenMigration.Service.TokenReplacedOnePermission",
                _ => "AdminTokenMigration.Service.TokenReplaced"
            };
            var warning = localizer[tokenReplacedKey, added, updated].Value;
            return match.Groups["pinActivation"].Success
                ? $"{warning} {localizer["AdminTokenMigration.Service.PinActivationFailed"].Value}"
                : warning;
        }

        if ((match = BlockedJobsRequeued.Match(message)).Success)
        {
            var count = match.Groups["count"].Value;
            var blockedJobsKey = count == "1"
                ? "AdminTokens.Service.BlockedJobsRequeuedOne"
                : "AdminTokens.Service.BlockedJobsRequeued";
            return localizer[blockedJobsKey, count].Value;
        }

        if ((match = HttpDiagnostic.Match(message)).Success &&
            OperationKeys.TryGetValue(match.Groups["operation"].Value, out var operationKey))
        {
            return localizer["Common.ServiceHttpError",
                localizer[operationKey].Value,
                match.Groups["code"].Value,
                match.Groups["reason"].Value].Value;
        }

        if ((match = NupkgEntryLimit.Match(message)).Success)
            return localizer["AdminPermissions.Service.NupkgEntryLimitRange", match.Groups["min"].Value, match.Groups["max"].Value].Value;
        if ((match = NupkgSelectedFileLimit.Match(message)).Success)
            return localizer["AdminPermissions.Service.NupkgSelectedFileLimitRange", match.Groups["min"].Value, match.Groups["max"].Value].Value;
        if ((match = NupkgPerFileLimit.Match(message)).Success)
            return localizer["AdminPermissions.Service.NupkgPerFileLimitRange", match.Groups["min"].Value, match.Groups["max"].Value].Value;
        if ((match = NupkgTotalLimit.Match(message)).Success)
            return localizer["AdminPermissions.Service.NupkgTotalLimitRange", match.Groups["min"].Value, match.Groups["max"].Value].Value;

        if ((match = SoftLockedInstances.Match(message)).Success)
            return localizer["AdminHealth.Warning.TokenSoftLockAdminReviewMany", match.Groups["count"].Value].Value;

        return message;
    }
}

/// <summary>Localizer extension for service-produced English messages.</summary>
public static class ServiceMessageLocalizerExtensions
{
    public static string? LocalizeServiceMessage(
        this IStringLocalizer<SharedResource> localizer,
        string? message) =>
        ServiceMessageCatalog.Localize(localizer, message);
}
