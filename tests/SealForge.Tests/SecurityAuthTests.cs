#pragma warning disable CS8618

using System.Collections.Concurrent;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using OtpNet;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Infrastructure.Services;
using SealForge.Web.Auth;
using SealForge.Web.Services;

namespace SealForge.Tests;

// ──────────────────────────────────────────────────────────────
// 1. API Key Creation — plaintext returned once, only hash stored
// ──────────────────────────────────────────────────────────────

public class ApiKeyCreationTests
{
    [Fact]
    public void ApiKeyCreation_ReturnsPlaintextOnce()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var result = service.CreateKey("test-client");

        Assert.NotNull(result.PlaintextKey);
        Assert.NotEmpty(result.PlaintextKey);
    }

    [Fact]
    public void ApiKeyCreation_ApiClientStoresPrefixAndHashNotPlaintext()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var result = service.CreateKey("test-client");

        Assert.NotNull(result.Client);
        Assert.NotEmpty(result.Client.KeyPrefix);
        Assert.NotEmpty(result.Client.KeyHash);
        // The ApiClient must NOT store the plaintext key
        var clientProps = result.Client.GetType().GetProperties()
            .Select(p => p.Name);
        Assert.DoesNotContain("PlaintextKey", clientProps);
        Assert.DoesNotContain("ApiKey", clientProps);
    }

    [Fact]
    public void ApiKeyCreation_KeyHashDoesNotContainPlaintext()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var result = service.CreateKey("test-client");

        // The hash should be a cryptographic hash, not the plaintext
        Assert.DoesNotContain(result.PlaintextKey, result.Client.KeyHash, StringComparison.Ordinal);
    }

    [Fact]
    public void ApiKeyCreation_KeyPrefixIsShortSubstringOfPlaintext()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var result = service.CreateKey("test-client");

        // The prefix should be the first part of the plaintext key
        Assert.StartsWith(result.Client.KeyPrefix, result.PlaintextKey);
        Assert.True(result.Client.KeyPrefix.Length <= 10);
    }

    [Fact]
    public void ApiKeyCreation_HashIsValidatedByHasher()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var result = service.CreateKey("test-client");
        var hasher = new TestApiKeyHasher();

        // The hasher should be able to validate the key against the stored hash
        Assert.True(hasher.Validate(result.PlaintextKey, result.Client.KeyHash));
        Assert.False(hasher.Validate("wrong-key", result.Client.KeyHash));
    }

    [Fact]
    public void ApiKeyCreation_PlaintextUsesRandomKeyMaterial_NoGuidFormat()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var result = service.CreateKey("test-client");

        // The plaintext key should start with "sf_" prefix
        Assert.StartsWith("sf_", result.PlaintextKey);

        // Should NOT be a GUID format (hex-only after prefix with hyphens or pure hex of 32 chars)
        var afterPrefix = result.PlaintextKey[3..];
        Assert.True(afterPrefix.Length >= 40, "Key material should be at least 40 hex chars (20 bytes)");

        // Verify it's valid hex (no GUID hyphens or other non-hex chars)
        Assert.Matches("^[0-9a-f]+$", afterPrefix);

        // Verify multiple keys are distinct (randomness)
        var result2 = service.CreateKey("test-client-2");
        Assert.NotEqual(result.PlaintextKey, result2.PlaintextKey);
    }

    [Fact]
    public void ApiKeyCreation_KeyPrefixIsFromRandomMaterial()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var result = service.CreateKey("test-client");

        // The prefix should be the first 10 chars of the random key (including "sf_")
        Assert.Equal(10, result.Client.KeyPrefix.Length);
        Assert.StartsWith("sf_", result.Client.KeyPrefix);
    }
}

// ──────────────────────────────────────────────────────────────
// 2. API Key Validation — disabled, expired, IP, scope checks
// ──────────────────────────────────────────────────────────────

public class ApiKeyValidationTests
{
    [Fact]
    public void ApiKeyValidation_FailsWhenClientDisabled()
    {
        var client = new ApiClient("test", "pre_", "hash", scopes: "sign");
        client.Disable();

        var policy = new TestApiClientAccessPolicy();
        var result = policy.ValidateAccess(client, "sign", remoteIp: "127.0.0.1");

        Assert.False(result.IsAllowed);
        Assert.Contains("disabled", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ApiKeyValidation_FailsWhenClientExpired()
    {
        var client = new ApiClient("test", "pre_", "hash", scopes: "sign");
        // Set expires in past using reflection for test
        var prop = typeof(ApiClient).GetProperty("ExpiresAt")!;
        prop.SetValue(client, DateTimeOffset.UtcNow.AddMinutes(-5));

        var policy = new TestApiClientAccessPolicy();
        var result = policy.ValidateAccess(client, "sign", remoteIp: "127.0.0.1");

        Assert.False(result.IsAllowed);
        Assert.Contains("expired", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ApiKeyValidation_FailsWhenIpNotAllowed()
    {
        var client = new ApiClient("test", "pre_", "hash", scopes: "sign");
        // Set IP allowlist via reflection
        var prop = typeof(ApiClient).GetProperty("IpAllowlist")!;
        prop.SetValue(client, "10.0.0.1;192.168.1.100");

        var policy = new TestApiClientAccessPolicy();
        var result = policy.ValidateAccess(client, "sign", remoteIp: "203.0.113.5");

        Assert.False(result.IsAllowed);
        Assert.Contains("IP", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ApiKeyValidation_FailsWhenScopeMissing()
    {
        var client = new ApiClient("test", "pre_", "hash", scopes: "read-only");

        var policy = new TestApiClientAccessPolicy();
        var result = policy.ValidateAccess(client, "sign", remoteIp: "127.0.0.1");

        Assert.False(result.IsAllowed);
        Assert.Contains("scope", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ApiKeyValidation_SucceedsWhenAllConditionsMet()
    {
        var client = new ApiClient("test", "pre_", "hash", scopes: "sign");

        var policy = new TestApiClientAccessPolicy();
        var result = policy.ValidateAccess(client, "sign", remoteIp: "127.0.0.1");

        Assert.True(result.IsAllowed);
        Assert.Equal(string.Empty, result.Reason);
    }

    [Fact]
    public void ApiKeyValidation_AllowlistWithConfiguredIp_Succeeds()
    {
        var client = new ApiClient("test", "pre_", "hash", scopes: "sign");
        var prop = typeof(ApiClient).GetProperty("IpAllowlist")!;
        prop.SetValue(client, "10.0.0.1;192.168.1.100");

        var policy = new TestApiClientAccessPolicy();
        var result = policy.ValidateAccess(client, "sign", remoteIp: "192.168.1.100");

        Assert.True(result.IsAllowed);
    }
}

// ──────────────────────────────────────────────────────────────
// 3. API Key Rotation
// ──────────────────────────────────────────────────────────────

public class ApiKeyRotationTests
{
    [Fact]
    public void ApiKeyRotation_ChangesHashAndPrefix()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var original = service.CreateKey("test-client");
        var oldPrefix = original.Client.KeyPrefix;
        var oldHash = original.Client.KeyHash;

        var rotated = service.RotateKey(original.Client);
        var newPrefix = rotated.Client.KeyPrefix;
        var newHash = rotated.Client.KeyHash;

        Assert.NotEqual(oldPrefix, newPrefix);
        Assert.NotEqual(oldHash, newHash);
    }

    [Fact]
    public void ApiKeyRotation_DoesNotKeepOldPlaintext()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var original = service.CreateKey("test-client");
        var originalPlaintext = original.PlaintextKey;

        var rotated = service.RotateKey(original.Client);

        // After rotation, the old key should not validate against the new hash
        var hasher = new TestApiKeyHasher();
        Assert.False(hasher.Validate(originalPlaintext, rotated.Client.KeyHash));
    }

    [Fact]
    public void ApiKeyRotation_NewKeyValidatesAgainstNewHash()
    {
        var service = new TestApiKeyCredentialService(new TestApiKeyHasher());
        var original = service.CreateKey("test-client");

        var rotated = service.RotateKey(original.Client);

        var hasher = new TestApiKeyHasher();
        Assert.True(hasher.Validate(rotated.PlaintextKey, rotated.Client.KeyHash));
    }
}

// ──────────────────────────────────────────────────────────────
// 4. Admin Endpoint Restriction
// ──────────────────────────────────────────────────────────────

public class AdminEndpointRestrictionTests
{
    [Fact]
    public void ApiClient_AccessToAdminEndpoint_AlwaysDenied()
    {
        var client = new ApiClient("test", "pre_", "hash", scopes: "sign");

        var policy = new TestApiClientAccessPolicy();
        var result = policy.ValidateAccess(client, requiredScope: "sign", remoteIp: "127.0.0.1", isAdminEndpoint: true);

        Assert.False(result.IsAllowed);
        Assert.Contains("admin", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ApiClient_WithAdminInScopes_StillDeniedAdminEndpoint()
    {
        var client = new ApiClient("test", "pre_", "hash", scopes: "admin;sign");

        var policy = new TestApiClientAccessPolicy();
        var result = policy.ValidateAccess(client, requiredScope: "sign", remoteIp: "127.0.0.1", isAdminEndpoint: true);

        Assert.False(result.IsAllowed);
        Assert.Contains("admin", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ApiClient_NonAdminEndpoint_StillWorks()
    {
        var client = new ApiClient("test", "pre_", "hash", scopes: "sign");

        var policy = new TestApiClientAccessPolicy();
        var result = policy.ValidateAccess(client, requiredScope: "sign", remoteIp: "127.0.0.1", isAdminEndpoint: false);

        Assert.True(result.IsAllowed);
    }

    [Fact]
    public void ApiClient_NullScopes_IsNotAdmin()
    {
        var client = new ApiClient("test", "pre_", "hash");

        Assert.False(client.HasScope("admin"));
    }
}

// ──────────────────────────────────────────────────────────────
// 5. Rate Limiting — deterministic in-memory implementation
// ──────────────────────────────────────────────────────────────

public class RateLimiterTests
{
    [Fact]
    public void RateLimiter_AllowsRequestsUnderLimit()
    {
        var limiter = new TestInMemoryApiClientRateLimiter(maxRequests: 5, windowSeconds: 60);
        var clientId = Guid.NewGuid();

        for (int i = 0; i < 5; i++)
        {
            Assert.True(limiter.IsAllowed(clientId));
        }
    }

    [Fact]
    public void RateLimiter_DeniesRequestsAfterLimit()
    {
        var limiter = new TestInMemoryApiClientRateLimiter(maxRequests: 3, windowSeconds: 60);
        var clientId = Guid.NewGuid();

        Assert.True(limiter.IsAllowed(clientId));
        Assert.True(limiter.IsAllowed(clientId));
        Assert.True(limiter.IsAllowed(clientId));
        Assert.False(limiter.IsAllowed(clientId));
    }

    [Fact]
    public void RateLimiter_DifferentWindowsAreIndependent()
    {
        var limiter = new TestInMemoryApiClientRateLimiter(maxRequests: 1, windowSeconds: 60);
        var clientA = Guid.NewGuid();
        var clientB = Guid.NewGuid();

        Assert.True(limiter.IsAllowed(clientA));
        Assert.False(limiter.IsAllowed(clientA)); // A is limited

        Assert.True(limiter.IsAllowed(clientB)); // B is still allowed
    }

    [Fact]
    public void RateLimiter_TracksDifferentClientsIndependently()
    {
        var limiter = new TestInMemoryApiClientRateLimiter(maxRequests: 2, windowSeconds: 60);
        var clientA = Guid.NewGuid();
        var clientB = Guid.NewGuid();

        Assert.True(limiter.IsAllowed(clientA));
        Assert.True(limiter.IsAllowed(clientA));
        Assert.False(limiter.IsAllowed(clientA)); // A is limited

        Assert.True(limiter.IsAllowed(clientB)); // B is still allowed
        Assert.True(limiter.IsAllowed(clientB));
        Assert.False(limiter.IsAllowed(clientB)); // B is also limited
    }

    [Fact]
    public void RateLimiter_Reset_ClearsCountForClient()
    {
        var limiter = new TestInMemoryApiClientRateLimiter(maxRequests: 1, windowSeconds: 60);
        var clientId = Guid.NewGuid();

        Assert.True(limiter.IsAllowed(clientId));
        Assert.False(limiter.IsAllowed(clientId)); // limit hit

        limiter.Reset(clientId);
        Assert.True(limiter.IsAllowed(clientId)); // allowed after reset
    }
}

// ──────────────────────────────────────────────────────────────
// 6. MFA Policy — mandatory MFA lifecycle gates
// ──────────────────────────────────────────────────────────────

public class InteractiveMfaPolicyTests
{
    [Fact]
    public void MfaPolicy_UserWithoutEnrolledMfa_CannotContinue()
    {
        var mfaState = new MfaState(Guid.NewGuid());
        // Not enrolled by default

        var policy = new TestInteractiveMfaPolicy();
        var result = policy.CanProceed(mfaState);

        Assert.False(result.Allowed);
        Assert.Contains("enroll", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MfaPolicy_UserWithEnrolledMfa_CanProceed()
    {
        var mfaState = new MfaState(Guid.NewGuid());
        mfaState.MarkEnrolled();

        var policy = new TestInteractiveMfaPolicy();
        var result = policy.CanProceed(mfaState);

        Assert.True(result.Allowed);
    }

    [Fact]
    public void MfaPolicy_AfterMfaReset_RequiresReenrollment()
    {
        var mfaState = new MfaState(Guid.NewGuid());
        mfaState.MarkEnrolled();
        mfaState.MarkResetRequired();

        var policy = new TestInteractiveMfaPolicy();
        var result = policy.CanProceed(mfaState);

        Assert.False(result.Allowed);
        Assert.Contains("reset", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MfaPolicy_AfterRecoveryCodeUse_RequiresReenrollment()
    {
        var mfaState = new MfaState(Guid.NewGuid());
        mfaState.MarkEnrolled();
        mfaState.MarkRecoveryCodeReenrollRequired();

        var policy = new TestInteractiveMfaPolicy();
        var result = policy.CanProceed(mfaState);

        Assert.False(result.Allowed);
        Assert.Contains("recovery", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MfaPolicy_AfterReenrollment_RecoveryCodeFlagCleared()
    {
        var mfaState = new MfaState(Guid.NewGuid());
        mfaState.MarkEnrolled();
        mfaState.MarkRecoveryCodeReenrollRequired();

        // Simulate re-enrollment
        mfaState.ClearRecoveryCodeReenrollRequired();
        mfaState.MarkEnrolled();

        var policy = new TestInteractiveMfaPolicy();
        var result = policy.CanProceed(mfaState);

        Assert.True(result.Allowed);
    }
}

// ──────────────────────────────────────────────────────────────
// 7. LDAP Login Policy
// ──────────────────────────────────────────────────────────────

public class LdapLoginPolicyTests
{
    [Fact]
    public void LdapLoginPolicy_DisabledLocalUser_Fails()
    {
        var user = new User("John Doe");
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        var identity = new UserIdentity("jdoe", realm, "CN=John Doe,DC=corp,DC=com", isLdap: true);
        user.AddIdentity(identity);

        // Disable the user
        var enabledProp = typeof(User).GetProperty("Enabled")!;
        enabledProp.SetValue(user, false);

        var policy = new TestLdapLoginPolicy();
        var result = policy.CanLogin(user, identity);

        Assert.False(result.Allowed);
        Assert.Contains("disabled", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LdapLoginPolicy_NonExistentUser_Fails()
    {
        var policy = new TestLdapLoginPolicy();
        var result = policy.CanLogin(null!, null!);

        Assert.False(result.Allowed);
        Assert.Contains("not found", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LdapLoginPolicy_DisabledIdentity_Fails()
    {
        var user = new User("John Doe");
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        var identity = new UserIdentity("jdoe", realm, "CN=John Doe,DC=corp,DC=com", isLdap: true);
        user.AddIdentity(identity);

        // Disable the identity
        var enabledProp = typeof(UserIdentity).GetProperty("Enabled")!;
        enabledProp.SetValue(identity, false);

        var policy = new TestLdapLoginPolicy();
        var result = policy.CanLogin(user, identity);

        Assert.False(result.Allowed);
        Assert.Contains("disabled", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LdapLoginPolicy_EnabledUserAndIdentity_Succeeds()
    {
        var user = new User("John Doe");
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        var identity = new UserIdentity("jdoe", realm, "CN=John Doe,DC=corp,DC=com", isLdap: true);
        user.AddIdentity(identity);

        var policy = new TestLdapLoginPolicy();
        var result = policy.CanLogin(user, identity);

        Assert.True(result.Allowed);
    }

    [Fact]
    public void LdapLoginPolicy_LocalIdentity_Rejected()
    {
        var user = new User("John Doe");
        var realm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        var identity = new UserIdentity("jdoe", realm, passwordHash: "hashed-password");
        user.AddIdentity(identity);

        var policy = new TestLdapLoginPolicy();
        var result = policy.CanLogin(user, identity);

        Assert.False(result.Allowed);
        Assert.Contains("Local identity", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LdapLoginPolicy_MissingDistinguishedName_Rejected()
    {
        var user = new User("John Doe");
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        // Create an LDAP identity with empty DistinguishedName
        var identity = new UserIdentity("jdoe", realm, distinguishedName: "", isLdap: true);
        user.AddIdentity(identity);

        var policy = new TestLdapLoginPolicy();
        var result = policy.CanLogin(user, identity);

        Assert.False(result.Allowed);
        Assert.Contains("DistinguishedName", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LdapLoginPolicy_SameUsernameDifferentRealms_NotAutoMerged()
    {
        var user = new User("John Doe");
        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        var ldapRealm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);

        var localIdentity = new UserIdentity("jdoe", localRealm, passwordHash: "hash1");
        var ldapIdentity = new UserIdentity("jdoe", ldapRealm, "CN=John Doe,DC=corp,DC=com", isLdap: true);
        user.AddIdentity(localIdentity);
        user.AddIdentity(ldapIdentity);

        // They remain distinct identity records
        Assert.NotEqual(localIdentity.Id, ldapIdentity.Id);
        Assert.NotEqual(localIdentity.AuthRealmId, ldapIdentity.AuthRealmId);
        Assert.Null(ldapIdentity.PasswordHash);
        Assert.NotNull(localIdentity.PasswordHash);
    }

    [Fact]
    public void LdapLoginPolicy_LdapPasswordNotPersisted()
    {
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        var identity = new UserIdentity("jdoe", realm, "CN=John Doe,DC=corp,DC=com", isLdap: true);

        // LDAP password must never be stored
        Assert.Null(identity.PasswordHash);
    }

}

// ══════════════════════════════════════════════════════════════
// 8. Extended Admin Action Authorization — interactive + MFA + denied for API key
// ══════════════════════════════════════════════════════════════

public class AdminActionAuthorizationServiceExtendedTests
{
    [Fact]
    public async Task DefaultService_AnonymousUser_Denied()
    {
        var provider = new AnonymousAuthStateProvider();
        var service = CreateService(provider);
        var result = await service.GetCurrentAsync();
        Assert.False(result.IsAdmin);
        Assert.False(result.IsMfaAuthenticated);
        Assert.Null(result.AdminUserId);
    }

    [Fact]
    public async Task DefaultService_ApiKeyUser_Denied()
    {
        var provider = new ApiKeyAuthStateProvider();
        var service = CreateService(provider);
        var result = await service.GetCurrentAsync();
        Assert.False(result.IsAdmin);
        Assert.False(result.IsMfaAuthenticated);
        Assert.Null(result.AdminUserId);
    }

    [Fact]
    public async Task DefaultService_InteractiveUserWithoutAdminRole_Denied()
    {
        var provider = new InteractiveNoMfaAuthStateProvider();
        var service = CreateService(provider);
        var result = await service.GetCurrentAsync();
        // Interactive user without admin role claim is denied
        Assert.False(result.IsAdmin);
        Assert.False(result.IsMfaAuthenticated);
        Assert.Null(result.AdminUserId);
    }

    [Fact]
    public async Task DefaultService_InteractiveUserWithMfaButNoAdminRole_Denied()
    {
        var provider = new InteractiveMfaAuthStateProvider();
        var service = CreateService(provider);
        var result = await service.GetCurrentAsync();
        // MFA alone without admin role claim is not sufficient
        Assert.False(result.IsAdmin);
        Assert.False(result.IsMfaAuthenticated);
        Assert.Null(result.AdminUserId);
    }

    [Fact]
    public async Task DefaultService_InteractiveAdminWithMfa_IsAdminAndMfa()
    {
        var provider = new InteractiveAdminMfaAuthStateProvider();
        var service = CreateService(provider);
        var result = await service.GetCurrentAsync();
        Assert.True(result.IsAdmin);
        Assert.True(result.IsMfaAuthenticated);
        Assert.NotNull(result.AdminUserId);
    }

    [Fact]
    public async Task DefaultService_InteractiveMfaUserWithoutAdminRole_Denied()
    {
        var provider = new InteractiveMfaMinimalAuthStateProvider();
        var service = CreateService(provider);
        var result = await service.GetCurrentAsync();
        // Minimal MFA user without admin role claim is denied
        Assert.False(result.IsAdmin);
        Assert.False(result.IsMfaAuthenticated);
        Assert.Null(result.AdminUserId);
    }

    private static SealForge.Web.Services.DefaultAdminActionAuthorizationService CreateService(
        AuthenticationStateProvider provider)
    {
        var cache = new Microsoft.Extensions.Caching.Memory.MemoryCache(
            new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions());
        var ticketStore = new SealForge.Web.Services.MfaReVerificationTicketStore(
            cache,
            TimeProvider.System);
        return new SealForge.Web.Services.DefaultAdminActionAuthorizationService(
            provider,
            ticketStore);
    }
}

// ══════════════════════════════════════════════════════════════
// 9. Interactive Admin Policy — the ASP.NET authorization policy
//    enforces admin role + MFA claim + interactive method
// ══════════════════════════════════════════════════════════════

public class InteractiveAdminPolicyContractTests
{
    /// <summary>
    /// The InteractiveAdmin policy must require ALL of:
    /// Cookie auth scheme, authenticated user, interactive method,
    /// MFA-authenticated claim, admin role claim, and InteractiveUser role.
    /// </summary>
    [Fact]
    public void InteractiveAdminPolicy_RequiresInteractiveScheme()
    {
        // We verify via AuthConstants — the policy keys must be defined
        Assert.NotNull(AuthConstants.InteractiveAdminPolicy);
        Assert.Equal("InteractiveAdmin", AuthConstants.InteractiveAdminPolicy);

        // Verify claim constants exist
        Assert.Equal("sealforge:mfa_authenticated", AuthConstants.MfaAuthenticatedClaim);
        Assert.Equal("true", AuthConstants.MfaAuthenticatedValue);
        Assert.Equal("sealforge:admin", AuthConstants.AdminRoleClaim);
        Assert.Equal("true", AuthConstants.AdminRoleValue);
        Assert.Equal("sealforge:auth_method", AuthConstants.AuthMethodClaim);
        Assert.Equal("interactive", AuthConstants.AuthMethodInteractive);
    }
}

// ══════════════════════════════════════════════════════════════
// 10. Login page anonymous reachability & Admin page [Authorize] attributes
// ══════════════════════════════════════════════════════════════

public class PageAccessProtectionTests
{
    private static Assembly WebAssembly => typeof(SealForge.Web.Components.Layout.MainLayout).Assembly;

    // → 1 parameterized Theory (reflection on page type)

    public static TheoryData<string> PublicPagesWithoutAuthorize => new()
    {
        "SealForge.Web.Components.Pages.Login",
        "SealForge.Web.Components.Pages.AccessDenied",
        "SealForge.Web.Components.Pages.MfaReenroll",
        "SealForge.Web.Components.Pages.PasswordReset",
    };

    [Theory]
    [MemberData(nameof(PublicPagesWithoutAuthorize))]
    public void PublicPage_DoesNotHaveAuthorizeAttribute(string pageTypeName)
    {
        var pageType = WebAssembly.GetTypes()
            .FirstOrDefault(t => t.FullName != null &&
                t.FullName.Equals(pageTypeName, StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(pageType);

        var hasAuthorize = pageType.GetCustomAttributes(true)
            .Any(a => a.GetType().Name.Contains("Authorize"));
        Assert.False(hasAuthorize, $"{pageTypeName} must not have [Authorize] attribute — must be publicly reachable");
    }

    [Fact]
    public void LoginPage_ExplicitlyAllowsAnonymousAccess()
    {
        var loginType = WebAssembly.GetTypes()
            .FirstOrDefault(t => t.FullName != null &&
                t.FullName.Equals("SealForge.Web.Components.Pages.Login", StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(loginType);

        var hasAllowAnonymous = loginType.GetCustomAttributes(true)
            .Any(a => a.GetType().Name.Equals("AllowAnonymousAttribute", StringComparison.Ordinal));
        Assert.True(hasAllowAnonymous, "Login page must explicitly allow anonymous access");
    }

    [Fact]
    public void AllAdminPages_HaveInteractiveAdminPolicyAuthorizeAttribute()
    {
        var adminPages = WebAssembly.GetTypes()
            .Where(t => t.Namespace != null &&
                        t.Namespace.StartsWith("SealForge.Web.Components.Pages.Admin", StringComparison.Ordinal) &&
                        t.IsClass && t.IsPublic &&
                        t.GetCustomAttributes(true).Any(a =>
                        {
                            var name = a.GetType().Name;
                            return name.Contains("Authorize") || name.Contains("AuthorizeAttribute");
                        }))
            .ToList();

        Assert.NotEmpty(adminPages);

        foreach (var page in adminPages)
        {
            var authorizeAttrs = page.GetCustomAttributes(true)
                .Where(a => a.GetType().Name.Contains("Authorize"));
            foreach (var attr in authorizeAttrs)
            {
                var policyProp = attr.GetType().GetProperty("Policy");
                if (policyProp != null)
                {
                    var policy = policyProp.GetValue(attr) as string;
                    Assert.Equal(AuthConstants.InteractiveAdminPolicy, policy);
                }
            }
        }
    }

    [Fact]
    public void AdminApiClientsPage_HasAuthorizeAttribute()
    {
        var type = WebAssembly.GetTypes()
            .FirstOrDefault(t => t.FullName == "SealForge.Web.Components.Pages.Admin.ApiClients.Index");
        Assert.NotNull(type);
        Assert.Contains(type.GetCustomAttributes(true),
            a => a.GetType().Name.Contains("Authorize"));
    }

    [Fact]
    public void AdminUsersPage_HasAuthorizeAttribute()
    {
        var type = WebAssembly.GetTypes()
            .FirstOrDefault(t => t.FullName == "SealForge.Web.Components.Pages.Admin.Users.Index");
        Assert.NotNull(type);
        Assert.Contains(type.GetCustomAttributes(true),
            a => a.GetType().Name.Contains("Authorize"));
    }

    [Fact]
    public void AdminTokensPage_HasAuthorizeAttribute()
    {
        var type = WebAssembly.GetTypes()
            .FirstOrDefault(t => t.FullName == "SealForge.Web.Components.Pages.Admin.Tokens.Index");
        Assert.NotNull(type);
        Assert.Contains(type.GetCustomAttributes(true),
            a => a.GetType().Name.Contains("Authorize"));
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "src", "SealForge.Web")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException(
            "Could not locate repo root — expected to find src/SealForge.Web/");
    }
}

// ══════════════════════════════════════════════════════════════
// 11. Interactive Login Service contract — TOTP login behavior
// ══════════════════════════════════════════════════════════════

public class InteractiveLoginServiceContractTests
{
    /// <summary>
    /// Verifies that PasswordHasher is compatible with the LoginService.
    /// We can test the password hasher contract without a database.
    /// </summary>
    [Fact]
    public void PasswordHasher_CanHashAndVerify()
    {
        var user = new User("Test User");
        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var hash = hasher.HashPassword(user, "test-password");
        Assert.NotNull(hash);
        Assert.NotEmpty(hash);

        var result = hasher.VerifyHashedPassword(user, hash, "test-password");
        Assert.Equal(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Success, result);

        var wrongResult = hasher.VerifyHashedPassword(user, hash, "wrong-password");
        Assert.Equal(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed, wrongResult);
    }

    [Fact]
    public void LoginService_AssertPasskey_AlwaysFailsClosed()
    {
        // Arrange
        var db = CreateEmptyDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        // Act
        var result = service.AssertPasskey("some-credential-id");

        // Assert — must fail closed, never succeed
        Assert.False(result.Success);
        Assert.NotNull(result.FailureReason);
        Assert.Contains("not supported", result.FailureReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LoginService_CreateSessionProperties_ReturnsNonPersistentSession()
    {
        var props = InteractiveLoginService.CreateSessionProperties();

        Assert.NotNull(props);
        Assert.False(props.IsPersistent);
        Assert.False(props.AllowRefresh);
        Assert.NotNull(props.ExpiresUtc);
    }

    /// <summary>
    /// Valid password + valid TOTP login succeeds and sets MFA claim.
    /// This is a contract test using InMemory database.
    /// </summary>
    [Fact]
    public async Task LoginWithPassword_ValidPasswordAndTotp_SucceedsWithMfaClaim()
    {
        // Arrange
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var validTotp = ComputeTotpCode();

        // Act
        var result = await service.LoginWithPasswordAsync("admin", "admin-password", validTotp);

        // Assert
        Assert.True(result.Success);
        Assert.Null(result.FailureReason);
        Assert.NotNull(result.Principal);

        // Should have MFA claim
        Assert.True(result.Principal.HasClaim(
            AuthConstants.MfaAuthenticatedClaim,
            AuthConstants.MfaAuthenticatedValue));

        // Should have interactive auth method claim
        Assert.True(result.Principal.HasClaim(
            AuthConstants.AuthMethodClaim,
            AuthConstants.AuthMethodInteractive));

        // Admin user should also have admin role claim
        Assert.True(result.Principal.HasClaim(
            AuthConstants.AdminRoleClaim,
            AuthConstants.AdminRoleValue));
    }

    [Fact]
    public async Task LoginWithPassword_RegistersSessionInActivityStore()
    {
        // Regression: the session must be registered in ISessionActivityStore at
        // login time. Without it, the 30s revalidating auth-state provider fails
        // closed (EntryNotFound) and the session is dropped within 30s.
        var db = CreateSeededDbContext();
        var store = new RegisterCountingSessionActivityStore();
        var service = new InteractiveLoginService(
            db,
            new TestInteractiveMfaPolicy(),
            new TestSecretProtector(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance,
            new RecordingAuditService(),
            sessionActivityStore: store);

        var result = await service.LoginWithPasswordAsync("admin", "admin-password", ComputeTotpCode());

        Assert.True(result.Success);
        Assert.Equal(1, store.RegisterCount);
        var sid = result.Principal!.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        Assert.False(string.IsNullOrWhiteSpace(sid));
        Assert.Equal(store.LastRegisteredSid, sid);
    }

    [Fact]
    public async Task LoginWithPassword_NonAdminUser_GetsMfaButNotAdminClaim()
    {
        // Arrange
        var db = CreateSeededDbContextNonAdmin();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var validTotp = ComputeTotpCode();

        // Act
        var result = await service.LoginWithPasswordAsync("nonadmin", "nonadmin-password", validTotp);

        // Assert
        Assert.True(result.Success);
        Assert.NotNull(result.Principal);

        // Non-admin should have MFA claim (TOTP was validated) but NOT admin role claim
        Assert.True(result.Principal.HasClaim(
            AuthConstants.MfaAuthenticatedClaim,
            AuthConstants.MfaAuthenticatedValue));
        Assert.False(result.Principal.HasClaim(
            AuthConstants.AdminRoleClaim,
            AuthConstants.AdminRoleValue));
    }

    [Fact]
    public async Task LoginWithPassword_InvalidTotp_Denied()
    {
        // Arrange
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        // Act — use wrong TOTP code
        var result = await service.LoginWithPasswordAsync("admin", "admin-password", "000000");

        // Assert
        Assert.False(result.Success);
        Assert.NotNull(result.FailureReason);
        Assert.Contains("Invalid TOTP", result.FailureReason, StringComparison.OrdinalIgnoreCase);
        Assert.Null(result.Principal);
    }

    [Fact]
    public async Task LoginWithPassword_MissingTotp_WhenMfaEnrolled_Denied()
    {
        // Arrange
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        // Act — no TOTP code provided
        var result = await service.LoginWithPasswordAsync("admin", "admin-password", null);

        // Assert
        Assert.False(result.Success);
        Assert.NotNull(result.FailureReason);
        Assert.Contains("TOTP", result.FailureReason, StringComparison.OrdinalIgnoreCase);
        Assert.Null(result.Principal);
    }

    [Fact]
    public async Task LoginWithPassword_WrongPassword_Denied()
    {
        // Arrange
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        // Act
        var result = await service.LoginWithPasswordAsync("admin", "wrong-password", "123456");

        // Assert
        Assert.False(result.Success);
        Assert.NotNull(result.FailureReason);
        Assert.Null(result.Principal);
    }

    [Fact]
    public async Task LoginWithPassword_NonexistentUser_Denied()
    {
        // Arrange
        var db = CreateEmptyDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        // Act
        var result = await service.LoginWithPasswordAsync("nonexistent", "any-password", "123456");

        // Assert
        Assert.False(result.Success);
        Assert.Null(result.Principal);
    }

    [Fact]
    public async Task LoginWithPassword_Success_RecordsAuditEvent()
    {
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var auditService = new RecordingAuditService();
        var service = new InteractiveLoginService(db, policy, protector, logger, auditService);

        var validTotp = ComputeTotpCode();
        var result = await service.LoginWithPasswordAsync("admin", "admin-password", validTotp);

        Assert.True(result.Success);
        Assert.Contains(auditService.AuditRecords, r =>
            r.EventType == AuditEventTypes.InteractiveLoginSuccess &&
            r.Outcome == AuditOutcomes.Success);
    }

    [Fact]
    public async Task LoginWithPassword_WrongPassword_RecordsAuditFailure()
    {
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var auditService = new RecordingAuditService();
        var service = new InteractiveLoginService(db, policy, protector, logger, auditService);

        var result = await service.LoginWithPasswordAsync("admin", "wrong-password", "123456");

        Assert.False(result.Success);
        Assert.Contains(auditService.AuditRecords, r =>
            r.EventType == AuditEventTypes.InteractiveLoginFailure &&
            r.Outcome == AuditOutcomes.Failure);
    }

    [Fact]
    public async Task LoginWithRecoveryCode_Failure_RecordsAuditEvent()
    {
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var auditService = new RecordingAuditService();
        var service = new InteractiveLoginService(db, policy, protector, logger, auditService);

        var result = await service.LoginWithRecoveryCodeAsync("admin", "admin-password", "wrong-recovery-code");

        Assert.False(result.Success);
        Assert.Contains(auditService.AuditRecords, r =>
            r.EventType == AuditEventTypes.InteractiveLoginRecoveryCodeFailure &&
            r.Outcome == AuditOutcomes.Failure);
    }

    // ── InMemory DB helpers ────────────────────────────────────

    private static SealForgeDbContext CreateEmptyDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new SealForgeDbContext(options);
    }

    /// <summary>
    /// Creates a seeded InMemory database with:
    /// - A Local realm
    /// - An admin user with password "admin-password" and TOTP secret "JBSWY3DPEHPK3PXP" (base32 for "Hello12345")
    /// - MFA enrolled
    /// </summary>
    private static SealForgeDbContext CreateSeededDbContext()
    {
        var db = CreateEmptyDbContext();

        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(localRealm);
        db.SaveChanges();

        var user = new User("Admin User", isAdmin: true);
        db.Users.Add(user);
        db.SaveChanges();

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var passwordHash = hasher.HashPassword(user, "admin-password");
        var identity = new UserIdentity("admin", localRealm, passwordHash: passwordHash);
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();

        // Create MFA state with a known TOTP secret (base32-encoded "Hello12345")
        var mfaState = new MfaState(user.Id);
        // Use a test-constant encrypted secret: the TestSecretProtector reverses the string
        var protector = new TestSecretProtector();
        var plaintextSecret = "JBSWY3DPEHPK3PXP"; // base32 for "Hello12345" — test TOTP secret
        mfaState.SetProtectedTotpData(protector.Protect(plaintextSecret));
        mfaState.MarkEnrolled();
        db.MfaStates.Add(mfaState);
        db.SaveChanges();

        return db;
    }

    /// <summary>
    /// Same as CreateSeededDbContext but with a non-admin user.
    /// </summary>
    private static SealForgeDbContext CreateSeededDbContextNonAdmin()
    {
        var db = CreateEmptyDbContext();

        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(localRealm);
        db.SaveChanges();

        var user = new User("Non-Admin User", isAdmin: false);
        db.Users.Add(user);
        db.SaveChanges();

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var passwordHash = hasher.HashPassword(user, "nonadmin-password");
        var identity = new UserIdentity("nonadmin", localRealm, passwordHash: passwordHash);
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();

        var mfaState = new MfaState(user.Id);
        var protector = new TestSecretProtector();
        var plaintextSecret = "JBSWY3DPEHPK3PXP";
        mfaState.SetProtectedTotpData(protector.Protect(plaintextSecret));
        mfaState.MarkEnrolled();
        db.MfaStates.Add(mfaState);
        db.SaveChanges();

        return db;
    }

    /// <summary>
    /// Computes a valid TOTP code for the test secret "JBSWY3DPEHPK3PXP"
    /// matching the same parameters used by InteractiveLoginService.
    /// </summary>
    private static string ComputeTotpCode()
    {
        var secretBytes = Base32Encoding.ToBytes("JBSWY3DPEHPK3PXP");
        var totp = new Totp(secretBytes, step: 30, mode: OtpHashMode.Sha1, totpSize: 6);
        return totp.ComputeTotp();
    }
}

// ══════════════════════════════════════════════════════════════
// 8. MFA Freshness Service Tests
// ══════════════════════════════════════════════════════════════

public class InteractiveMfaFreshnessServiceTests
{
    [Fact]
    public void CheckFreshness_NullPrincipal_ReturnsStale()
    {
        var service = new InteractiveMfaFreshnessService();
        var result = service.CheckFreshness(null!);
        Assert.False(result.IsFresh);
        Assert.Null(result.LastVerifiedAt);
    }

    [Fact]
    public void CheckFreshness_NoMfaVerifiedClaim_ReturnsStale()
    {
        var service = new InteractiveMfaFreshnessService();
        var identity = new ClaimsIdentity(new List<Claim>
        {
            new(ClaimTypes.Name, "test"),
        }, "test");
        var principal = new ClaimsPrincipal(identity);

        var result = service.CheckFreshness(principal);
        Assert.False(result.IsFresh);
    }

    [Fact]
    public void CheckFreshness_WithinWindow_ReturnsFresh()
    {
        var service = new InteractiveMfaFreshnessService();
        var now = DateTimeOffset.UtcNow;
        var identity = new ClaimsIdentity(new List<Claim>
        {
            new(AuthConstants.MfaVerifiedAtClaim, now.ToString("O")),
        }, "test");
        var principal = new ClaimsPrincipal(identity);

        var result = service.CheckFreshness(principal);
        Assert.True(result.IsFresh);
        Assert.NotNull(result.LastVerifiedAt);
    }

    [Fact]
    public void CheckFreshness_FutureVerifiedAt_ReturnsStale()
    {
        var service = new InteractiveMfaFreshnessService();
        var future = DateTimeOffset.UtcNow.AddMinutes(5);
        var identity = new ClaimsIdentity(new List<Claim>
        {
            new(AuthConstants.MfaVerifiedAtClaim, future.ToString("O")),
        }, "test");
        var principal = new ClaimsPrincipal(identity);

        var result = service.CheckFreshness(principal);

        Assert.False(result.IsFresh);
        Assert.True(result.Elapsed < TimeSpan.Zero);
    }

    [Fact]
    public void CheckFreshness_JustOutsideWindow_ReturnsStale()
    {
        var service = new InteractiveMfaFreshnessService();
        var staleTime = DateTimeOffset.UtcNow.AddMinutes(-6); // 6 min > 5 min window
        var identity = new ClaimsIdentity(new List<Claim>
        {
            new(AuthConstants.MfaVerifiedAtClaim, staleTime.ToString("O")),
        }, "test");
        var principal = new ClaimsPrincipal(identity);

        var result = service.CheckFreshness(principal);
        Assert.False(result.IsFresh);
        Assert.NotNull(result.Elapsed);
        Assert.True(result.Elapsed.Value.TotalMinutes > 5);
    }

    [Fact]
    public void CheckFreshness_MalformedDate_ReturnsStale()
    {
        var service = new InteractiveMfaFreshnessService();
        var identity = new ClaimsIdentity(new List<Claim>
        {
            new(AuthConstants.MfaVerifiedAtClaim, "not-a-date"),
        }, "test");
        var principal = new ClaimsPrincipal(identity);

        var result = service.CheckFreshness(principal);
        Assert.False(result.IsFresh);
    }
}

internal sealed class RegisterCountingSessionActivityStore : ISessionActivityStore
{
    public int RegisterCount { get; private set; }
    public string? LastRegisteredSid { get; private set; }

    public void Register(string sid, Guid userId, DateTimeOffset createdAtUtc, DateTimeOffset? lastActivityAtUtc = null)
    {
        RegisterCount++;
        LastRegisteredSid = sid;
    }

    public SessionValidationOutcome TryValidateAndTouch(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid)
        => SessionValidationOutcome.Valid;
    public SessionValidationOutcome TryValidate(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid)
        => SessionValidationOutcome.Valid;
    public bool RecordActivity(string sid, DateTimeOffset now, TimeSpan coalesceWindow) => true;
    public void Revoke(string sid, string reason) { }
    public SessionDeadlines? GetDeadlines(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit) => null;
    public bool TryContinue(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid) => true;
    public DateTimeOffset GetEffectiveDeadline(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit) => now;
    public bool MarkAudited(string sid) => true;
    public SessionActivityEntry? GetEntry(string sid) => null;
    public int RevokeAllForUser(Guid userId, string reason) => 0;
}

// ══════════════════════════════════════════════════════════════
// 9. AuthConstants Values
// ══════════════════════════════════════════════════════════════

public class AuthConstantsTests
{
    [Fact]
    public void AuthConstants_HasMfaVerifiedAtClaim()
    {
        Assert.Equal("sealforge:mfa_verified_at", AuthConstants.MfaVerifiedAtClaim);
    }

    [Fact]
    public void AuthConstants_HasSessionCreatedAtClaim()
    {
        Assert.Equal("sealforge:session_created_at", AuthConstants.SessionCreatedAtClaim);
    }

    [Fact]
    public void AuthConstants_HasLastActivityAtClaim()
    {
        Assert.Equal("sealforge:last_activity_at", AuthConstants.LastActivityAtClaim);
    }

    [Fact]
    public void AuthConstants_SessionIdleTimeout_Is15Minutes()
    {
        Assert.Equal(15, AuthConstants.SessionIdleTimeout.TotalMinutes);
    }

    [Fact]
    public void AuthConstants_SessionAbsoluteLifetime_Is60Minutes()
    {
        Assert.Equal(60, AuthConstants.SessionAbsoluteLifetime.TotalMinutes);
    }

    [Fact]
    public void AuthConstants_HighRiskActionMfaFreshnessWindow_Is5Minutes()
    {
        Assert.Equal(5, AuthConstants.HighRiskActionMfaFreshnessWindow.TotalMinutes);
    }

    [Fact]
    public void AuthConstants_HasSecurityStampClaim()
    {
        Assert.Equal("sealforge:security_stamp", AuthConstants.SecurityStampClaim);
    }
}

// ══════════════════════════════════════════════════════════════
// 10. Session Management — timeout, idle expiry, and renewal audit
// ══════════════════════════════════════════════════════════════

public class SessionManagementServiceTests
{
    /// <summary>
    /// Fake store that always returns EntryNotFound so existing tests
    /// exercise the claim-based fallback path (preserving original behavior).
    /// </summary>
    private sealed class FakeSessionActivityStore : ISessionActivityStore
    {
        public int RegisterCount { get; private set; }
        public string? LastRegisteredSid { get; private set; }

        public void Register(string sid, Guid userId, DateTimeOffset createdAtUtc, DateTimeOffset? lastActivityAtUtc = null)
        {
            RegisterCount++;
            LastRegisteredSid = sid;
        }
        public SessionValidationOutcome TryValidateAndTouch(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid)
            => SessionValidationOutcome.EntryNotFound;
        public SessionValidationOutcome TryValidate(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid)
            => SessionValidationOutcome.EntryNotFound;
        public bool RecordActivity(string sid, DateTimeOffset now, TimeSpan coalesceWindow) => false;
        public void Revoke(string sid, string reason) { }
        public SessionDeadlines? GetDeadlines(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit) => null;
        public bool TryContinue(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid) => false;
        public DateTimeOffset GetEffectiveDeadline(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit) => now;
        public bool MarkAudited(string sid) => true;
        public SessionActivityEntry? GetEntry(string sid) => null;
        public int RevokeAllForUser(Guid userId, string reason) => 0;
    }

    [Fact]
    public async Task Validate_AbsoluteLifetimeExceeded_RejectsAndAuditsSessionTimeout()
    {
        var auditService = new RecordingAuditService();
        var service = new SessionManagementService(
            auditService,
            new FakeSessionActivityStore(),
            NullLogger<SessionManagementService>.Instance);
        var now = DateTimeOffset.UtcNow;
        var userId = Guid.NewGuid();
        var principal = CreatePrincipal(
            userId,
            now - AuthConstants.SessionAbsoluteLifetime - TimeSpan.FromSeconds(1),
            now - TimeSpan.FromMinutes(1));

        var result = await service.ValidateAsync(principal, now);

        Assert.False(result.IsValid);
        Assert.Equal(SessionExpiryReason.SessionTimeout, result.ExpiryReason);
        var audit = Assert.Single(auditService.AuditRecords);
        Assert.Equal(AuditEventTypes.SessionTimeout, audit.EventType);
        Assert.Equal(AuditOutcomes.Denied, audit.Outcome);
        Assert.Equal(AuditActorTypes.User, audit.ActorType);
        Assert.Equal(userId, audit.ActorUserId);
        Assert.Equal("AbsoluteLifetimeExceeded", audit.Metadata!["Reason"]?.ToString());
    }

    [Fact]
    public async Task Validate_IdleTimeoutExceeded_RejectsAndAuditsIdleExpiry()
    {
        var auditService = new RecordingAuditService();
        var service = new SessionManagementService(
            auditService,
            new FakeSessionActivityStore(),
            NullLogger<SessionManagementService>.Instance);
        var now = DateTimeOffset.UtcNow;
        var userId = Guid.NewGuid();
        var principal = CreatePrincipal(
            userId,
            now - TimeSpan.FromMinutes(30),
            now - AuthConstants.SessionIdleTimeout - TimeSpan.FromSeconds(1));

        var result = await service.ValidateAsync(principal, now);

        Assert.False(result.IsValid);
        Assert.Equal(SessionExpiryReason.IdleExpiry, result.ExpiryReason);
        var audit = Assert.Single(auditService.AuditRecords);
        Assert.Equal(AuditEventTypes.IdleExpiry, audit.EventType);
        Assert.Equal(AuditOutcomes.Denied, audit.Outcome);
        Assert.Equal(userId, audit.ActorUserId);
        Assert.Equal("IdleTimeoutExceeded", audit.Metadata!["Reason"]?.ToString());
    }

    [Fact]
    public async Task Validate_ActiveSession_IsValidWithoutExpiryAudit()
    {
        var auditService = new RecordingAuditService();
        var service = new SessionManagementService(
            auditService,
            new FakeSessionActivityStore(),
            NullLogger<SessionManagementService>.Instance);
        var now = DateTimeOffset.UtcNow;
        var principal = CreatePrincipal(
            Guid.NewGuid(),
            now - TimeSpan.FromMinutes(5),
            now - TimeSpan.FromMinutes(1));

        var result = await service.ValidateAsync(principal, now);

        Assert.True(result.IsValid);
        Assert.Equal(SessionExpiryReason.None, result.ExpiryReason);
        Assert.Empty(auditService.AuditRecords);
    }

    [Fact]
    public void RefreshLastActivityClaim_ReplacesExistingClaim()
    {
        var now = DateTimeOffset.UtcNow;
        var principal = CreatePrincipal(
            Guid.NewGuid(),
            now - TimeSpan.FromMinutes(5),
            now - TimeSpan.FromMinutes(1));

        var refreshed = SessionManagementService.RefreshLastActivityClaim(principal, now);

        Assert.True(refreshed);
        var claims = principal.FindAll(AuthConstants.LastActivityAtClaim).ToList();
        Assert.Single(claims);
        Assert.Equal(now.ToString("O"), claims[0].Value);
    }

    private static ClaimsPrincipal CreatePrincipal(
        Guid userId,
        DateTimeOffset sessionCreatedAt,
        DateTimeOffset lastActivityAt)
    {
        var identity = new ClaimsIdentity(
            new List<Claim>
            {
                new(AuthConstants.AdminUserIdClaim, userId.ToString()),
                new(AuthConstants.SessionIdClaim, "test-sid-" + Guid.NewGuid().ToString("N")[..8]),
                new(AuthConstants.SessionCreatedAtClaim, sessionCreatedAt.ToString("O")),
                new(AuthConstants.LastActivityAtClaim, lastActivityAt.ToString("O")),
            },
            CookieAuthenticationDefaults.AuthenticationScheme);
        return new ClaimsPrincipal(identity);
    }
}

// ══════════════════════════════════════════════════════════════
// 11. Login Claims Behavior — verify session + MFA claims
// ══════════════════════════════════════════════════════════════

public class InteractiveLoginClaimsTests
{
    [Fact]
    public async Task LoginWithPassword_WithMfa_IncludesSessionClaims()
    {
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var totpCode = ComputeTotpCode();
        var result = await service.LoginWithPasswordAsync("admin", "admin-password", totpCode);

        Assert.True(result.Success);
        Assert.NotNull(result.Principal);

        var sessionCreated = result.Principal.FindFirst(AuthConstants.SessionCreatedAtClaim)?.Value;
        var lastActivity = result.Principal.FindFirst(AuthConstants.LastActivityAtClaim)?.Value;
        var mfaVerified = result.Principal.FindFirst(AuthConstants.MfaVerifiedAtClaim)?.Value;

        Assert.NotNull(sessionCreated);
        Assert.NotNull(lastActivity);
        Assert.NotNull(mfaVerified);

        // Verify timestamps are parseable
        Assert.True(DateTimeOffset.TryParse(sessionCreated, out _));
        Assert.True(DateTimeOffset.TryParse(lastActivity, out _));
        Assert.True(DateTimeOffset.TryParse(mfaVerified, out _));
    }

    [Fact]
    public async Task LoginWithPassword_WithMfa_IncludesMfaAuthenticatedClaim()
    {
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var totpCode = ComputeTotpCode();
        var result = await service.LoginWithPasswordAsync("admin", "admin-password", totpCode);

        Assert.True(result.Success);
        Assert.NotNull(result.Principal);

        var mfaClaim = result.Principal.FindFirst(AuthConstants.MfaAuthenticatedClaim)?.Value;
        Assert.Equal(AuthConstants.MfaAuthenticatedValue, mfaClaim);
    }

    [Fact]
    public async Task CreateSessionProperties_UsesAbsoluteLifetime()
    {
        var props = InteractiveLoginService.CreateSessionProperties();

        Assert.NotNull(props.ExpiresUtc);
        Assert.False(props.IsPersistent);
        Assert.False(props.AllowRefresh);

        // Should be approximately 60 minutes from now
        var expectedMax = DateTimeOffset.UtcNow.AddMinutes(61);
        var expectedMin = DateTimeOffset.UtcNow.AddMinutes(59);
        Assert.True(props.ExpiresUtc.Value >= expectedMin,
            $"Expected ExpiresUtc >= {expectedMin:O}, got {props.ExpiresUtc:O}");
        Assert.True(props.ExpiresUtc.Value <= expectedMax,
            $"Expected ExpiresUtc <= {expectedMax:O}, got {props.ExpiresUtc:O}");
    }

    private static SealForgeDbContext CreateEmptyDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new SealForgeDbContext(options);
    }

    private static SealForgeDbContext CreateSeededDbContext()
    {
        var db = CreateEmptyDbContext();

        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(localRealm);
        db.SaveChanges();

        var user = new User("Admin User", isAdmin: true);
        db.Users.Add(user);
        db.SaveChanges();

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var passwordHash = hasher.HashPassword(user, "admin-password");
        var identity = new UserIdentity("admin", localRealm, passwordHash: passwordHash);
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();

        var mfaState = new MfaState(user.Id);
        var protector = new TestSecretProtector();
        var plaintextSecret = "JBSWY3DPEHPK3PXP";
        mfaState.SetProtectedTotpData(protector.Protect(plaintextSecret));
        mfaState.MarkEnrolled();
        db.MfaStates.Add(mfaState);
        db.SaveChanges();

        return db;
    }

    private static string ComputeTotpCode()
    {
        var secretBytes = Base32Encoding.ToBytes("JBSWY3DPEHPK3PXP");
        var totp = new Totp(secretBytes, step: 30, mode: OtpHashMode.Sha1, totpSize: 6);
        return totp.ComputeTotp();
    }
}

// ══════════════════════════════════════════════════════════════
// 11. Security Stamp — domain behavior
// ══════════════════════════════════════════════════════════════

public class SecurityStampDomainTests
{
    [Fact]
    public void NewUser_HasNonEmptySecurityStamp()
    {
        var user = new User("Test");
        Assert.NotNull(user.SecurityStamp);
        Assert.NotEmpty(user.SecurityStamp);
    }

    [Fact]
    public void RotateSecurityStamp_ChangesStamp()
    {
        var user = new User("Test");
        var originalStamp = user.SecurityStamp;

        user.RotateSecurityStamp();

        Assert.NotNull(user.SecurityStamp);
        Assert.NotEmpty(user.SecurityStamp);
        Assert.NotEqual(originalStamp, user.SecurityStamp);
    }

    [Fact]
    public void RotateSecurityStamp_TwoCalls_DifferentValues()
    {
        var user = new User("Test");
        user.RotateSecurityStamp();
        var first = user.SecurityStamp;

        user.RotateSecurityStamp();
        var second = user.SecurityStamp;

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void SecurityStamp_IsBase64Encoded256Bits()
    {
        var user = new User("Test");
        // 32 bytes in base64 produces 44 chars plus padding
        Assert.True(user.SecurityStamp.Length >= 40,
            $"Expected at least 40 chars, got {user.SecurityStamp.Length}");
        // Should be valid base64
        Assert.Matches("^[A-Za-z0-9+/=]+$", user.SecurityStamp);
    }

    [Fact]
    public void TwoNewUsers_HaveDifferentStamps()
    {
        var user1 = new User("User1");
        var user2 = new User("User2");

        Assert.NotEqual(user1.SecurityStamp, user2.SecurityStamp);
    }
}

// ══════════════════════════════════════════════════════════════
// 12. Security Stamp — login claims include stamp
// ══════════════════════════════════════════════════════════════

public class SecurityStampClaimTests
{
    [Fact]
    public async Task LoginWithPassword_StampClaimMatchesUserStamp()
    {
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        // Load the user to get the expected stamp
        var user = await db.Users.FirstAsync(u => u.DisplayName == "Admin User");

        var totpCode = ComputeTotpCode();
        var result = await service.LoginWithPasswordAsync("admin", "admin-password", totpCode);

        Assert.True(result.Success);
        var stampClaim = result.Principal!.FindFirst(AuthConstants.SecurityStampClaim)?.Value;
        Assert.Equal(user.SecurityStamp, stampClaim);
    }

    [Fact]
    public async Task LoginWithRecoveryCode_IncludesSecurityStampClaim()
    {
        var db = CreateSeededDbContextWithRecoveryCodes();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var result = await service.LoginWithRecoveryCodeAsync("admin", "admin-password", "test-recovery-code");

        Assert.True(result.Success);
        Assert.NotNull(result.Principal);

        var stampClaim = result.Principal.FindFirst(AuthConstants.SecurityStampClaim)?.Value;
        Assert.NotNull(stampClaim);
        Assert.NotEmpty(stampClaim);
    }

    private static SealForgeDbContext CreateSeededDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        var db = new SealForgeDbContext(options);

        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(localRealm);
        db.SaveChanges();

        var user = new User("Admin User", isAdmin: true);
        db.Users.Add(user);
        db.SaveChanges();

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var passwordHash = hasher.HashPassword(user, "admin-password");
        var identity = new UserIdentity("admin", localRealm, passwordHash: passwordHash);
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();

        var mfaState = new MfaState(user.Id);
        var protector = new TestSecretProtector();
        var plaintextSecret = "JBSWY3DPEHPK3PXP";
        mfaState.SetProtectedTotpData(protector.Protect(plaintextSecret));
        mfaState.MarkEnrolled();
        db.MfaStates.Add(mfaState);
        db.SaveChanges();

        return db;
    }

    private static SealForgeDbContext CreateSeededDbContextWithRecoveryCodes()
    {
        var db = CreateSeededDbContext();
        var user = db.Users.First(u => u.DisplayName == "Admin User");

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var codeHash = hasher.HashPassword(user, "test-recovery-code");
        var recoveryCode = new RecoveryCode(user.Id, codeHash);
        db.RecoveryCodes.Add(recoveryCode);
        db.SaveChanges();

        return db;
    }

    private static string ComputeTotpCode()
    {
        var secretBytes = Base32Encoding.ToBytes("JBSWY3DPEHPK3PXP");
        var totp = new Totp(secretBytes, step: 30, mode: OtpHashMode.Sha1, totpSize: 6);
        return totp.ComputeTotp();
    }
}

// ══════════════════════════════════════════════════════════════
// 13. Security Stamp Validator — testable session verification
// ══════════════════════════════════════════════════════════════

public class SecurityStampValidatorTests
{
    [Fact]
    public async Task Validate_ValidPrincipal_ReturnsValid()
    {
        var db = CreateDbWithUser();
        var user = db.Users.First();
        var principal = CreatePrincipal(user.Id, user.SecurityStamp);

        var validator = new SealForge.Web.Auth.SecurityStampValidator(db);
        var result = await validator.ValidateAsync(principal);

        Assert.True(result.IsValid);
        Assert.True(result.UserExists);
        Assert.True(result.UserEnabled);
    }

    [Fact]
    public async Task Validate_StampMismatch_ReturnsInvalid()
    {
        var db = CreateDbWithUser();
        var user = db.Users.First();
        var principal = CreatePrincipal(user.Id, "different-stamp-value");

        var validator = new SealForge.Web.Auth.SecurityStampValidator(db);
        var result = await validator.ValidateAsync(principal);

        Assert.False(result.IsValid);
        Assert.True(result.UserExists);
        Assert.True(result.UserEnabled);
    }

    [Fact]
    public async Task Validate_DisabledUser_ReturnsInvalid()
    {
        var db = CreateDbWithUser();
        var user = db.Users.First();
        // Disable the user via reflection (no public method exists)
        var enabledProp = typeof(User).GetProperty("Enabled")!;
        enabledProp.SetValue(user, false);
        db.SaveChanges();

        var principal = CreatePrincipal(user.Id, user.SecurityStamp);

        var validator = new SealForge.Web.Auth.SecurityStampValidator(db);
        var result = await validator.ValidateAsync(principal);

        Assert.False(result.IsValid);
        Assert.True(result.UserExists);
        Assert.False(result.UserEnabled);
    }

    [Fact]
    public async Task Validate_NonExistentUser_ReturnsInvalid()
    {
        var db = CreateDbWithUser();
        var principal = CreatePrincipal(Guid.NewGuid(), "any-stamp");

        var validator = new SealForge.Web.Auth.SecurityStampValidator(db);
        var result = await validator.ValidateAsync(principal);

        Assert.False(result.IsValid);
        Assert.False(result.UserExists);
        Assert.False(result.UserEnabled);
    }

    [Fact]
    public async Task Validate_MissingAdminUserIdClaim_ReturnsInvalid()
    {
        var db = CreateDbWithUser();
        var identity = new ClaimsIdentity(new List<Claim>
        {
            new(ClaimTypes.Name, "test"),
            new(AuthConstants.SecurityStampClaim, "some-stamp"),
        }, "test");
        var principal = new ClaimsPrincipal(identity);

        var validator = new SealForge.Web.Auth.SecurityStampValidator(db);
        var result = await validator.ValidateAsync(principal);

        Assert.False(result.IsValid);
        Assert.False(result.UserExists);
    }

    [Fact]
    public async Task Validate_MissingSecurityStampClaim_ReturnsInvalid()
    {
        var db = CreateDbWithUser();
        var user = db.Users.First();
        var principal = CreatePrincipal(user.Id, claimStamp: null);

        var validator = new SealForge.Web.Auth.SecurityStampValidator(db);
        var result = await validator.ValidateAsync(principal);

        Assert.False(result.IsValid);
        Assert.True(result.UserExists);
    }

    [Fact]
    public async Task Validate_StampRotated_ReturnsInvalid()
    {
        var db = CreateDbWithUser();
        var user = db.Users.First();
        var originalStamp = user.SecurityStamp;

        // Rotate the stamp (simulating MFA reset or admin action)
        user.RotateSecurityStamp();
        db.SaveChanges();

        // Principal was created with the old stamp
        var principal = CreatePrincipal(user.Id, originalStamp);

        var validator = new SealForge.Web.Auth.SecurityStampValidator(db);
        var result = await validator.ValidateAsync(principal);

        Assert.False(result.IsValid);
        Assert.True(result.UserExists);
        Assert.True(result.UserEnabled);
    }

    private static SealForgeDbContext CreateDbWithUser()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        var db = new SealForgeDbContext(options);

        var user = new User("Test User");
        db.Users.Add(user);
        db.SaveChanges();

        return db;
    }

    private static ClaimsPrincipal CreatePrincipal(Guid userId, string? claimStamp = "dummy-stamp")
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, userId.ToString()),
            new(AuthConstants.AdminUserIdClaim, userId.ToString()),
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
        };
        if (claimStamp != null)
        {
            claims.Add(new(AuthConstants.SecurityStampClaim, claimStamp));
        }
        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        return new ClaimsPrincipal(identity);
    }
}

/// <summary>
/// Test secret protector that reverses strings (deterministic, for testing only).
/// </summary>
public class TestSecretProtector : ISecretProtector
{
    public string Protect(string plaintext)
    {
        if (string.IsNullOrEmpty(plaintext)) return plaintext;
        var chars = plaintext.ToCharArray();
        Array.Reverse(chars);
        return new string(chars);
    }

    public string Unprotect(string protectedValue)
    {
        if (string.IsNullOrEmpty(protectedValue)) return protectedValue;
        var chars = protectedValue.ToCharArray();
        Array.Reverse(chars);
        return new string(chars);
    }
}

/// <summary>Stub: unauthenticated (anonymous) user.</summary>
internal class AnonymousAuthStateProvider : AuthenticationStateProvider
{
    public override Task<AuthenticationState> GetAuthenticationStateAsync()
    {
        var identity = new ClaimsIdentity();
        return Task.FromResult(new AuthenticationState(new ClaimsPrincipal(identity)));
    }
}

/// <summary>Stub: API key authenticated user (no admin/MFA claims).</summary>
internal class ApiKeyAuthStateProvider : AuthenticationStateProvider
{
    public override Task<AuthenticationState> GetAuthenticationStateAsync()
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "api-client-1"),
            new(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString()),
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodApiKey),
        };
        var identity = new ClaimsIdentity(claims, "ApiKey");
        return Task.FromResult(new AuthenticationState(new ClaimsPrincipal(identity)));
    }
}

/// <summary>Stub: interactive user WITHOUT MFA claim, non-admin.</summary>
internal class InteractiveNoMfaAuthStateProvider : AuthenticationStateProvider
{
    public override Task<AuthenticationState> GetAuthenticationStateAsync()
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "interactive-user"),
            new(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString()),
            new(AuthConstants.AdminUserIdClaim, Guid.NewGuid().ToString()),
            new(AuthConstants.DisplayNameClaim, "Interactive User"),
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new(ClaimTypes.Role, "InteractiveUser"),
        };
        var identity = new ClaimsIdentity(claims, "InteractiveCookie");
        return Task.FromResult(new AuthenticationState(new ClaimsPrincipal(identity)));
    }
}

/// <summary>Stub: interactive user WITH MFA claim, non-admin.</summary>
internal class InteractiveMfaAuthStateProvider : AuthenticationStateProvider
{
    public override Task<AuthenticationState> GetAuthenticationStateAsync()
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "mfa-user"),
            new(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString()),
            new(AuthConstants.AdminUserIdClaim, Guid.NewGuid().ToString()),
            new(AuthConstants.DisplayNameClaim, "MFA User"),
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue),
            new(ClaimTypes.Role, "InteractiveUser"),
        };
        var identity = new ClaimsIdentity(claims, "InteractiveCookie");
        return Task.FromResult(new AuthenticationState(new ClaimsPrincipal(identity)));
    }
}

/// <summary>Stub: interactive admin WITH MFA claim and admin role.</summary>
internal class InteractiveAdminMfaAuthStateProvider : AuthenticationStateProvider
{
    public override Task<AuthenticationState> GetAuthenticationStateAsync()
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "admin-user"),
            new(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString()),
            new(AuthConstants.AdminUserIdClaim, Guid.NewGuid().ToString()),
            new(AuthConstants.DisplayNameClaim, "Admin User"),
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue),
            new(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue),
            new(ClaimTypes.Role, "InteractiveUser"),
        };
        var identity = new ClaimsIdentity(claims, "InteractiveCookie");
        return Task.FromResult(new AuthenticationState(new ClaimsPrincipal(identity)));
    }
}

/// <summary>Stub: interactive MFA user with minimal claims (no DisplayName).</summary>
internal class InteractiveMfaMinimalAuthStateProvider : AuthenticationStateProvider
{
    public override Task<AuthenticationState> GetAuthenticationStateAsync()
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, "minimal-user"),
            new(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString()),
            new(AuthConstants.AdminUserIdClaim, Guid.NewGuid().ToString()),
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue),
            new(ClaimTypes.Role, "InteractiveUser"),
        };
        var identity = new ClaimsIdentity(claims, "InteractiveCookie");
        return Task.FromResult(new AuthenticationState(new ClaimsPrincipal(identity)));
    }
}

// ══════════════════════════════════════════════════════════════
// Test helpers — implement Application interfaces
// ══════════════════════════════════════════════════════════════

/// <summary>Test implementation of API key hasher using HMACSHA256.</summary>
public class TestApiKeyHasher : IApiKeyHasher
{
    private static readonly byte[] Salt = Encoding.UTF8.GetBytes("SealForge-Test-Salt-V1");

    public string Hash(string apiKey)
    {
        using var hmac = new HMACSHA256(Salt);
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(apiKey));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public bool Validate(string apiKey, string hash)
    {
        var computed = Hash(apiKey);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(computed),
            Encoding.UTF8.GetBytes(hash));
    }
}

/// <summary>
/// Test implementation of API key credential service using RandomNumberGenerator
/// for cryptographically secure key material.
/// </summary>
public class TestApiKeyCredentialService : IApiKeyCredentialService
{
    private readonly IApiKeyHasher _hasher;

    public TestApiKeyCredentialService(IApiKeyHasher hasher)
    {
        _hasher = hasher;
    }

    public ApiKeyCredentialResult CreateKey(string name, string? scopes = null)
    {
        var plaintext = GenerateApiKey();
        var prefix = plaintext[..10];
        var hash = _hasher.Hash(plaintext);
        var client = new ApiClient(name, prefix, hash, scopes);
        return new ApiKeyCredentialResult(plaintext, prefix, hash, client);
    }

    public ApiKeyCredentialResult RotateKey(ApiClient client)
    {
        var plaintext = GenerateApiKey();
        var prefix = plaintext[..10];
        var hash = _hasher.Hash(plaintext);
        client.RotateKey(prefix, hash);
        return new ApiKeyCredentialResult(plaintext, prefix, hash, client);
    }

    private static string GenerateApiKey()
    {
        var bytes = new byte[20];
        RandomNumberGenerator.Fill(bytes);
        return "sf_" + Convert.ToHexString(bytes).ToLowerInvariant();
    }
}

/// <summary>
/// Test implementation of API client access policy that always denies admin endpoints
/// and validates scope/IP/expiry/disabled for non-admin access.
/// </summary>
public class TestApiClientAccessPolicy : IApiClientAccessPolicy
{
    public AccessValidationResult ValidateAccess(ApiClient client, string requiredScope, string remoteIp, bool isAdminEndpoint = false)
    {
        // API clients can NEVER access admin endpoints — this is a hard rule regardless of scopes.
        if (isAdminEndpoint)
            return AccessValidationResult.Denied("Clients cannot access admin endpoints");

        if (!client.Enabled)
            return AccessValidationResult.Denied("Client is disabled");

        if (client.IsExpired())
            return AccessValidationResult.Denied("Client has expired");

        if (!client.IsIpAllowed(remoteIp))
            return AccessValidationResult.Denied("IP address not in allowlist");

        if (!string.IsNullOrEmpty(requiredScope) && !client.HasScope(requiredScope))
            return AccessValidationResult.ScopeDenied(requiredScope);

        return AccessValidationResult.Allowed();
    }
}

/// <summary>Test implementation of MFA policy.</summary>
public class TestInteractiveMfaPolicy : IInteractiveMfaPolicy
{
    public MfaPolicyResult CanProceed(MfaState mfaState)
    {
        if (mfaState.ResetRequired)
            return MfaPolicyResult.DeniedResult("MFA reset required — user must re-enroll");

        if (mfaState.RecoveryCodeReenrollRequired)
            return MfaPolicyResult.DeniedResult("Recovery code used — MFA re-enrollment required");

        if (!mfaState.Enrolled)
            return MfaPolicyResult.DeniedResult("MFA not enrolled — enrollment required before proceeding");

        return MfaPolicyResult.AllowedResult();
    }
}

/// <summary>
/// Test implementation of LDAP login policy.
/// Rejects null user/identity, disabled accounts, local identities,
/// and missing DistinguishedName evidence.
/// </summary>
public class TestLdapLoginPolicy : ILdapLoginPolicy
{
    public LdapLoginResult CanLogin(User? user, UserIdentity? identity)
    {
        if (user == null || identity == null)
            return LdapLoginResult.DeniedResult("User not found");

        if (!user.Enabled)
            return LdapLoginResult.DeniedResult("User account is disabled");

        if (!identity.Enabled)
            return LdapLoginResult.DeniedResult("Identity is disabled");

        // LDAP login requires LDAP identity evidence — a non-empty DistinguishedName.
        // Local identities (those with a PasswordHash) must be rejected.
        if (identity.PasswordHash != null)
            return LdapLoginResult.DeniedResult("Local identity cannot be used for LDAP login");

        if (string.IsNullOrWhiteSpace(identity.DistinguishedName))
            return LdapLoginResult.DeniedResult("LDAP identity requires a DistinguishedName");

        return LdapLoginResult.AllowedResult();
    }
}

/// <summary>Test implementation of in-memory rate limiter.</summary>
public class TestInMemoryApiClientRateLimiter : IApiClientRateLimiter
{
    private readonly ConcurrentDictionary<Guid, List<DateTimeOffset>> _requestLog = new();
    private readonly int _maxRequests;
    private readonly int _windowSeconds;

    public TestInMemoryApiClientRateLimiter(int maxRequests, int windowSeconds)
    {
        _maxRequests = maxRequests;
        _windowSeconds = windowSeconds;
    }

    public ValueTask<ApiClientRateLimitDecision> AcquireAsync(
        Guid clientId,
        int maxRequests,
        TimeSpan window,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(IsAllowed(clientId)
            ? ApiClientRateLimitDecision.Allowed
            : new ApiClientRateLimitDecision(
                false,
                TimeSpan.FromSeconds(Math.Max(1, _windowSeconds))));

    public bool IsAllowed(Guid clientId)
    {
        var now = DateTimeOffset.UtcNow;
        var timestamps = _requestLog.GetOrAdd(clientId, _ => new List<DateTimeOffset>());

        lock (timestamps)
        {
            timestamps.RemoveAll(t => (now - t).TotalSeconds > _windowSeconds);

            if (timestamps.Count >= _maxRequests)
                return false;

            timestamps.Add(now);
            return true;
        }
    }

    public void Reset(Guid clientId)
    {
        _requestLog.TryRemove(clientId, out _);
    }
}

// ══════════════════════════════════════════════════════════════
// 14. Admin Password Reset / Activation Code Flow
// ══════════════════════════════════════════════════════════════

public class AdminPasswordResetServiceTests
{
    [Fact]
    public void PasswordResetCode_NewCode_NotUsedNotExpired()
    {
        var userId = Guid.NewGuid();
        var adminId = Guid.NewGuid();
        var code = new PasswordResetCode(userId, "hash", adminId, TimeSpan.FromMinutes(30));

        Assert.False(code.IsUsed);
        Assert.False(code.IsExpired);
        Assert.Equal(userId, code.UserId);
        Assert.Equal(adminId, code.CreatedByAdminUserId);
        Assert.Null(code.UsedAt);
        Assert.True(code.ExpiresAt > code.CreatedAt);
    }

    [Fact]
    public void PasswordResetCode_MarkUsed_SetsUsedAt()
    {
        var code = new PasswordResetCode(Guid.NewGuid(), "hash", Guid.NewGuid(), TimeSpan.FromMinutes(30));
        Assert.Null(code.UsedAt);

        code.MarkUsed();

        Assert.NotNull(code.UsedAt);
        Assert.True(code.IsUsed);
    }

    [Fact]
    public void PasswordResetCode_ExpiredCode_IsExpiredIsTrue()
    {
        // Create with negative lifetime so it's already expired
        var code = new PasswordResetCode(Guid.NewGuid(), "hash", Guid.NewGuid(), TimeSpan.FromMinutes(30));

        // Manually set ExpiresAt in the past via reflection to simulate expiration
        var expiresProp = typeof(PasswordResetCode).GetProperty("ExpiresAt")!;
        expiresProp.SetValue(code, DateTimeOffset.UtcNow.AddMinutes(-1));

        Assert.True(code.IsExpired);
    }

    [Fact]
    public void PasswordResetCode_Purpose_IsOptional()
    {
        var codeWithPurpose = new PasswordResetCode(Guid.NewGuid(), "hash", Guid.NewGuid(), TimeSpan.FromMinutes(30), "initial-activation");
        Assert.Equal("initial-activation", codeWithPurpose.Purpose);

        var codeWithoutPurpose = new PasswordResetCode(Guid.NewGuid(), "hash", Guid.NewGuid(), TimeSpan.FromMinutes(30));
        Assert.Null(codeWithoutPurpose.Purpose);
    }

    [Fact]
    public void PasswordResetCode_ZeroLifetime_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PasswordResetCode(Guid.NewGuid(), "hash", Guid.NewGuid(), TimeSpan.Zero));
    }

    [Fact]
    public void PasswordResetCode_NegativeLifetime_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new PasswordResetCode(Guid.NewGuid(), "hash", Guid.NewGuid(), TimeSpan.FromMinutes(-5)));
    }

    [Fact]
    public async Task GenerateResetCode_StoresOnlyHash_NotPlaintext()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var result = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        Assert.NotNull(result.PlaintextCode);
        Assert.NotEmpty(result.PlaintextCode);

        // Verify the stored code entity does NOT contain the plaintext
        var storedCode = await db.PasswordResetCodes.FindAsync(result.Code.Id);
        Assert.NotNull(storedCode);
        Assert.DoesNotContain(result.PlaintextCode, storedCode.CodeHash, StringComparison.Ordinal);
        Assert.Equal(targetUserId, storedCode.UserId);
        Assert.Equal(adminId, storedCode.CreatedByAdminUserId);
        Assert.Null(storedCode.UsedAt);
    }

    [Fact]
    public async Task GenerateResetCode_CodeIsHighEntropy()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var result = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        // 32 random bytes = 64 hex chars
        Assert.Equal(64, result.PlaintextCode.Length);
        Assert.Matches("^[0-9a-f]{64}$", result.PlaintextCode);
    }

    [Fact]
    public async Task ConsumeResetCode_ValidCode_SetsNewPasswordAndRotatesStamp()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var generateResult = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");
        var originalStamp = (await db.Users.FindAsync(targetUserId))!.SecurityStamp;

        var consumeResult = await service.ConsumeResetCodeAsync(generateResult.PlaintextCode, "NewSecurePassword123!");

        Assert.True(consumeResult.Success);
        Assert.Null(consumeResult.FailureReason);

        // Verify the code is now used
        var storedCode = await db.PasswordResetCodes.FindAsync(generateResult.Code.Id);
        Assert.NotNull(storedCode);
        Assert.True(storedCode.IsUsed);

        // Verify security stamp was rotated
        var updatedUser = await db.Users.FindAsync(targetUserId);
        Assert.NotNull(updatedUser);
        Assert.NotEqual(originalStamp, updatedUser.SecurityStamp);

        // Verify the new password works (verify hash)
        var identity = await db.UserIdentities
            .FirstOrDefaultAsync(ui => ui.UserId == targetUserId);
        Assert.NotNull(identity);
        Assert.NotNull(identity.PasswordHash);
    }

    [Fact]
    public async Task ConsumeResetCode_ExpiredCode_Fails()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var generateResult = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        // Manually expire the code
        var storedCode = await db.PasswordResetCodes.FindAsync(generateResult.Code.Id);
        var expiresProp = typeof(PasswordResetCode).GetProperty("ExpiresAt")!;
        expiresProp.SetValue(storedCode!, DateTimeOffset.UtcNow.AddMinutes(-30));
        await db.SaveChangesAsync();

        var consumeResult = await service.ConsumeResetCodeAsync(generateResult.PlaintextCode, "NewSecurePassword123!");

        Assert.False(consumeResult.Success);
        Assert.NotNull(consumeResult.FailureReason);
    }

    [Fact]
    public async Task ConsumeResetCode_AlreadyUsedCode_Fails()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var generateResult = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        // First use succeeds
        var firstUse = await service.ConsumeResetCodeAsync(generateResult.PlaintextCode, "NewSecurePassword123!");
        Assert.True(firstUse.Success);

        // Second use should fail
        var secondUse = await service.ConsumeResetCodeAsync(generateResult.PlaintextCode, "AnotherPassword123!");
        Assert.False(secondUse.Success);
        Assert.NotNull(secondUse.FailureReason);
    }

    [Fact]
    public async Task ConsumeResetCode_WrongCode_Fails()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        var consumeResult = await service.ConsumeResetCodeAsync("wrong-code-that-does-not-match-anything", "NewSecurePassword123!");

        Assert.False(consumeResult.Success);
        Assert.NotNull(consumeResult.FailureReason);
    }

    [Fact]
    public async Task ConsumeResetCode_PasswordTooShort_Fails()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var generateResult = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        var consumeResult = await service.ConsumeResetCodeAsync(generateResult.PlaintextCode, "Short1");

        Assert.False(consumeResult.Success);
        Assert.Contains("12", consumeResult.FailureReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task GenerateResetCode_TargetUserNoLocalIdentity_Throws()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;

        // Create a user with no local identity
        var ldapOnlyUser = new User("LDAP Only");
        db.Users.Add(ldapOnlyUser);
        await db.SaveChangesAsync();

        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.GenerateResetCodeAsync(ldapOnlyUser.Id, "198.51.100.10"));

        Assert.Contains("no local identity", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GenerateResetCode_ValidCode_DifferentCodesAreUnique()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var result1 = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");
        var result2 = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        Assert.NotEqual(result1.PlaintextCode, result2.PlaintextCode);
    }

    [Fact]
    public async Task ConsumeResetCode_AuditEventCreated()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var auditEvents = new RecordingAuditService();
        var service = CreateResetService(db, auditEvents, adminId);

        var generateResult = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");
        await service.ConsumeResetCodeAsync(generateResult.PlaintextCode, "NewSecurePassword123!");

        Assert.Contains(auditEvents.AuditRecords, record =>
            record.Category == "PasswordReset" &&
            record.EventType == AuditEventTypes.PasswordResetCodeConsumed &&
            record.ActorUserId == targetUserId);
    }

    [Fact]
    public async Task GenerateResetCode_CreatesAuditEvent()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var auditService = new RecordingAuditService();
        var service = CreateResetService(db, auditService, adminId);

        await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        Assert.Contains(auditService.AuditRecords, r =>
            r.EventType == AuditEventTypes.PasswordResetCodeGenerated &&
            r.Outcome == AuditOutcomes.Success &&
            r.ActorUserId == adminId);
        Assert.Contains(auditService.AuditRecords, r =>
            r.Metadata != null &&
            r.Metadata.TryGetValue("TargetUserId", out var tid) &&
            tid is Guid guid && guid == targetUserId);
    }

    // ══════════════════════════════════════════════════════════════
    // SEALFORGE: Regression — password reset preserves MFA and recovery codes
    // ══════════════════════════════════════════════════════════════

    [Fact]
    public async Task PasswordReset_DoesNotModifyMfaState()
    {
        // Decision ANA-002: password reset does NOT trigger MFA re-enroll.
        // Reset code is delivered via admin (independent channel from MFA secret),
        // so there is no reason to distrust the MFA enrollment.
        var db = CreateSeededDbContextForResetWithMfa();
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        // Capture MFA state before reset
        var preMfaState = await db.MfaStates.FirstAsync(s => s.UserId == targetUserId);
        Assert.True(preMfaState.Enrolled);
        Assert.False(preMfaState.ResetRequired);
        Assert.False(preMfaState.RecoveryCodeReenrollRequired);

        var generateResult = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");
        var consumeResult = await service.ConsumeResetCodeAsync(generateResult.PlaintextCode, "NewPassword123!");
        Assert.True(consumeResult.Success);

        // Re-fetch MFA state to verify NO fields were touched
        var postMfaState = await db.MfaStates
            .AsNoTracking()
            .FirstAsync(s => s.UserId == targetUserId);
        Assert.True(postMfaState.Enrolled);
        Assert.False(postMfaState.ResetRequired);
        Assert.False(postMfaState.RecoveryCodeReenrollRequired);
    }

    [Fact]
    public async Task PasswordReset_PreservesUnusedRecoveryCodes()
    {
        // Decision ANA-002: password reset does NOT invalidate recovery codes.
        // Recovery code re-enroll is only forced when the recovery code itself
        // is consumed, admin explicitly resets MFA, or AdminRecoveryCommand runs.
        var db = CreateSeededDbContextForResetWithRecoveryCodes();
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var preCodes = await db.RecoveryCodes
            .Where(rc => rc.UserId == targetUserId)
            .ToListAsync();
        Assert.Equal(2, preCodes.Count);
        Assert.All(preCodes, rc => Assert.Null(rc.UsedAt));

        var generateResult = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");
        var consumeResult = await service.ConsumeResetCodeAsync(generateResult.PlaintextCode, "NewPassword123!");
        Assert.True(consumeResult.Success);

        // Re-fetch recovery codes — must still exist and remain unused
        var postCodes = await db.RecoveryCodes
            .AsNoTracking()
            .Where(rc => rc.UserId == targetUserId)
            .ToListAsync();
        Assert.Equal(2, postCodes.Count);
        Assert.All(postCodes, rc => Assert.Null(rc.UsedAt));
    }

    [Fact]
    public async Task PasswordReset_OldPasswordFailsNewPasswordSucceeds()
    {
        // Verify that after consuming a reset code, the old password hash is
        // rejected and the new password hash is accepted.
        var db = CreateSeededDbContextForReset();
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        const string oldPassword = "OldPassword12!";
        const string newPassword = "NewPassword123!";

        // First, set a known old password on the target user
        var user = await db.Users.FindAsync(targetUserId);
        var identity = await db.UserIdentities
            .FirstAsync(ui => ui.UserId == targetUserId);
        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        identity.ChangePasswordHash(hasher.HashPassword(user!, oldPassword));
        await db.SaveChangesAsync();

        var originalStamp = user!.SecurityStamp;

        // Generate and consume reset code with NEW password
        var generateResult = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");
        var consumeResult = await service.ConsumeResetCodeAsync(generateResult.PlaintextCode, newPassword);
        Assert.True(consumeResult.Success);

        // Re-fetch
        user = await db.Users.FindAsync(targetUserId);
        identity = await db.UserIdentities
            .FirstAsync(ui => ui.UserId == targetUserId);

        // Security stamp must have rotated
        Assert.NotEqual(originalStamp, user!.SecurityStamp);

        // Old password must be rejected
        var oldResult = hasher.VerifyHashedPassword(user, identity.PasswordHash!, oldPassword);
        Assert.Equal(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed, oldResult);

        // New password must be accepted
        var newResult = hasher.VerifyHashedPassword(user, identity.PasswordHash!, newPassword);
        Assert.NotEqual(Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed, newResult);
    }

    [Fact]
    public async Task GenerateResetCode_StaleMfaIsDeniedAndAudited()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var audit = new RecordingAuditService();
        var service = CreateResetService(
            db,
            audit,
            adminId,
            authorization: new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = false,
                AdminUserId = adminId.ToString()
            });

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.GenerateResetCodeAsync(targetUserId, "198.51.100.10"));

        Assert.Contains("MFA", exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(await db.PasswordResetCodes.ToListAsync());
        Assert.Contains(audit.AuditRecords, record =>
            record.EventType == AuditEventTypes.PasswordResetCodeGeneratedDenied &&
            record.Outcome == AuditOutcomes.Denied);
    }

    [Fact]
    public async Task GenerateResetCode_RateLimitBlocksFurtherCodes()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var limiter = new InMemoryPasswordResetRateLimiter(
            generateMaxRequests: 2,
            windowSeconds: 900,
            blockDurationSeconds: 900);
        var service = CreateResetService(db, new RecordingAuditService(), adminId, limiter);

        await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");
        await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.GenerateResetCodeAsync(targetUserId, "198.51.100.10"));

        Assert.Contains("Too many", exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, await db.PasswordResetCodes.CountAsync());
    }

    [Fact]
    public async Task GenerateResetCode_PersistenceFailureCreatesNoCode()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var limiter = new InMemoryPasswordResetRateLimiter(
            generateMaxRequests: 1,
            windowSeconds: 900,
            blockDurationSeconds: 900);
        var service = CreateResetService(
            db,
            new RecordingAuditService(),
            adminId,
            limiter,
            new ThrowingRateLimitBlockPersistence());

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.GenerateResetCodeAsync(targetUserId, "198.51.100.10"));

        Assert.Empty(await db.PasswordResetCodes.ToListAsync());
    }

    [Fact]
    public async Task GenerateResetCode_InvalidatesPreviousCodes()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var first = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");
        var second = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        var firstStored = await db.PasswordResetCodes.SingleAsync(code => code.Id == first.Code.Id);
        var secondStored = await db.PasswordResetCodes.SingleAsync(code => code.Id == second.Code.Id);
        Assert.True(firstStored.IsUsed);
        Assert.False(secondStored.IsUsed);
        Assert.False((await service.ConsumeResetCodeAsync(
            first.PlaintextCode, "NewSecurePassword123!", "198.51.100.20")).Success);
    }

    [Fact]
    public async Task GenerateResetCode_StoresLookupHashAndConsumesOnce()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var generated = await service.GenerateResetCodeAsync(targetUserId, "198.51.100.10");

        Assert.Equal(
            PasswordResetCode.ComputeLookupHash(generated.PlaintextCode),
            generated.Code.CodeLookupHash);
        Assert.True((await service.ConsumeResetCodeAsync(
            generated.PlaintextCode, "NewSecurePassword123!", "198.51.100.20")).Success);
        Assert.False((await service.ConsumeResetCodeAsync(
            generated.PlaintextCode, "AnotherSecurePassword123!", "198.51.100.20")).Success);
    }

    [Fact]
    public async Task ConsumeResetCode_LegacyRowWithoutLookupStillWorks()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var target = db.Users.First(u => !u.IsAdmin);
        var hasher = new PasswordHasher<User>();
        const string plaintext = "legacy-reset-code-0123456789";
        var legacy = new PasswordResetCode(
            target.Id,
            hasher.HashPassword(target, plaintext),
            adminId,
            TimeSpan.FromMinutes(30),
            purpose: "legacy");
        db.PasswordResetCodes.Add(legacy);
        await db.SaveChangesAsync();
        var service = CreateResetService(db, new RecordingAuditService(), adminId);

        var result = await service.ConsumeResetCodeAsync(
            plaintext, "NewSecurePassword123!", "198.51.100.20");

        Assert.True(result.Success);
        var stored = await db.PasswordResetCodes.SingleAsync(code => code.Id == legacy.Id);
        Assert.Equal(PasswordResetCode.ComputeLookupHash(plaintext), stored.CodeLookupHash);
        Assert.True(stored.IsUsed);
    }

    [Fact]
    public async Task ConsumeResetCode_FailureIsAuditedAndRateLimited()
    {
        var db = CreateSeededDbContextForReset();
        var adminId = db.Users.First(u => u.IsAdmin).Id;
        var audit = new RecordingAuditService();
        var limiter = new InMemoryPasswordResetRateLimiter(
            consumeMaxFailures: 1,
            windowSeconds: 900,
            blockDurationSeconds: 900);
        var service = CreateResetService(db, audit, adminId, limiter);

        var first = await service.ConsumeResetCodeAsync(
            "not-a-real-code", "NewSecurePassword123!", "198.51.100.30");
        var second = await service.ConsumeResetCodeAsync(
            "not-a-real-code", "NewSecurePassword123!", "198.51.100.30");

        Assert.False(first.Success);
        Assert.False(second.Success);
        Assert.Contains(audit.AuditRecords, record =>
            record.EventType == AuditEventTypes.PasswordResetCodeConsumeFailed &&
            record.SourceIp == "198.51.100.30");
        Assert.Contains(
            audit.AuditRecords,
            record => record.Metadata is not null &&
                record.Metadata.TryGetValue("Reason", out var reason) &&
                reason?.ToString()?.Contains("rate limit", StringComparison.OrdinalIgnoreCase) == true);
    }

    // ── InMemory DB helpers for reset code tests ──────────────

    private sealed class ThrowingRateLimitBlockPersistence : IRateLimitBlockPersistence
    {
        public Task HydrateAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task PersistNewBlocksAsync(CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("Synthetic persistence failure.");

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task UnlockAsync(
            RateLimitKind kind,
            string key,
            AuditRecord auditRecord,
            CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private static AdminPasswordResetService CreateResetService(
        SealForgeDbContext db,
        IAuditService auditService,
        Guid adminId,
        IPasswordResetRateLimiter? rateLimiter = null,
        IRateLimitBlockPersistence? blockPersistence = null,
        AdminActionAuthorization? authorization = null)
        => new(
            db,
            auditService,
            new StubAdminActionAuthorizationService(authorization ?? new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = true,
                AdminUserId = adminId.ToString()
            }),
            new StubSessionAuthorizationGuard(),
            rateLimiter ?? new InMemoryPasswordResetRateLimiter(),
            blockPersistence ?? new UiRateLimitBlockPersistence(),
            NullLogger<AdminPasswordResetService>.Instance);

    private static SealForgeDbContext CreateSeededDbContextForReset()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        var db = new SealForgeDbContext(options);

        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(localRealm);
        db.SaveChanges();

        var admin = new User("Admin User", isAdmin: true);
        db.Users.Add(admin);
        db.SaveChanges();

        var targetUser = new User("Target User", isAdmin: false);
        db.Users.Add(targetUser);
        db.SaveChanges();

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var passwordHash = hasher.HashPassword(targetUser, "old-password");
        var identity = new UserIdentity("targetuser", localRealm, passwordHash: passwordHash);
        targetUser.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();

        return db;
    }

    private static SealForgeDbContext CreateSeededDbContextForResetWithMfa()
    {
        var db = CreateSeededDbContextForReset();
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;

        var mfaState = new MfaState(targetUserId);
        mfaState.MarkEnrolled();
        db.MfaStates.Add(mfaState);
        db.SaveChanges();

        return db;
    }

    private static SealForgeDbContext CreateSeededDbContextForResetWithRecoveryCodes()
    {
        var db = CreateSeededDbContextForReset();
        var targetUserId = db.Users.First(u => !u.IsAdmin).Id;

        var user = db.Users.Find(targetUserId)!;
        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();

        // Add two unused recovery codes
        var code1 = new RecoveryCode(targetUserId, hasher.HashPassword(user, "recovery-code-1"));
        var code2 = new RecoveryCode(targetUserId, hasher.HashPassword(user, "recovery-code-2"));
        db.RecoveryCodes.Add(code1);
        db.RecoveryCodes.Add(code2);
        db.SaveChanges();

        return db;
    }
}

// ══════════════════════════════════════════════════════════════
// 8. AdminRecoveryCommand — selection behavior and flow
// ══════════════════════════════════════════════════════════════

public class AdminRecoveryCommandTests
{
    [Fact]
    public async Task RecoverAdmin_SingleAdminAutoSelect_Succeeds()
    {
        // Arrange: one enabled admin with local identity
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 1);
        var args = new[] { "recover-admin" };

        // Act
        var exitCode = await AdminRecoveryCommand.RunAsync(args, provider, logger);

        // Assert
        Assert.Equal(0, exitCode);
    }

    [Fact]
    public async Task RecoverAdmin_ExplicitUserByUsername_Succeeds()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 2);
        var targetUsername = "admin1";
        var args = new[] { "recover-admin", "--user", targetUsername };

        var exitCode = await AdminRecoveryCommand.RunAsync(args, provider, logger);

        Assert.Equal(0, exitCode);
    }

    [Fact]
    public async Task RecoverAdmin_MultipleAdminsNoTarget_FailsWithList()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 3);
        var args = new[] { "recover-admin" };

        var exitCode = await AdminRecoveryCommand.RunAsync(args, provider, logger);

        Assert.Equal(1, exitCode);
    }

    [Fact]
    public async Task RecoverAdmin_NoAdmins_Fails()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 0);
        var args = new[] { "recover-admin" };

        var exitCode = await AdminRecoveryCommand.RunAsync(args, provider, logger);

        Assert.Equal(1, exitCode);
    }

    [Fact]
    public async Task RecoverAdmin_UnknownUser_Fails()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 1);
        var args = new[] { "recover-admin", "--user", "nonexistent.user" };

        var exitCode = await AdminRecoveryCommand.RunAsync(args, provider, logger);

        Assert.Equal(1, exitCode);
    }

    [Fact]
    public async Task RecoverAdmin_GeneratesPasswordResetCode()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 1);
        var args = new[] { "recover-admin" };

        await AdminRecoveryCommand.RunAsync(args, provider, logger);

        // Verify a PasswordResetCode was created
        var codes = await db.PasswordResetCodes.ToListAsync();
        Assert.NotEmpty(codes);
        Assert.Single(codes);
        Assert.Equal("admin-recovery", codes[0].Purpose);
        Assert.False(codes[0].IsUsed);
        Assert.False(codes[0].IsExpired);
    }

    [Fact]
    public async Task RecoverAdmin_CreatesAuditEvent()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 1);
        var args = new[] { "recover-admin" };

        await AdminRecoveryCommand.RunAsync(args, provider, logger);

        var auditEvents = await db.AuditEvents
            .Where(a => a.Category == "AdminRecovery")
            .ToListAsync();
        var auditEvent = Assert.Single(auditEvents);
        Assert.Equal(AuditEventTypes.AdminRecoveryInitiated, auditEvent.EventType);
        Assert.Equal(AuditOutcomes.Success, auditEvent.Outcome);
        Assert.Equal(AuditActorTypes.System, auditEvent.ActorType);
    }

    [Fact]
    public async Task RecoverAdmin_DoesNotWritePlaintextCodeToLoggerOrAudit()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 1);
        var args = new[] { "recover-admin" };

        await AdminRecoveryCommand.RunAsync(args, provider, logger);

        var combinedLogs = string.Join("\n", logger.Messages);
        Assert.DoesNotMatch(new Regex(@"\b[0-9a-f]{64}\b", RegexOptions.IgnoreCase), combinedLogs);

        var auditText = string.Join("\n", db.AuditEvents.Select(a => a.SanitizedData));
        Assert.DoesNotMatch(new Regex(@"\b[0-9a-f]{64}\b", RegexOptions.IgnoreCase), auditText);
    }

    [Fact]
    public async Task RecoverAdmin_RotatesSecurityStamp()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 1);
        var admin = await db.Users.FirstAsync(u => u.IsAdmin);
        var originalStamp = admin.SecurityStamp;

        await AdminRecoveryCommand.RunAsync(
            new[] { "recover-admin" }, provider, logger);

        var reloadedAdmin = await db.Users.FindAsync(admin.Id);
        Assert.NotNull(reloadedAdmin);
        Assert.NotEqual(originalStamp, reloadedAdmin!.SecurityStamp);
    }

    [Fact]
    public async Task RecoverAdmin_MarksMfaResetRequired_WhenMfaExists()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 1, withMfa: true);
        var admin = await db.Users.FirstAsync(u => u.IsAdmin);

        // Verify MFA was enrolled before recovery
        var mfaBefore = await db.MfaStates.FirstAsync(m => m.UserId == admin.Id);
        Assert.True(mfaBefore.Enrolled);
        Assert.False(mfaBefore.ResetRequired);

        await AdminRecoveryCommand.RunAsync(
            new[] { "recover-admin" }, provider, logger);

        // Verify MFA is now reset
        var mfaAfter = await db.MfaStates.FirstAsync(m => m.UserId == admin.Id);
        Assert.False(mfaAfter.Enrolled);
        Assert.True(mfaAfter.ResetRequired);
    }

    [Fact]
    public async Task RecoverAdmin_DeletesRecoveryCodes_WhenMfaExists()
    {
        var (db, provider, logger) = CreateRecoveryTestEnvironment(adminCount: 1, withMfa: true);
        var admin = await db.Users.FirstAsync(u => u.IsAdmin);

        // Verify recovery codes exist before
        var codesBefore = await db.RecoveryCodes
            .Where(rc => rc.UserId == admin.Id)
            .ToListAsync();
        Assert.NotEmpty(codesBefore);

        await AdminRecoveryCommand.RunAsync(
            new[] { "recover-admin" }, provider, logger);

        // Verify recovery codes are gone
        var codesAfter = await db.RecoveryCodes
            .Where(rc => rc.UserId == admin.Id && rc.UsedAt == null)
            .ToListAsync();
        Assert.Empty(codesAfter);
    }

    // ── Test helpers ──────────────────────────────────────────

    /// <summary>
    /// Sets up an InMemory DB, ServiceProvider, and logger for
    /// AdminRecoveryCommand testing.
    /// </summary>
    private static (SealForgeDbContext db, IServiceProvider provider,
        CapturingLogger logger) CreateRecoveryTestEnvironment(
        int adminCount,
        bool withMfa = false)
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        var db = new SealForgeDbContext(options);

        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(localRealm);

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();

        for (int i = 0; i < adminCount; i++)
        {
            var admin = new User(
                $"Admin {i}",
                isAdmin: true);
            db.Users.Add(admin);
            db.SaveChanges();

            var passwordHash = hasher.HashPassword(admin, $"password-{i}");
            var identity = new UserIdentity(
                $"admin{i}",
                localRealm,
                passwordHash: passwordHash);
            admin.AddIdentity(identity);
            db.UserIdentities.Add(identity);

            if (withMfa)
            {
                var mfaState = new MfaState(admin.Id);
                mfaState.MarkEnrolled(protectedTotpData: "encrypted-secret-data");
                db.MfaStates.Add(mfaState);

                // Add a few recovery codes
                for (int j = 0; j < 3; j++)
                {
                    var rc = new RecoveryCode(
                        admin.Id,
                        hasher.HashPassword(admin, $"recovery-{i}-{j}"));
                    db.RecoveryCodes.Add(rc);
                }
            }
        }

        db.SaveChanges();

        // Build a minimal service collection
        // Register DbContext as singleton so it survives scope disposal
        // inside AdminRecoveryCommand.RunAsync.
        var services = new ServiceCollection();
        services.AddSingleton(db);
        services.AddScoped<AdminPasswordResetService>();
        services.AddScoped<IAuditService>(_ => new RecordingAuditService());
        services.AddSingleton<IAdminActionAuthorizationService>(
            new StubAdminActionAuthorizationService(new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = true,
                AdminUserId = Guid.NewGuid().ToString()
            }));
        services.AddSingleton<ISessionAuthorizationGuard>(new StubSessionAuthorizationGuard());
        services.AddSingleton<IPasswordResetRateLimiter>(new InMemoryPasswordResetRateLimiter());
        services.AddSingleton<IRateLimitBlockPersistence>(new UiRateLimitBlockPersistence());
        services.AddLogging();

        var serviceProvider = services.BuildServiceProvider();
        var logger = new CapturingLogger();

        return (db, serviceProvider, logger);
    }
}

internal sealed class CapturingLogger : ILogger
{
    public List<string> Messages { get; } = new();

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        Messages.Add(formatter(state, exception));
    }
}

// ══════════════════════════════════════════════════════════════
// 24. Interactive Login Service — password flow tests
// ══════════════════════════════════════════════════════════════

/// <summary>
/// Covers the runtime decision logic of InteractiveLoginService.LoginWithPasswordAsync()
/// that the existing contract tests exercise only partially or indirectly:
/// wrong password rejection, disabled user rejection, admin-without-MFA no-admin-claim,
/// and security stamp propagation.
/// </summary>
public class InteractiveLoginServicePasswordFlowTests
{
    [Fact]
    public async Task LoginWithPasswordAsync_WrongPassword_Fails()
    {
        var db = CreateSeededDbContext();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var validTotp = ComputeTotpCode();
        var result = await service.LoginWithPasswordAsync("admin", "wrong-password", validTotp);

        Assert.False(result.Success);
        Assert.Null(result.Principal);
    }

    [Fact]
    public async Task LoginWithPasswordAsync_DisabledUser_Fails()
    {
        // Arrange a user whose account is disabled.
        var db = CreateSeededDbContext();
        var user = db.Users.First();
        // Set the private backing field via reflection (established pattern in this suite)
        var field = typeof(User).GetField("<Enabled>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic)!;
        field.SetValue(user, false);
        db.SaveChanges();

        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var validTotp = ComputeTotpCode();
        var result = await service.LoginWithPasswordAsync("admin", "admin-password", validTotp);

        Assert.False(result.Success);
        Assert.Null(result.Principal);
    }

    [Fact]
    public async Task LoginWithPasswordAsync_AdminWithoutMfa_IsDenied()
    {
        // Arrange an admin user with valid password but no MfaState at all.
        var db = CreateSeededDbContextWithoutMfa();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        // No TOTP code and no MfaState — mandatory MFA must deny the login.
        var result = await service.LoginWithPasswordAsync("admin", "admin-password");

        Assert.False(result.Success);
        Assert.Null(result.Principal);
        Assert.Contains("MFA", result.FailureReason, StringComparison.OrdinalIgnoreCase);
    }

    // ── InMemory DB helpers ────────────────────────────────────

    private static SealForgeDbContext CreateEmptyDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new SealForgeDbContext(options);
    }

    /// <summary>
    /// Creates a seeded InMemory database with:
    /// - A Local realm
    /// - An admin user with password "admin-password" and TOTP secret "JBSWY3DPEHPK3PXP"
    /// - MFA enrolled
    /// </summary>
    private static SealForgeDbContext CreateSeededDbContext()
    {
        var db = CreateEmptyDbContext();

        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(localRealm);
        db.SaveChanges();

        var user = new User("Admin User", isAdmin: true);
        db.Users.Add(user);
        db.SaveChanges();

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var passwordHash = hasher.HashPassword(user, "admin-password");
        var identity = new UserIdentity("admin", localRealm, passwordHash: passwordHash);
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();

        // Create MFA state with a known TOTP secret
        var mfaState = new MfaState(user.Id);
        var protector = new TestSecretProtector();
        var plaintextSecret = "JBSWY3DPEHPK3PXP";
        mfaState.SetProtectedTotpData(protector.Protect(plaintextSecret));
        mfaState.MarkEnrolled();
        db.MfaStates.Add(mfaState);
        db.SaveChanges();

        return db;
    }

    /// <summary>
    /// Creates a seeded InMemory database with an admin user but NO MfaState.
    /// </summary>
    private static SealForgeDbContext CreateSeededDbContextWithoutMfa()
    {
        var db = CreateEmptyDbContext();

        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(localRealm);
        db.SaveChanges();

        var user = new User("Admin User", isAdmin: true);
        db.Users.Add(user);
        db.SaveChanges();

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var passwordHash = hasher.HashPassword(user, "admin-password");
        var identity = new UserIdentity("admin", localRealm, passwordHash: passwordHash);
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();

        // No MfaState created — user has no MFA enrollment.
        return db;
    }

    /// <summary>
    /// Computes a valid TOTP code for the test secret "JBSWY3DPEHPK3PXP".
    /// </summary>
    private static string ComputeTotpCode()
    {
        var secretBytes = Base32Encoding.ToBytes("JBSWY3DPEHPK3PXP");
        var totp = new Totp(secretBytes, step: 30, mode: OtpHashMode.Sha1, totpSize: 6);
        return totp.ComputeTotp();
    }
}

// ══════════════════════════════════════════════════════════════
// 25. Interactive Login Service — recovery code flow tests
// ══════════════════════════════════════════════════════════════

/// <summary>
/// Covers the runtime decision logic of InteractiveLoginService.LoginWithRecoveryCodeAsync().
/// Existing tests cover admin recovery mechanics; these tests cover the interactive
/// user recovery-code login path (passwordless login with MFA re-enrollment).
/// </summary>
public class InteractiveLoginServiceRecoveryCodeFlowTests
{
    [Fact]
    public async Task LoginWithRecoveryCodeAsync_ValidCode_Succeeds()
    {
        var (db, codeValue) = CreateSeededDbContextWithRecoveryCode();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var result = await service.LoginWithRecoveryCodeAsync("admin", "admin-password", codeValue);

        Assert.True(result.Success);
        Assert.NotNull(result.Principal);
    }

    [Fact]
    public async Task LoginWithRecoveryCodeAsync_WrongCode_Fails()
    {
        var (db, _) = CreateSeededDbContextWithRecoveryCode();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var result = await service.LoginWithRecoveryCodeAsync("admin", "admin-password", "wrong-recovery-code");

        Assert.False(result.Success);
        Assert.Null(result.Principal);
    }

    [Fact]
    public async Task LoginWithRecoveryCodeAsync_AlreadyUsedCode_Fails()
    {
        var (db, codeValue) = CreateSeededDbContextWithRecoveryCode();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        // First use — should succeed
        var firstResult = await service.LoginWithRecoveryCodeAsync("admin", "admin-password", codeValue);
        Assert.True(firstResult.Success);

        // Re-use the same code — should fail because it is now marked used
        var secondResult = await service.LoginWithRecoveryCodeAsync("admin", "admin-password", codeValue);
        Assert.False(secondResult.Success);
        Assert.Null(secondResult.Principal);
    }

    [Fact]
    public async Task LoginWithRecoveryCodeAsync_ValidCode_MarksCodeAsUsed()
    {
        var (db, codeValue) = CreateSeededDbContextWithRecoveryCode();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var service = new InteractiveLoginService(db, policy, protector, logger, new RecordingAuditService());

        var code = db.RecoveryCodes.First();
        Assert.Null(code.UsedAt); // Not yet used

        await service.LoginWithRecoveryCodeAsync("admin", "admin-password", codeValue);

        Assert.NotNull(code.UsedAt); // Now marked as used
    }

    [Fact]
    public async Task LoginWithRecoveryCodeAsync_ValidCode_CreatesAuditEvent()
    {
        var (db, codeValue) = CreateSeededDbContextWithRecoveryCode();
        var policy = new TestInteractiveMfaPolicy();
        var protector = new TestSecretProtector();
        var logger = Microsoft.Extensions.Logging.Abstractions.NullLogger<InteractiveLoginService>.Instance;
        var auditService = new RecordingAuditService();
        var service = new InteractiveLoginService(db, policy, protector, logger, auditService);

        var user = db.Users.First(u => u.DisplayName == "Admin User");

        var result = await service.LoginWithRecoveryCodeAsync("admin", "admin-password", codeValue);

        Assert.True(result.Success);

        // An audit event must be created on successful recovery code login
        var auditRecord = Assert.Single(auditService.AuditRecords,
            r => r.EventType == AuditEventTypes.InteractiveLoginRecoveryCodeSuccess);
        Assert.Equal(AuditOutcomes.Success, auditRecord.Outcome);
        Assert.Equal(user.Id, auditRecord.ActorUserId);
    }

    // ── InMemory DB helpers ────────────────────────────────────

    private static (SealForgeDbContext, string codeValue) CreateSeededDbContextWithRecoveryCode()
    {
        var db = CreateSeededDbContext();
        var user = db.Users.First(u => u.DisplayName == "Admin User");

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var codeValue = "test-recovery-code-abc";
        var codeHash = hasher.HashPassword(user, codeValue);
        var recoveryCode = new RecoveryCode(user.Id, codeHash);
        db.RecoveryCodes.Add(recoveryCode);
        db.SaveChanges();

        return (db, codeValue);
    }

    private static SealForgeDbContext CreateSeededDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        var db = new SealForgeDbContext(options);

        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        db.AuthRealms.Add(localRealm);
        db.SaveChanges();

        var user = new User("Admin User", isAdmin: true);
        db.Users.Add(user);
        db.SaveChanges();

        var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
        var passwordHash = hasher.HashPassword(user, "admin-password");
        var identity = new UserIdentity("admin", localRealm, passwordHash: passwordHash);
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        db.SaveChanges();

        var mfaState = new MfaState(user.Id);
        var protector = new TestSecretProtector();
        var plaintextSecret = "JBSWY3DPEHPK3PXP";
        mfaState.SetProtectedTotpData(protector.Protect(plaintextSecret));
        mfaState.MarkEnrolled();
        db.MfaStates.Add(mfaState);
        db.SaveChanges();

        return db;
    }
}

// ══════════════════════════════════════════════════════════════
// 26. API key authentication handler tests
// ══════════════════════════════════════════════════════════════

/// <summary>
/// Tests the HTTP-level API key authentication handler (ApiKeyAuthenticationHandler).
/// Covers header parsing, credential validation, access policy, rate limiting, and
/// IP allowlist enforcement.
/// </summary>
public class ApiKeyAuthenticationHandlerTests
{
    [Fact]
    public async Task HandleAuthenticateAsync_WithAuthorizationBearerApiKey_Succeeds()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);
        var apiKey = "sf_test-valid-key-12345678";
        var hasher = new TestApiKeyHasher();
        var hash = hasher.Hash(apiKey);

        var client = new ApiClient("test-client", apiKey[..10], hash, scopes: ApiScope.Submit.GetName());
        db.ApiClients.Add(client);
        db.SaveChanges();

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = $"Bearer {apiKey}";
        SetApiScope(context, ApiScope.Submit.GetName());
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.True(result.Succeeded);
        Assert.NotNull(result.Principal);
        Assert.Equal(client.Name, result.Principal.FindFirst(ClaimTypes.Name)?.Value);
        Assert.Equal(client.Id.ToString(), result.Principal.FindFirst(ClaimTypes.NameIdentifier)?.Value);
        Assert.Equal(AuthConstants.AuthMethodApiKey, result.Principal.FindFirst(AuthConstants.AuthMethodClaim)?.Value);

        var accessEvent = Assert.Single(db.AccessEvents);
        Assert.Equal(AuditEventTypes.ApiAuthentication, accessEvent.EventType);
        Assert.Equal(AuditOutcomes.Success, accessEvent.Outcome);
        Assert.Equal(client.Id, accessEvent.ActorApiClientId);
        Assert.Equal("unknown", accessEvent.SourceIp);
        Assert.DoesNotContain(apiKey, accessEvent.SanitizedData, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_MissingHeader_ReturnsNoResult()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);

        var context = new DefaultHttpContext();
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.False(result.Succeeded);
        Assert.True(result.None); // NoResult
        Assert.Null(result.Principal);

        var accessEvent = Assert.Single(db.AccessEvents);
        Assert.Equal(AuditEventTypes.ApiAuthentication, accessEvent.EventType);
        Assert.Equal(AuditOutcomes.Failure, accessEvent.Outcome);
        Assert.Equal(AuditActorTypes.Anonymous, accessEvent.ActorType);
        Assert.Equal(401, accessEvent.HttpStatus);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_InvalidApiKey_Fails()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = "Bearer sf_nonexistent-key-00000";
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.False(result.Succeeded);
        Assert.Null(result.Principal);

        var accessEvent = Assert.Single(db.AccessEvents);
        Assert.Equal(AuditEventTypes.ApiAuthentication, accessEvent.EventType);
        Assert.Equal(AuditOutcomes.Failure, accessEvent.Outcome);
        Assert.Equal(401, accessEvent.HttpStatus);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_DisabledClient_Fails()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);
        var apiKey = "sf_test-disabled-key-12345";
        var hasher = new TestApiKeyHasher();
        var hash = hasher.Hash(apiKey);

        var client = new ApiClient("disabled-client", apiKey[..10], hash);
        client.Disable();
        db.ApiClients.Add(client);
        db.SaveChanges();

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = $"Bearer {apiKey}";
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.False(result.Succeeded);
        Assert.Null(result.Principal);

        var accessEvent = Assert.Single(db.AccessEvents);
        Assert.Equal(AuditEventTypes.ApiAuthentication, accessEvent.EventType);
        Assert.Equal(AuditOutcomes.Denied, accessEvent.Outcome);
        Assert.Equal(client.Id, accessEvent.ActorApiClientId);
        Assert.Equal(401, accessEvent.HttpStatus);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_RateLimitedClient_Fails()
    {
        var rateLimiter = new TestInMemoryApiClientRateLimiter(0, 60);
        var db = CreateEmptyDbContext();
        var handler = new ApiKeyAuthenticationHandler(
            new TestOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions()),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            db,
            new TestApiKeyHasher(),
            new TestApiClientAccessPolicy(),
            rateLimiter,
            new DefaultAuditService(db));

        var apiKey = "sf_test-rate-limited-key-123";
        var hasher = new TestApiKeyHasher();
        var hash = hasher.Hash(apiKey);
        var client = new ApiClient("ratelimited-client", apiKey[..10], hash, scopes: ApiScope.Submit.GetName());
        db.ApiClients.Add(client);
        db.SaveChanges();

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = $"Bearer {apiKey}";
        SetApiScope(context, ApiScope.Submit.GetName());
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.False(result.Succeeded);
        Assert.Null(result.Principal);
        Assert.Equal(ApiKeyAuthenticationHandler.RateLimitExceededMessage, result.Failure?.Message);
        Assert.True(context.Items.ContainsKey(ApiKeyAuthenticationHandler.RateLimitRetryAfterSecondsItemKey));

        var accessEvent = Assert.Single(db.AccessEvents);
        Assert.Equal(AuditEventTypes.ApiAuthentication, accessEvent.EventType);
        Assert.Equal(AuditOutcomes.RateLimited, accessEvent.Outcome);
        Assert.Equal(client.Id, accessEvent.ActorApiClientId);
        Assert.Equal(429, accessEvent.HttpStatus);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_IpNotAllowed_Fails()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);
        var apiKey = "sf_test-ip-blocked-key-12345";
        var hasher = new TestApiKeyHasher();
        var hash = hasher.Hash(apiKey);

        var client = new ApiClient("ip-blocked-client", apiKey[..10], hash, scopes: ApiScope.Submit.GetName());
        // Set IpAllowlist via reflection (private set in domain)
        var ipField = typeof(ApiClient).GetField("<IpAllowlist>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic)!;
        ipField.SetValue(client, "10.0.0.1");
        db.ApiClients.Add(client);
        db.SaveChanges();

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = $"Bearer {apiKey}";
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("10.0.0.99");
        context.Request.Headers["X-Forwarded-For"] = "10.0.0.1";
        SetApiScope(context, ApiScope.Submit.GetName());
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.False(result.Succeeded);
        Assert.Null(result.Principal);

        var accessEvent = Assert.Single(db.AccessEvents);
        Assert.Equal(AuditEventTypes.ApiAuthentication, accessEvent.EventType);
        Assert.Equal(AuditOutcomes.Denied, accessEvent.Outcome);
        Assert.Equal(client.Id, accessEvent.ActorApiClientId);
        Assert.Equal("10.0.0.99", accessEvent.SourceIp);
        Assert.Equal(401, accessEvent.HttpStatus);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_TrustedProxyConnectionIp_IsUsedForAllowlistAndAudit()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);
        var apiKey = "sf_test-ip-allowed-key-12345";
        var hasher = new TestApiKeyHasher();
        var hash = hasher.Hash(apiKey);

        var client = new ApiClient("ip-allowed-client", apiKey[..10], hash, scopes: ApiScope.Submit.GetName());
        var ipField = typeof(ApiClient).GetField("<IpAllowlist>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic)!;
        ipField.SetValue(client, "192.0.2.10");
        db.ApiClients.Add(client);
        db.SaveChanges();

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = $"Bearer {apiKey}";
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("192.0.2.10");
        context.Request.Headers["X-Forwarded-For"] = "198.51.100.10, 192.0.2.10";
        SetApiScope(context, ApiScope.Submit.GetName());
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.True(result.Succeeded);
        var accessEvent = Assert.Single(db.AccessEvents);
        Assert.Equal("192.0.2.10", accessEvent.SourceIp);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_DirectRequestCannotSpoofForwardedForAllowlist()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);
        var apiKey = "sf_test-ip-spoofed-key-12345";
        var hasher = new TestApiKeyHasher();
        var hash = hasher.Hash(apiKey);

        var client = new ApiClient("ip-spoofed-client", apiKey[..10], hash, scopes: ApiScope.Submit.GetName());
        var ipField = typeof(ApiClient).GetField("<IpAllowlist>k__BackingField",
            BindingFlags.Instance | BindingFlags.NonPublic)!;
        ipField.SetValue(client, "10.0.0.1");
        db.ApiClients.Add(client);
        db.SaveChanges();

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = $"Bearer {apiKey}";
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("198.51.100.10");
        context.Request.Headers["X-Forwarded-For"] = "10.0.0.1";
        SetApiScope(context, ApiScope.Submit.GetName());
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.False(result.Succeeded);
        var accessEvent = Assert.Single(db.AccessEvents);
        Assert.Equal("198.51.100.10", accessEvent.SourceIp);
        Assert.DoesNotContain("10.0.0.1", accessEvent.SourceIp, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_MissingEndpointScope_FailsClosed()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);
        var apiKey = "sf_test-missing-endpoint-scope-123";
        var hasher = new TestApiKeyHasher();
        var hash = hasher.Hash(apiKey);
        db.ApiClients.Add(new ApiClient("missing-endpoint-scope-client", apiKey[..10], hash, scopes: ApiScope.Submit.GetName()));
        db.SaveChanges();

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = $"Bearer {apiKey}";
        SetApiScope(context, null);
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.False(result.Succeeded);
        Assert.Contains("required scope", result.Failure?.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task HandleAuthenticateAsync_MissingRequiredScope_SucceedsSoAuthorizationCanForbid()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);
        var apiKey = "sf_test-missing-required-scope-123";
        var hasher = new TestApiKeyHasher();
        var hash = hasher.Hash(apiKey);
        db.ApiClients.Add(new ApiClient("missing-required-scope-client", apiKey[..10], hash, scopes: ApiScope.Submit.GetName()));
        db.SaveChanges();

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = $"Bearer {apiKey}";
        SetApiScope(context, ApiScope.Status.GetName());
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.True(result.Succeeded);
        Assert.Contains(result.Principal!.Claims, claim =>
            claim.Type == ClaimTypes.Role &&
            string.Equals(claim.Value, ApiScope.Submit.GetName(), StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(result.Principal.Claims, claim =>
            claim.Type == ClaimTypes.Role &&
            string.Equals(claim.Value, ApiScope.Status.GetName(), StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task HandleAuthenticateAsync_AllowedRequiredScope_Succeeds()
    {
        var (handler, _) = CreateHandlerWithDbContext(out var db);
        var apiKey = "sf_test-allowed-required-scope-123";
        var hasher = new TestApiKeyHasher();
        var hash = hasher.Hash(apiKey);
        db.ApiClients.Add(new ApiClient("allowed-required-scope-client", apiKey[..10], hash, scopes: ApiScope.Status.GetName()));
        db.SaveChanges();

        var context = new DefaultHttpContext();
        context.Request.Headers["Authorization"] = $"Bearer {apiKey}";
        SetApiScope(context, ApiScope.Status.GetName());
        var scheme = new AuthenticationScheme(AuthConstants.ApiKeyScheme, null, typeof(ApiKeyAuthenticationHandler));
        await handler.InitializeAsync(scheme, context);

        var result = await handler.AuthenticateAsync();

        Assert.True(result.Succeeded);
    }

    private static void SetApiScope(DefaultHttpContext context, string? scope)
    {
        var metadata = scope is null
            ? new EndpointMetadataCollection()
            : new EndpointMetadataCollection(new ApiScopeMetadata(scope));
        context.SetEndpoint(new Endpoint(_ => Task.CompletedTask, metadata, "test-api-endpoint"));
    }

    // ── Test helpers ───────────────────────────────────────────

    private static (ApiKeyAuthenticationHandler, SealForgeDbContext) CreateHandlerWithDbContext(out SealForgeDbContext db)
    {
        db = CreateEmptyDbContext();
        var rateLimiter = new TestInMemoryApiClientRateLimiter(1000, 60);
        var handler = new ApiKeyAuthenticationHandler(
            new TestOptionsMonitor<ApiKeyAuthenticationOptions>(new ApiKeyAuthenticationOptions()),
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            db,
            new TestApiKeyHasher(),
            new TestApiClientAccessPolicy(),
            rateLimiter,
            new DefaultAuditService(db));
        return (handler, db);
    }

    private static SealForgeDbContext CreateEmptyDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .Options;
        return new SealForgeDbContext(options);
    }
}

/// <summary>
/// Simple IOptionsMonitor{T} test implementation.
/// </summary>
internal class TestOptionsMonitor<T> : IOptionsMonitor<T> where T : class, new()
{
    private readonly T _value;
    public TestOptionsMonitor(T value) => _value = value;
    public T CurrentValue => _value;
    public T Get(string? name) => _value;
    public IDisposable? OnChange(Action<T, string?> listener) => null;
}
