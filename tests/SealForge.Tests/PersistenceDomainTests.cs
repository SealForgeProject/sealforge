#pragma warning disable CS8618 // Non-nullable field is uninitialized for test data builders

using System.Reflection;
using Microsoft.EntityFrameworkCore;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Domain.ValueObjects;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Tests;

// ──────────────────────────────────────────────────────────────
// 1. SigningJob status transitions
// ──────────────────────────────────────────────────────────────

public class SigningJobStatusTests
{
    [Fact]
    public void SigningJob_StartsWithCreatedStatus()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        Assert.Equal(SigningJobStatus.Created, job.Status);
    }

    [Fact]
    public void SigningJob_CanTransitionFromCreatedToQueued()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        Assert.Equal(SigningJobStatus.Queued, job.Status);
    }

    [Fact]
    public void SigningJob_CanTransitionFromQueuedToProcessing()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        Assert.Equal(SigningJobStatus.Processing, job.Status);
    }

    [Fact]
    public void SigningJob_CanTransitionToReadyForDownloadAfterSignTimestampAndVerify()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("ref/artifacts/123.signed");
        Assert.Equal(SigningJobStatus.ReadyForDownload, job.Status);
    }

    [Fact]
    public void SigningJob_ReadyForDownloadNotReachableWithoutSignSuccess()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        Assert.Throws<InvalidOperationException>(() => job.MarkReadyForDownload("ref/artifacts/123.signed"));
        Assert.Equal(SigningJobStatus.Processing, job.Status);
    }

    [Fact]
    public void SigningJob_ReadyForDownloadNotReachableWithoutTimestampSuccess()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordVerifySuccess();
        Assert.Throws<InvalidOperationException>(() => job.MarkReadyForDownload("ref/artifacts/123.signed"));
        Assert.Equal(SigningJobStatus.Processing, job.Status);
    }

    [Fact]
    public void SigningJob_ReadyForDownloadNotReachableWithoutVerifySuccess()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        Assert.Throws<InvalidOperationException>(() => job.MarkReadyForDownload("ref/artifacts/123.signed"));
        Assert.Equal(SigningJobStatus.Processing, job.Status);
    }

    [Fact]
    public void SigningJob_TimestampFailureMovesToFailed()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordTimestampFailure("Timestamp server unreachable");
        Assert.Equal(SigningJobStatus.Failed, job.Status);
    }

    [Fact]
    public void SigningJob_VerificationFailureMovesToFailed()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifyFailure("Signature invalid after timestamp");
        Assert.Equal(SigningJobStatus.Failed, job.Status);
    }

    [Fact]
    public void SigningJob_OutputNotDownloadableWhenFailed()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordTimestampFailure("Timeout");
        Assert.False(job.IsDownloadable);
    }

    [Fact]
    public void SigningJob_OutputDownloadableOnlyWhenReadyForDownload()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        Assert.False(job.IsDownloadable);
        job.Enqueue();
        Assert.False(job.IsDownloadable);
        job.StartProcessing();
        Assert.False(job.IsDownloadable);
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("ref/artifacts/123.signed");
        Assert.True(job.IsDownloadable);
    }

    [Fact]
    public void SigningJob_Cancel_SetsCancelled()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.Cancel();
        Assert.Equal(SigningJobStatus.Cancelled, job.Status);
    }

    [Fact]
    public void SigningJob_RecoverVerifiedOutput_AllowsNullLeaseProcessingState()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();

        job.RecoverVerifiedOutput("ref/artifacts/recovered.signed");

        Assert.Equal(SigningJobStatus.ReadyForDownload, job.Status);
        Assert.Null(job.LeasedBy);
        Assert.Null(job.LeaseExpiresAt);
    }

    [Fact]
    public void SigningJob_NupkgLimitOverride_RequiresApprovalAndSurvivesApproval()
    {
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);

        job.AuthorizeNupkgInnerLimitOverride(requireAdminApproval: true);
        job.Enqueue();

        Assert.True(job.NupkgInnerLimitOverride);
        Assert.Equal(SigningJobStatus.PendingApproval, job.Status);

        job.Approve();

        Assert.True(job.NupkgInnerLimitOverride);
        Assert.Equal(SigningJobStatus.Queued, job.Status);
    }

    [Fact]
    public void SigningJob_Expire_SetsExpired()
    {
        var job = new SigningJob("test-file.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("ref/artifacts/123.signed");
        job.Expire();
        Assert.Equal(SigningJobStatus.Expired, job.Status);
    }
}

// ──────────────────────────────────────────────────────────────
// 2. Job status enum values match V1 contract
// ──────────────────────────────────────────────────────────────

public class SigningJobStatusEnumTests
{
    [Fact]
    public void SigningJobStatus_EnumValuesMatchV1Contract()
    {
        var names = Enum.GetNames<SigningJobStatus>();
        Assert.Equal(11, names.Length);
        Assert.Contains("Created", names);
        Assert.Contains("Queued", names);
        Assert.Contains("Processing", names);
        Assert.Contains("ReadyForDownload", names);
        Assert.Contains("Failed", names);
        Assert.Contains("Cancelled", names);
        Assert.Contains("Expired", names);
        Assert.Contains("BlockedByTokenState", names);
        Assert.Contains("AwaitingPin", names);
        Assert.Contains("PendingApproval", names);
        Assert.Contains("Rejected", names);
    }

}

// ──────────────────────────────────────────────────────────────
// 3. KeyAccessState soft-lock
// ──────────────────────────────────────────────────────────────

public class KeyAccessStateTests
{
    [Fact]
    public void KeyAccessState_InitialStateIsUnlocked()
    {
        var state = new KeyAccessState("key-instance-1", "Test Key");
        Assert.False(state.IsLocked);
    }

    [Fact]
    public void KeyAccessState_SoftLockBlocksSigning()
    {
        var state = new KeyAccessState("key-instance-1", "Test Key");
        state.SoftLock("PKCS#11 session error: CKR_SESSION_HANDLE_INVALID");
        Assert.True(state.IsLocked);
        Assert.False(state.CanSign);
    }

    [Fact]
    public void KeyAccessState_SoftLockStoresSanitizedSummary()
    {
        var state = new KeyAccessState("key-instance-1", "Test Key");
        state.SoftLock("PKCS#11 session error: CKR_SESSION_HANDLE_INVALID");
        Assert.NotNull(state.SanitizedSummary);
        Assert.Contains("session", state.SanitizedSummary, StringComparison.OrdinalIgnoreCase);
        // Must NOT contain raw details like specific handle values
        Assert.DoesNotContain("CKR_SESSION_HANDLE_INVALID", state.SanitizedSummary);
        Assert.DoesNotContain("raw", state.SanitizedSummary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void KeyAccessState_SoftLockDoesNotStoreRawDetails()
    {
        var state = new KeyAccessState("key-instance-1", "Test Key");
        state.SoftLock("PKCS#11 session error: CKR_SESSION_HANDLE_INVALID");
        Assert.Null(state.RawDetails);
    }

    [Fact]
    public void KeyAccessState_SoftLockRotatesConcurrencyToken()
    {
        var state = new KeyAccessState("key-instance-1", "Test Key");
        var initial = state.ConcurrencyToken;

        state.SoftLock("CKR_PIN_LOCKED");

        Assert.NotEqual(initial, state.ConcurrencyToken);
    }

    [Fact]
    public void KeyAccessState_CanBeReEnabledByAdmin()
    {
        var state = new KeyAccessState("key-instance-1", "Test Key");
        state.SoftLock("Session error");
        Assert.True(state.IsLocked);
        state.AdminReEnable(adminMfaAuthenticated: true, confirmationPhrase: "I verified this and approve resuming signing.", adminUserId: "admin-001");
        Assert.False(state.IsLocked);
        Assert.True(state.CanSign);
    }

    [Fact]
    public void KeyAccessState_ReEnableRecordsAdminAction()
    {
        var state = new KeyAccessState("key-instance-1", "Test Key");
        state.SoftLock("Session error");
        state.AdminReEnable(adminMfaAuthenticated: true, confirmationPhrase: "I verified this and approve resuming signing.", adminUserId: "admin-001");
        Assert.NotNull(state.LastAdminAction);
        Assert.Contains("I verified this and approve resuming signing.", state.LastAdminAction);
        Assert.Equal("admin-001", state.ReEnabledBy);
    }
}

// ──────────────────────────────────────────────────────────────
// 4. AuthRealm / UserIdentity model
// ──────────────────────────────────────────────────────────────

public class AuthRealmTests
{
    [Fact]
    public void AuthRealm_CreateLocalRealm()
    {
        var realm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        Assert.Equal("Local Realm", realm.Name);
        Assert.True(realm.IsLocal);
        Assert.True(realm.Enabled);
    }

    [Fact]
    public void AuthRealm_CreateLdapRealm()
    {
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        Assert.Equal("Corporate LDAP", realm.Name);
        Assert.True(realm.IsLdap);
        Assert.False(realm.IsLocal);
    }

    [Fact]
    public void UserIdentity_AdminCreatedLdapIdentityHasNoAutoProvision()
    {
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        var identity = new UserIdentity("jdoe", realm, "CN=John Doe,OU=Users,DC=corp,DC=com", isLdap: true);
        Assert.Equal("jdoe", identity.Username);
        Assert.Equal(realm.Id, identity.AuthRealmId);
        // LDAP password must never be stored
        Assert.Null(identity.PasswordHash);
    }

    [Fact]
    public void UserIdentity_LocalUserStoresPasswordHash()
    {
        var realm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        var identity = new UserIdentity("admin", realm, passwordHash: "hashed-password-value");
        Assert.NotNull(identity.PasswordHash);
    }

    [Fact]
    public void UserIdentity_LdapUsersNotAutoMergedWithLocalByUsername()
    {
        // This test proves there is no auto-merge behavior - identities are distinct
        var localRealm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        var ldapRealm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);

        var localIdentity = new UserIdentity("jdoe", localRealm, passwordHash: "hash1");
        var ldapIdentity = new UserIdentity("jdoe", ldapRealm, "CN=John Doe,DC=corp,DC=com", isLdap: true);

        Assert.NotEqual(localIdentity.Id, ldapIdentity.Id);
        Assert.NotEqual(localIdentity.AuthRealmId, ldapIdentity.AuthRealmId);
        // No merge: they are two separate identity records
    }

    [Fact]
    public void UserIdentity_LdapPasswordMustNotBeStored()
    {
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        var identity = new UserIdentity("jdoe", realm, "CN=John Doe,DC=corp,DC=com", isLdap: true);
        Assert.Null(identity.PasswordHash);
    }
}

// ──────────────────────────────────────────────────────────────
// 5. AuditEvent sanitization
// ──────────────────────────────────────────────────────────────

public class AuditEventSanitizationTests
{
    [Fact]
    public void AuditEvent_Sanitize_StripsPin()
    {
        var audit = new AuditEvent("test", "payload with pin=1234 secret");
        audit.Sanitize();
        Assert.DoesNotContain("pin=", audit.SanitizedData);
        Assert.DoesNotContain("1234", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_Sanitize_StripsSecret()
    {
        var audit = new AuditEvent("test", "payload with secret=my-token");
        audit.Sanitize();
        Assert.DoesNotContain("my-token", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_Sanitize_StripsPrivateKey()
    {
        var audit = new AuditEvent("test", "payload with privateKey=abc123");
        audit.Sanitize();
        Assert.DoesNotContain("abc123", audit.SanitizedData);
        Assert.DoesNotContain("privateKey", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_Sanitize_StripsFileContent()
    {
        var audit = new AuditEvent("test", "payload with fileContent=binarydata");
        audit.Sanitize();
        Assert.DoesNotContain("binarydata", audit.SanitizedData);
        Assert.DoesNotContain("fileContent", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_Sanitize_StripsRequestBody()
    {
        var audit = new AuditEvent("test", "payload with requestBody={\"key\":\"value\"}");
        audit.Sanitize();
        Assert.DoesNotContain("requestBody", audit.SanitizedData);
        Assert.DoesNotContain("{\"key\"", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_Sanitize_RejectsProhibitedFields()
    {
        // Verify the sanitization helper strips all prohibited patterns
        var raw = new Dictionary<string, object?>
        {
            ["pin"] = "1234",
            ["secret"] = "my-secret",
            ["privateKey"] = "abc123",
            ["fileContent"] = "binary",
            ["requestBody"] = "body",
            ["safeField"] = "keep-me"
        };

        var sanitized = AuditEvent.SanitizeFields(raw);
        Assert.False(sanitized.ContainsKey("pin"));
        Assert.False(sanitized.ContainsKey("secret"));
        Assert.False(sanitized.ContainsKey("privateKey"));
        Assert.False(sanitized.ContainsKey("fileContent"));
        Assert.False(sanitized.ContainsKey("requestBody"));
        Assert.True(sanitized.ContainsKey("safeField"));
        Assert.Equal("keep-me", sanitized["safeField"]);
    }

    [Theory]
    [InlineData("password")]
    [InlineData("apiKey")]
    [InlineData("api_key")]
    [InlineData("recoveryCode")]
    [InlineData("setupCode")]
    [InlineData("totpSecret")]
    [InlineData("bindSecret")]
    [InlineData("plaintextCode")]
    [InlineData("tokenPin")]
    public void AuditEvent_Sanitize_RejectsExpandedSensitiveFieldNames(string fieldName)
    {
        var raw = new Dictionary<string, object?>
        {
            [fieldName] = "value-to-remove",
            ["safeField"] = "keep-me"
        };

        var sanitized = AuditEvent.SanitizeFields(raw);

        Assert.False(sanitized.ContainsKey(fieldName));
        Assert.True(sanitized.ContainsKey("safeField"));
    }

    [Theory]
    [InlineData("password=value-to-remove")]
    [InlineData("apiKey=value-to-remove")]
    [InlineData("api_key=value-to-remove")]
    [InlineData("recoveryCode=value-to-remove")]
    [InlineData("setupCode=value-to-remove")]
    [InlineData("totpSecret=value-to-remove")]
    [InlineData("bindSecret=value-to-remove")]
    [InlineData("plaintextCode=value-to-remove")]
    [InlineData("tokenPin=value-to-remove")]
    public void AuditEvent_Sanitize_StripsExpandedSensitiveValues(string payload)
    {
        var audit = new AuditEvent("test", payload);

        Assert.DoesNotContain("value-to-remove", audit.SanitizedData);
        Assert.Contains("[REDACTED]", audit.SanitizedData);
    }
}

// ──────────────────────────────────────────────────────────────
// 6. EF model no PIN property
// ──────────────────────────────────────────────────────────────

public class EfModelNoPinPropertyTests
{
    [Fact]
    public void DomainEntities_MustNotHavePinSecretProperties()
    {
        var domainAssembly = typeof(SigningJob).Assembly;
        var entityTypes = domainAssembly.GetTypes()
            .Where(t => t.Namespace != null &&
                        t.Namespace.Contains("SealForge.Domain.Entities") &&
                        t.IsClass && !t.IsAbstract);

        foreach (var entity in entityTypes)
        {
            var pinSecretProps = entity.GetProperties(BindingFlags.Public | BindingFlags.Instance)
                .Where(p => IsPinSecretProperty(p.Name, entity))
                .ToList();

            Assert.Empty(pinSecretProps);
        }

        Assert.Equal(typeof(bool),
            typeof(RegisteredToken).GetProperty(nameof(RegisteredToken.PinPersist))?.PropertyType);
        Assert.Equal(typeof(bool),
            typeof(RegisteredToken).GetProperty(nameof(RegisteredToken.PinSingleUse))?.PropertyType);
    }

    [Fact]
    public async Task DbContext_Model_PersistsPolicyBooleanButNoPinSecretColumn()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase("test-no-pin")
            .Options;

        await using var context = new SealForgeDbContext(options);
        var model = context.Model;
        var registeredToken = model.FindEntityType(typeof(RegisteredToken));
        Assert.NotNull(registeredToken);
        Assert.Equal(typeof(bool),
            registeredToken.FindProperty(nameof(RegisteredToken.PinPersist))?.ClrType);
        Assert.Equal(typeof(bool),
            registeredToken.FindProperty(nameof(RegisteredToken.PinSingleUse))?.ClrType);

        foreach (var entityType in model.GetEntityTypes())
        {
            foreach (var property in entityType.GetProperties())
            {
                Assert.False(
                    IsPinSecretProperty(property.Name, entityType.ClrType),
                    $"{entityType.ClrType.Name}.{property.Name} must not persist PIN secret material.");
            }
        }
    }

    private static bool IsPinSecretProperty(string name, Type entityType) =>
        name.Contains("Pin", StringComparison.OrdinalIgnoreCase) &&
        !(entityType == typeof(RegisteredToken) &&
          (name == nameof(RegisteredToken.PinPersist) ||
           name == nameof(RegisteredToken.PinSingleUse)));
}

// ──────────────────────────────────────────────────────────────
// 7. SigningJob.OutputArtifactReference (no OutputPath)
// ──────────────────────────────────────────────────────────────

public class SigningJobOutputArtifactTests
{
    [Fact]
    public void SigningJob_HasNoOutputPathProperty()
    {
        var props = typeof(SigningJob).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name);
        Assert.DoesNotContain("OutputPath", props);
    }

    [Fact]
    public void SigningJob_HasOutputArtifactReferenceProperty()
    {
        var prop = typeof(SigningJob).GetProperty("OutputArtifactReference",
            BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(prop);
        Assert.Equal(typeof(string), prop.PropertyType);
    }

    [Fact]
    public void MarkReadyForDownload_ThrowsOnEmptyOutputArtifactReference()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();

        var ex1 = Assert.Throws<ArgumentException>(() => job.MarkReadyForDownload(""));
        Assert.Contains("OutputArtifactReference", ex1.Message, StringComparison.OrdinalIgnoreCase);

        var ex2 = Assert.Throws<ArgumentException>(() => job.MarkReadyForDownload(null!));
        Assert.Contains("OutputArtifactReference", ex2.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MarkReadyForDownload_SetsOutputArtifactReference()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("ref/artifacts/42");
        Assert.Equal("ref/artifacts/42", job.OutputArtifactReference);
    }
}

// ──────────────────────────────────────────────────────────────
// 8. SigningJob.InputArtifactReference and ClientCorrelationId (no InputPath)
// ──────────────────────────────────────────────────────────────

public class SigningJobInputReferenceTests
{
    [Fact]
    public void SigningJob_HasInputArtifactReferenceProperty()
    {
        var prop = typeof(SigningJob).GetProperty("InputArtifactReference",
            BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(prop);
        Assert.Equal(typeof(string), prop.PropertyType);
    }

    [Fact]
    public void SigningJob_HasClientCorrelationIdProperty()
    {
        var prop = typeof(SigningJob).GetProperty("ClientCorrelationId",
            BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(prop);
        Assert.Equal(typeof(string), prop.PropertyType);
    }

    [Fact]
    public void SigningJob_HasNoInputPathProperty()
    {
        var props = typeof(SigningJob).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name);
        Assert.DoesNotContain("InputPath", props);
    }

    [Fact]
    public void SigningJob_HasNoOutputPathProperty_AlreadyVerified()
    {
        var props = typeof(SigningJob).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name);
        Assert.DoesNotContain("OutputPath", props);
    }

    [Fact]
    public void SigningJob_ConstructorStoresClientCorrelationId()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe, "correlation-42");
        Assert.Equal("correlation-42", job.ClientCorrelationId);
    }

    [Fact]
    public void SigningJob_DefaultClientCorrelationIdIsNull()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        Assert.Null(job.ClientCorrelationId);
    }

    [Fact]
    public void SetInputArtifactReference_SetsProperty()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.SetInputArtifactReference("input/abc-123");
        Assert.Equal("input/abc-123", job.InputArtifactReference);
    }

    [Fact]
    public void SetInputArtifactReference_ThrowsOnNullOrEmpty()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        Assert.Throws<ArgumentException>(() => job.SetInputArtifactReference(""));
        Assert.Throws<ArgumentException>(() => job.SetInputArtifactReference("   "));
        Assert.Throws<ArgumentException>(() => job.SetInputArtifactReference(null!));
    }
}

// ──────────────────────────────────────────────────────────────
// 8. AuditEvent constructor sanitization
// ──────────────────────────────────────────────────────────────

public class AuditEventConstructorSanitizationTests
{
    [Fact]
    public void AuditEvent_ConstructorSanitizesPinImmediately()
    {
        var audit = new AuditEvent("test", "payload with pin=1234 secret");
        Assert.DoesNotContain("pin=", audit.SanitizedData);
        Assert.DoesNotContain("1234", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_ConstructorSanitizesSecretImmediately()
    {
        var audit = new AuditEvent("test", "payload with secret=my-token");
        Assert.DoesNotContain("my-token", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_ConstructorSanitizesPrivateKeyImmediately()
    {
        var audit = new AuditEvent("test", "payload with privateKey=abc123");
        Assert.DoesNotContain("abc123", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_ConstructorSanitizesFileContentImmediately()
    {
        var audit = new AuditEvent("test", "payload with fileContent=binarydata");
        Assert.DoesNotContain("binarydata", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_ConstructorSanitizesRequestBodyImmediately()
    {
        var audit = new AuditEvent("test", "payload with requestBody={\"key\":\"value\"}");
        Assert.DoesNotContain("requestBody", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_SanitizeAfterConstructionStillWorks()
    {
        // Explicit Sanitize() call after construction should be harmless (idempotent)
        var audit = new AuditEvent("test", "safe data here");
        Assert.Equal("safe data here", audit.SanitizedData);
        audit.Sanitize(); // should not throw
        Assert.Equal("safe data here", audit.SanitizedData);
    }
}

// ──────────────────────────────────────────────────────────────
// 9. User.AddIdentity assigns UserId
// ──────────────────────────────────────────────────────────────

public class UserAddIdentityTests
{
    [Fact]
    public void User_AddIdentity_AssignsUserId()
    {
        var realm = new AuthRealm("Local Realm", AuthRealmProviderType.Local);
        var identity = new UserIdentity("jdoe", realm, passwordHash: "hash");
        Assert.Equal(Guid.Empty, identity.UserId);

        var user = new User("John Doe");
        user.AddIdentity(identity);
        Assert.NotEqual(Guid.Empty, identity.UserId);
        Assert.Equal(user.Id, identity.UserId);
    }

    [Fact]
    public void User_AddIdentity_AssignsUserIdForLdapIdentity()
    {
        var realm = new AuthRealm("Corporate LDAP", AuthRealmProviderType.Ldap);
        var identity = new UserIdentity("jdoe", realm, "CN=John Doe,DC=corp,DC=com", isLdap: true);
        Assert.Equal(Guid.Empty, identity.UserId);

        var user = new User("John Doe");
        user.AddIdentity(identity);
        Assert.Equal(user.Id, identity.UserId);
    }
}

// ──────────────────────────────────────────────────────────────
// 10. MfaState entity
// ──────────────────────────────────────────────────────────────

public class MfaStateTests
{
    [Fact]
    public void MfaState_EntityExists()
    {
        var mfa = new MfaState(Guid.NewGuid());
        Assert.NotNull(mfa);
    }

    [Fact]
    public void MfaState_HasEnrolledFlag()
    {
        var mfa = new MfaState(Guid.NewGuid());
        Assert.False(mfa.Enrolled);
    }

    [Fact]
    public void MfaState_HasResetRequiredFlag()
    {
        var mfa = new MfaState(Guid.NewGuid());
        Assert.False(mfa.ResetRequired);
    }

    [Fact]
    public void MfaState_HasRecoveryCodeReenrollRequiredFlag()
    {
        var mfa = new MfaState(Guid.NewGuid());
        Assert.False(mfa.RecoveryCodeReenrollRequired);
    }

    [Fact]
    public void MfaState_HasUpdatedTimestamp()
    {
        var mfa = new MfaState(Guid.NewGuid());
        Assert.NotEqual(default, mfa.UpdatedAt);
    }

    [Fact]
    public void MfaState_HasUserId()
    {
        var userId = Guid.NewGuid();
        var mfa = new MfaState(userId);
        Assert.Equal(userId, mfa.UserId);
    }

    [Fact]
    public void MfaState_HasNoSecretOrPinFields()
    {
        var props = typeof(MfaState).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name);
        Assert.DoesNotContain("Secret", props);
        Assert.DoesNotContain("Pin", props, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("Token", props);
        Assert.DoesNotContain("Totp", props);
        Assert.DoesNotContain("Key", props);
    }

    [Fact]
    public async Task MfaState_DbModel_DoesNotContainSecretOrPin()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase("test-mfa-no-secret")
            .Options;

        await using var context = new SealForgeDbContext(options);
        var model = context.Model;

        var mfaEntity = model.GetEntityTypes()
            .FirstOrDefault(e => e.ClrType == typeof(MfaState));
        Assert.NotNull(mfaEntity);

        foreach (var property in mfaEntity.GetProperties())
        {
            Assert.DoesNotContain("Secret", property.Name, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Pin", property.Name, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Totp", property.Name, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task MfaState_IsRegisteredInDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase("test-mfa-exists")
            .Options;

        await using var context = new SealForgeDbContext(options);

        // If the entity is not mapped, this will throw
        var set = context.Set<MfaState>();
        Assert.NotNull(set);
    }
}

// ──────────────────────────────────────────────────────────────
// 11. KeyAccessState.AdminReEnable requires MFA-authenticated admin
// ──────────────────────────────────────────────────────────────

public class KeyAccessStateAdminReEnableTests
{
    [Fact]
    public void AdminReEnable_ThrowsWithoutMfaAuthenticatedAdmin()
    {
        var state = new KeyAccessState("key-1", "Test Key");
        state.SoftLock("Session error");

        var ex = Assert.Throws<InvalidOperationException>(() =>
            state.AdminReEnable(adminMfaAuthenticated: false, confirmationPhrase: "I verified this and approve resuming signing.", adminUserId: "admin-001"));
        Assert.Contains("MFA", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AdminReEnable_ThrowsWithoutRequiredConfirmationPhrase()
    {
        var state = new KeyAccessState("key-1", "Test Key");
        state.SoftLock("Session error");

        var ex1 = Assert.Throws<InvalidOperationException>(() =>
            state.AdminReEnable(adminMfaAuthenticated: true, confirmationPhrase: "", adminUserId: "admin-001"));
        Assert.Contains("confirmation", ex1.Message, StringComparison.OrdinalIgnoreCase);

        var ex2 = Assert.Throws<InvalidOperationException>(() =>
            state.AdminReEnable(adminMfaAuthenticated: true, confirmationPhrase: "WRONG", adminUserId: "admin-001"));
        Assert.Contains("confirmation", ex2.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AdminReEnable_SucceedsWithMfaAuthAndCorrectConfirmation()
    {
        var state = new KeyAccessState("key-1", "Test Key");
        state.SoftLock("Session error");
        Assert.True(state.IsLocked);

        state.AdminReEnable(adminMfaAuthenticated: true, confirmationPhrase: "I verified this and approve resuming signing.", adminUserId: "admin-001");
        Assert.False(state.IsLocked);
        Assert.True(state.CanSign);
        Assert.NotNull(state.ReEnabledAt);
        Assert.Equal("admin-001", state.ReEnabledBy);
    }

    [Fact]
    public void AdminReEnable_RecordsAction()
    {
        var state = new KeyAccessState("key-1", "Test Key");
        state.SoftLock("Session error");
        state.AdminReEnable(adminMfaAuthenticated: true, confirmationPhrase: "I verified this and approve resuming signing.", adminUserId: "admin-001");
        Assert.NotNull(state.LastAdminAction);
        Assert.Contains("I verified this and approve resuming signing.", state.LastAdminAction);
    }

    [Fact]
    public void AdminReEnable_RejectsOldRE_ENABLEPhrase()
    {
        var state = new KeyAccessState("key-1", "Test Key");
        state.SoftLock("Session error");

        var ex = Assert.Throws<InvalidOperationException>(() =>
            state.AdminReEnable(adminMfaAuthenticated: true, confirmationPhrase: "RE-ENABLE", adminUserId: "admin-001"));
        Assert.Contains("confirmation", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AdminReEnable_RecordsReEnabledBy()
    {
        var state = new KeyAccessState("key-1", "Test Key");
        state.SoftLock("Session error");
        state.AdminReEnable(adminMfaAuthenticated: true, confirmationPhrase: "I verified this and approve resuming signing.", adminUserId: "admin-002");
        Assert.Equal("admin-002", state.ReEnabledBy);
    }
}

// ──────────────────────────────────────────────────────────────
// 12. SigningJob failure reason sanitization
// ──────────────────────────────────────────────────────────────

public class SigningJobFailureSanitizationTests
{
    [Fact]
    public void RecordSignFailure_RedactsPinEquals()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Signing failed: pin=1234, token error");
        Assert.DoesNotContain("1234", job.FailureReason);
        Assert.Contains("[REDACTED]", job.FailureReason);
    }

    [Fact]
    public void RecordSignFailure_RedactsSecretEquals()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Sign failed secret=my-secret-value");
        Assert.DoesNotContain("my-secret-value", job.FailureReason);
    }

    [Fact]
    public void RecordTimestampFailure_RedactsStorepass()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordTimestampFailure("exec failed: --storepass supersecret");
        Assert.DoesNotContain("supersecret", job.FailureReason);
        Assert.Contains("[REDACTED]", job.FailureReason);
    }

    [Fact]
    public void RecordVerifyFailure_RedactsSensitiveContent()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordVerifyFailure("verify error privateKey=abc fileContent=xyz");
        Assert.DoesNotContain("abc", job.FailureReason);
        Assert.DoesNotContain("xyz", job.FailureReason);
    }

    [Fact]
    public void JobEventDetails_RedactsSensitiveData()
    {
        var jobEvent = new JobEvent(Guid.NewGuid(), "SignFailed", "error with pin=9999 and secret=token");
        Assert.DoesNotContain("9999", jobEvent.Details);
        Assert.DoesNotContain("token", jobEvent.Details);
        Assert.Contains("[REDACTED]", jobEvent.Details);
    }

    [Fact]
    public void JobEventDetails_RedactsStorepass()
    {
        var jobEvent = new JobEvent(Guid.NewGuid(), "TimestampFailed", "error with --storepass mypass");
        Assert.DoesNotContain("mypass", jobEvent.Details);
        Assert.Contains("[REDACTED]", jobEvent.Details);
    }

    [Fact]
    public void JobEventDetails_RedactsRequestBody()
    {
        var jobEvent = new JobEvent(Guid.NewGuid(), "Failed", "requestBody={\"key\":\"val\"}");
        Assert.DoesNotContain("requestBody", jobEvent.Details);
    }

    [Fact]
    public void SigningJob_FailureReasonRedactsSensitiveDataInJobEvents()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("pin=9999 --storepass mypass");

        Assert.DoesNotContain("9999", job.FailureReason);
        Assert.DoesNotContain("mypass", job.FailureReason);

        var failedEvent = job.Events.FirstOrDefault(e => e.EventType == "SignFailed");
        Assert.NotNull(failedEvent);
        Assert.DoesNotContain("9999", failedEvent.Details);
        Assert.DoesNotContain("mypass", failedEvent.Details);
    }

    [Fact]
    public void RecordSignFailure_StoresL1ReasonAndSanitizedL2DetailInEvent()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();

        const string reason = "Signing credential is unavailable.";
        const string detail = "Signer certificate (CN=BuildSigner) could not access the signing token.";
        job.RecordSignFailure(reason, detail);

        Assert.Equal(reason, job.FailureReason);
        Assert.Equal(detail, job.FailureDetail);
        var failedEvent = Assert.Single(job.Events, e => e.EventType == "SignFailed");
        Assert.Equal(detail, failedEvent.Details);
    }

    [Fact]
    public void RecordVerifyFailure_StoresL1ReasonAndSanitizedL2DetailInEvent()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();

        const string reason = "Authenticode signer certificate-chain verification failed.";
        const string detail = "Signer certificate has no trusted anchor in bundle (12 CAs).";
        job.RecordVerifyFailure(reason, detail);

        Assert.Equal(reason, job.FailureReason);
        Assert.Equal(detail, job.FailureDetail);
        var failedEvent = Assert.Single(job.Events, e => e.EventType == "VerifyFailed");
        Assert.Equal(detail, failedEvent.Details);
    }

    [Fact]
    public void FailureDetail_RedactsSecretsAndAbsolutePaths()
    {
        var job = new SigningJob("test.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();

        job.RecordVerifyFailure(
            "Verification failed.",
            "command output password=should-not-persist artifact=/var/lib/sealforge/artifacts/customer.exe");

        Assert.NotNull(job.FailureDetail);
        Assert.DoesNotContain("should-not-persist", job.FailureDetail, StringComparison.Ordinal);
        Assert.DoesNotContain("/var/lib/sealforge/artifacts/customer.exe", job.FailureDetail, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", job.FailureDetail, StringComparison.Ordinal);
        var failedEvent = Assert.Single(job.Events, e => e.EventType == "VerifyFailed");
        Assert.Equal(job.FailureDetail, failedEvent.Details);
    }
}

// ──────────────────────────────────────────────────────────────
// 13. AuditEvent --storepass redaction
// ──────────────────────────────────────────────────────────────

public class SigningAssignmentConcurrencyModelTests
{
    [Fact]
    public async Task Revision_IsAConcurrencyToken()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"SigningAssignmentConcurrency-{Guid.NewGuid()}")
            .Options;
        await using var context = new SealForgeDbContext(options);

        var revision = context.Model
            .FindEntityType(typeof(SigningAssignment))!
            .FindProperty(nameof(SigningAssignment.Revision));

        Assert.NotNull(revision);
        Assert.True(revision!.IsConcurrencyToken);
    }

    [Fact]
    public async Task SigningJobCompletionMetadata_IsNotPersisted()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"SigningJobCompletion-{Guid.NewGuid()}")
            .Options;
        await using var context = new SealForgeDbContext(options);

        var job = context.Model.FindEntityType(typeof(SigningJob))!;

        Assert.DoesNotContain(
            job.GetProperties(),
            property => property.Name == nameof(SigningJob.CompletionMetadata));
    }
}

public class AuditEventStorepassRedactionTests
{
    [Fact]
    public void AuditEvent_Sanitize_StripsStorepassValue()
    {
        var audit = new AuditEvent("test", "executed: --storepass 1234");
        Assert.DoesNotContain("1234", audit.SanitizedData);
        Assert.Contains("[REDACTED]", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_Sanitize_StripsStorepassWithEqualsPattern()
    {
        var audit = new AuditEvent("test", "executed: --storepass=1234");
        Assert.DoesNotContain("1234", audit.SanitizedData);
        Assert.Contains("[REDACTED]", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_StripsStorepassInConstructor()
    {
        var audit = new AuditEvent("test", "command with --storepass supersecret");
        Assert.DoesNotContain("supersecret", audit.SanitizedData);
    }

    [Fact]
    public void AuditEvent_SanitizeAfterConstructionStripsStorepass()
    {
        var audit = new AuditEvent("test", "safe data");
        Assert.Equal("safe data", audit.SanitizedData);
        // Simulate raw data getting into SanitizedData
        var field = typeof(AuditEvent).GetField("<SanitizedData>k__BackingField",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        field.SetValue(audit, "leaked --storepass mypass");
        audit.Sanitize();
        Assert.DoesNotContain("mypass", audit.SanitizedData);
    }
}
