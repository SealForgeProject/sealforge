using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;

namespace SealForge.Tests;

/// <summary>
/// Unit tests for HealthWarningService token-health warning logic.
/// Verifies that real token-health conditions (PIN file, token status,
/// certificate thumbprint, soft-locked keys) produce the correct warning
/// codes, severities, and counts.
/// </summary>
public sealed class HealthWarningServiceTokenTests
{
    // ── Helpers ────────────────────────────────────────────────

    private static HealthWarningService CreateService(
        ITokenHealthProvider? tokenHealth = null,
        IHealthWarningDataProvider? dataProvider = null)
        => new(tokenHealth, dataProvider);

    private static ITokenHealthProvider CreateMockProvider(
        TokenHealthSnapshot snapshot)
        => new StubTokenHealthProvider(snapshot);

    private static ITokenHealthProvider CreateFailingProvider(string message)
        => new FailingTokenHealthProvider(new InvalidOperationException(message));

    private static TokenHealthSnapshot HealthySnapshot => new(
        Status: HardwareTokenStatus.Detected,
        PinSecretFileConfigured: true,
        PinSecretFileExists: true,
        PinSecretFileReadable: true,
        PinSecretFileOwnerOnly: true,
        PinSecretFileHasContent: true,
        SoftLockedKeyCount: 0,
        EndpointReachable: true,
        UnreachableMessage: null,
        // Explicit healthy-tool defaults — the record defaults to false
        // (fail-closed) so a missing field is never silently treated as ok.
        JsignAvailable: true,
        VerificationAvailable: true,
        TimestampReachable: true,
        TimestampUrl: "https://tsa.example.test",
        // Full structured component state is required; a snapshot without it
        // is reported as TOKEN_STATUS_UNAVAILABLE.
        Pkcs11Module: new Pkcs11ModuleStatus(Pkcs11ModuleState.Loaded, null, null),
        Token: new HardwareTokenDetails(
            HardwareTokenState.TokenPresent, "Test token", "SERIAL-001", null),
        SigningReadiness: new SigningReadinessStatus(
            SigningReadinessState.Ready, null, null),
        // PIN warnings key off the DB token registration, not any certificate.
        TokenRegistered: true);

    [Fact]
    public void TokenHealthSnapshot_ExposesStructuredPkcs11Contract()
    {
        var properties = typeof(TokenHealthSnapshot)
            .GetProperties()
            .ToDictionary(property => property.Name, property => property.PropertyType);

        Assert.Equal(typeof(Pkcs11ModuleStatus), properties["Pkcs11Module"]);
        Assert.Equal(typeof(HardwareTokenDetails), properties["Token"]);
        Assert.Equal(typeof(bool), properties["TokenRegistered"]);
        Assert.Equal(typeof(SigningReadinessStatus), properties["SigningReadiness"]);
        // The global signing-certificate selection contract is gone: the
        // snapshot carries no certificate-match state at all.
        Assert.DoesNotContain(properties.Keys, key => key.Contains("CertificateThumbprint"));
    }

    [Fact]
    public async Task GetWarningsAsync_NewContractTokenQueryFailure_EmitsStatusUnavailableInsteadOfModuleWarning()
    {
        var snapshot = HealthySnapshot with
        {
            Pkcs11Module = new Pkcs11ModuleStatus(Pkcs11ModuleState.Loaded, null, null),
            Token = new HardwareTokenDetails(
                HardwareTokenState.TokenQueryFailed,
                null,
                null,
                "PKCS#11 token information could not be queried."),
            TokenRegistered = true,
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "TOKEN_STATUS_UNAVAILABLE",
                "PKCS#11 token information could not be queried.")
        };

        var warnings = await CreateService(CreateMockProvider(snapshot)).GetWarningsAsync();

        Assert.Contains(warnings, warning => warning.Code == "TOKEN_STATUS_UNAVAILABLE");
        Assert.DoesNotContain(warnings, warning => warning.Code == "PKCS11_MODULE_MISSING_UNLOADABLE");
    }

    [Fact]
    public async Task GetWarningsAsync_NewContractUninitializedToken_EmitsNotDetectedWarning()
    {
        var snapshot = HealthySnapshot with
        {
            Pkcs11Module = new Pkcs11ModuleStatus(Pkcs11ModuleState.Loaded, null, null),
            Token = new HardwareTokenDetails(
                HardwareTokenState.TokenUninitialized,
                null,
                null,
                "No initialized PKCS#11 token is present."),
            TokenRegistered = true,
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "TOKEN_NOT_DETECTED",
                "No initialized PKCS#11 token is present.")
        };

        var warnings = await CreateService(CreateMockProvider(snapshot)).GetWarningsAsync();

        Assert.Contains(warnings, warning => warning.Code == "TOKEN_NOT_DETECTED");
    }

    [Fact]
    public async Task GetWarningsAsync_NewContractUnusableModule_EmitsPkcs11ModuleWarning()
    {
        var snapshot = HealthySnapshot with
        {
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.PresentButNotLoadable,
                Pkcs11ModuleFailureCode.InitializationFailed,
                "PKCS#11 module initialization failed."),
            Token = new HardwareTokenDetails(
                HardwareTokenState.NotQueried,
                null,
                null,
                "PKCS#11 module initialization failed."),
            TokenRegistered = true,
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "PKCS11_MODULE_MISSING_UNLOADABLE",
                "PKCS#11 module initialization failed.")
        };

        var warnings = await CreateService(CreateMockProvider(snapshot)).GetWarningsAsync();

        Assert.Contains(warnings, warning => warning.Code == "PKCS11_MODULE_MISSING_UNLOADABLE");
        Assert.DoesNotContain(warnings, warning => warning.Code == "TOKEN_NOT_DETECTED");
    }

    [Fact]
    public async Task GetWarningsAsync_DetectedTokenWithoutRegistration_EmitsNoTokenWarnings()
    {
        var snapshot = HealthySnapshot with { TokenRegistered = false };
        var warnings = await CreateService(CreateMockProvider(snapshot)).GetWarningsAsync();

        Assert.Empty(warnings);
    }

    [Fact]
    public async Task GetWarningsAsync_LoadedModuleWithoutTokenRegistration_DoesNotEmitNotConfiguredWarning()
    {
        // A loaded module without a DB token registration is a permission
        // concern, not broken worker configuration — "not configured" warning
        // noise must not appear.
        var snapshot = HealthySnapshot with
        {
            TokenRegistered = false,
            SigningReadiness = new SigningReadinessStatus(
                SigningReadinessState.Blocked,
                "TOKEN_NOT_CONFIGURED",
                "No signing token is registered.")
        };

        var warnings = await CreateService(CreateMockProvider(snapshot)).GetWarningsAsync();

        Assert.DoesNotContain(warnings, warning =>
            warning.Code is "TOKEN_NOT_REGISTERED" or "TOKEN_NOT_CONFIGURED");
    }

    [Fact]
    public async Task GetWarningsAsync_ConfiguredTokenWithMissingModule_EmitsNotConfiguredWarning()
    {
        // Token IS selected but the worker module is not configured — the
        // signing configuration is genuinely broken, so the warning must appear.
        var snapshot = HealthySnapshot with
        {
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.NotConfigured,
                null,
                "PKCS#11 module is unavailable."),
            Token = new HardwareTokenDetails(HardwareTokenState.NotQueried, null, null, null),
            TokenRegistered = true
        };

        var warnings = await CreateService(CreateMockProvider(snapshot)).GetWarningsAsync();

        Assert.Contains(warnings, warning => warning.Code == "TOKEN_NOT_CONFIGURED");
    }

    // ── Fallback (no provider) ─────────────────────────────────

    [Fact]
    public async Task GetWarningsAsync_WithoutTokenHealthProvider_EmitsOnlyTokenStatusUnavailable()
    {
        var service = CreateService(tokenHealth: null);

        var warnings = await service.GetWarningsAsync();

        // With no provider the only truthful statement is that token status
        // could not be determined.
        Assert.Contains(warnings, w =>
            w.Code == "TOKEN_STATUS_UNAVAILABLE"
            && w.Severity == HealthWarningSeverity.Warning);
        Assert.DoesNotContain(warnings, w => w.Code == "TOKEN_SOFT_LOCK_ADMIN_REVIEW");
        Assert.DoesNotContain(warnings, w => w.Code == "PIN_SECRET_MISSING");
        Assert.DoesNotContain(warnings, w => w.Code == "PKCS11_MODULE_MISSING_UNLOADABLE");
    }

    // ── Endpoint unreachable ───────────────────────────────────

    [Fact]
    public async Task GetWarningsAsync_EndpointUnreachable_EmitsTokenStatusUnavailableWarning()
    {
        var snapshot = HealthySnapshot with
        {
            EndpointReachable = false,
            UnreachableMessage = "Unable to reach token status endpoint."
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w =>
            w.Code == "TOKEN_STATUS_UNAVAILABLE"
            && w.Severity == HealthWarningSeverity.Warning);
        // Must NOT emit PIN/token/thumbprint warnings when unreachable
        Assert.DoesNotContain(warnings, w => w.Code == "PIN_SECRET_MISSING");
        Assert.DoesNotContain(warnings, w => w.Code == "PIN_PERMISSIONS_TOO_BROAD");
        Assert.DoesNotContain(warnings, w => w.Code == "TOKEN_NOT_DETECTED");
        Assert.DoesNotContain(warnings, w => w.Code == "CERT_THUMBPRINT_MISMATCH");
    }

    [Fact]
    public async Task GetWarningsAsync_ProviderThrows_EmitsTokenStatusUnavailableWarning()
    {
        var service = CreateService(CreateFailingProvider("Boom"));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w =>
            w.Code == "TOKEN_STATUS_UNAVAILABLE"
            && w.Severity == HealthWarningSeverity.Warning);
    }

    // ── PIN secret file ────────────────────────────────────────

    [Fact]
    public async Task GetWarningsAsync_PinNotConfigured_EmitsPinSecretMissing()
    {
        var snapshot = HealthySnapshot with
        {
            TokenRegistered = true,
            PinSecretFileConfigured = false,
            PinSecretFileExists = false,
            PinSecretFileReadable = false,
            PinSecretFileHasContent = false
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        var pinWarning = Assert.Single(warnings, w => w.Code == "PIN_SECRET_MISSING");
        Assert.Equal(HealthWarningSeverity.Critical, pinWarning.Severity);
    }

    [Fact]
    public async Task GetWarningsAsync_PinIssuesWithoutConfiguredToken_DoNotEmitPinWarnings()
    {
        // Owner scenario: token removed (selection cleared) — zeroized PIN
        // store must not produce misleading "PIN required" health warnings
        // while no token is configured.
        var snapshot = HealthySnapshot with
        {
            TokenRegistered = false,
            PinZeroized = true,
            PinStorageMode = "encrypted-blob",
            EncryptedPinBlobPresent = false
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w => w.Code == "PIN_REQUIRED_REENTRY");
        Assert.DoesNotContain(warnings, w => w.Code == "PIN_SECRET_MISSING");
    }

    [Fact]
    public async Task GetWarningsAsync_PinFileMissing_EmitsPinSecretMissing()
    {
        var snapshot = HealthySnapshot with
        {
            TokenRegistered = true,
            PinSecretFileConfigured = true,
            PinSecretFileExists = false,
            PinSecretFileReadable = false,
            PinSecretFileHasContent = false
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w =>
            w.Code == "PIN_SECRET_MISSING"
            && w.Severity == HealthWarningSeverity.Critical);
    }

    [Fact]
    public async Task GetWarningsAsync_PinNotReadable_EmitsPinSecretMissing()
    {
        var snapshot = HealthySnapshot with
        {
            TokenRegistered = true,
            PinSecretFileConfigured = true,
            PinSecretFileExists = true,
            PinSecretFileReadable = false,
            PinSecretFileHasContent = true
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w => w.Code == "PIN_SECRET_MISSING");
    }

    [Fact]
    public async Task GetWarningsAsync_PinFileEmpty_EmitsPinSecretMissing()
    {
        var snapshot = HealthySnapshot with
        {
            TokenRegistered = true,
            PinSecretFileConfigured = true,
            PinSecretFileExists = true,
            PinSecretFileReadable = true,
            PinSecretFileHasContent = false
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w => w.Code == "PIN_SECRET_MISSING");
    }

    [Fact]
    public async Task GetWarningsAsync_PinPermissionsTooBroad_EmitsWarning()
    {
        // File exists, readable, has content — but not owner-only
        var snapshot = HealthySnapshot with
        {
            TokenRegistered = true,
            PinSecretFileOwnerOnly = false
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        var pinWarning = Assert.Single(warnings, w => w.Code == "PIN_PERMISSIONS_TOO_BROAD");
        Assert.Equal(HealthWarningSeverity.Warning, pinWarning.Severity);
        Assert.Contains("permissions are too broad", pinWarning.Message, StringComparison.OrdinalIgnoreCase);
        // Must NOT also emit PIN_SECRET_MISSING when only permissions are too broad
        Assert.DoesNotContain(warnings, w => w.Code == "PIN_SECRET_MISSING");
    }

    // ── Token status ───────────────────────────────────────────

    [Fact]
    public async Task GetWarningsAsync_TokenNotDetected_EmitsWarning()
    {
        // A physical token is registered but the device is not detected.
        var snapshot = HealthySnapshot with
        {
            Status = HardwareTokenStatus.NotDetected,
            Token = new HardwareTokenDetails(
                HardwareTokenState.NoTokenPresent,
                null,
                null,
                "No PKCS#11 token is present in the configured module.")
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w =>
            w.Code == "TOKEN_NOT_DETECTED"
            && w.Severity == HealthWarningSeverity.Warning);
    }

    [Fact]
    public async Task GetWarningsAsync_TokenNotConfigured_EmitsCritical()
    {
        // No PKCS#11 module is resolved on the worker — the strongest config gap.
        var snapshot = HealthySnapshot with
        {
            Status = HardwareTokenStatus.NotConfigured,
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.NotConfigured,
                null,
                "PKCS#11 module is unavailable."),
            Token = new HardwareTokenDetails(
                HardwareTokenState.NotQueried,
                null,
                null,
                "PKCS#11 module is unavailable.")
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w =>
            w.Code == "TOKEN_NOT_CONFIGURED"
            && w.Severity == HealthWarningSeverity.Critical);
    }

    [Fact]
    public async Task GetWarningsAsync_TokenUnavailable_EmitsPkcs11Warning()
    {
        // The configured module exists but cannot be loaded.
        var snapshot = HealthySnapshot with
        {
            Status = HardwareTokenStatus.Unavailable,
            EndpointReachable = true, // endpoint reachable but token unavailable
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.PresentButNotLoadable,
                Pkcs11ModuleFailureCode.InitializationFailed,
                "PKCS#11 module initialization failed."),
            Token = new HardwareTokenDetails(
                HardwareTokenState.NotQueried,
                null,
                null,
                "PKCS#11 module initialization failed.")
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w =>
            w.Code == "PKCS11_MODULE_MISSING_UNLOADABLE"
            && w.Severity == HealthWarningSeverity.Critical);
    }

    [Fact]
    public async Task GetWarningsAsync_TokenDetectedHealthy_NoTokenStatusWarnings()
    {
        var service = CreateService(CreateMockProvider(HealthySnapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w =>
            w.Code == "TOKEN_NOT_DETECTED"
            || w.Code == "TOKEN_NOT_CONFIGURED"
            || w.Code == "PKCS11_MODULE_MISSING_UNLOADABLE");
    }

    // ── Certificate warnings ──────────────────────────────────

    [Fact]
    public async Task GetWarningsAsync_HealthWarningsNeverClaimCertificateProblems()
    {
        // Certificate choice belongs to the signing target (permission), not to
        // health: a fully detected token produces no certificate warning even
        // though the snapshot carries no certificate-selection state.
        var service = CreateService(CreateMockProvider(HealthySnapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w => w.Code.Contains("CERT", StringComparison.Ordinal));
        Assert.DoesNotContain(warnings, w => w.Code.Contains("THUMBPRINT", StringComparison.Ordinal));
    }

    [Fact]
    public async Task GetWarningsAsync_RegisteredTokenWithZeroizedPin_EmitsPinRequiredReentry()
    {
        var snapshot = HealthySnapshot with
        {
            PinZeroized = true,
            PinStorageMode = "encrypted-blob",
            EncryptedPinBlobPresent = false
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        var reentryWarning = Assert.Single(warnings, w => w.Code == "PIN_REQUIRED_REENTRY");
        Assert.Equal(HealthWarningSeverity.Critical, reentryWarning.Severity);
    }

    // ── Soft-locked keys ───────────────────────────────────────

    [Fact]
    public async Task GetWarningsAsync_SoftLockedSingle_EmitsCriticalWithCount()
    {
        var snapshot = HealthySnapshot with
        {
            SoftLockedKeyCount = 1
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        var lockWarning = Assert.Single(warnings, w => w.Code == "TOKEN_SOFT_LOCK_ADMIN_REVIEW");
        Assert.Equal(HealthWarningSeverity.Critical, lockWarning.Severity);
        Assert.Contains("1 signing token", lockWarning.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("is soft-locked", lockWarning.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetWarningsAsync_SoftLockedMultiple_EmitsCriticalWithCount()
    {
        var snapshot = HealthySnapshot with
        {
            SoftLockedKeyCount = 3
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        var lockWarning = Assert.Single(warnings, w => w.Code == "TOKEN_SOFT_LOCK_ADMIN_REVIEW");
        Assert.Contains("3 signing token", lockWarning.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("are soft-locked", lockWarning.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetWarningsAsync_NoSoftLocked_NoLockWarning()
    {
        var service = CreateService(CreateMockProvider(HealthySnapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w => w.Code == "TOKEN_SOFT_LOCK_ADMIN_REVIEW");
    }

    // ── Soft-locked keys still shown when endpoint unreachable ─

    [Fact]
    public async Task GetWarningsAsync_EndpointUnreachableButSoftLocked_EmitsBoth()
    {
        var snapshot = new TokenHealthSnapshot(
            Status: HardwareTokenStatus.Unavailable,
            PinSecretFileConfigured: false,
            PinSecretFileExists: false,
            PinSecretFileReadable: false,
            PinSecretFileOwnerOnly: false,
            PinSecretFileHasContent: false,
            SoftLockedKeyCount: 2,
            EndpointReachable: false,
            UnreachableMessage: "Worker status endpoint timed out.");
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w => w.Code == "TOKEN_STATUS_UNAVAILABLE");
        Assert.Contains(warnings, w => w.Code == "TOKEN_SOFT_LOCK_ADMIN_REVIEW");
        Assert.DoesNotContain(warnings, w => w.Code == "PIN_SECRET_MISSING");
    }

    // ── No static placeholders remain ─────────────────────────

    [Fact]
    public async Task GetWarningsAsync_WithTokenHealthProvider_EmitsNoStaticPlaceholderWarnings()
    {
        var service = CreateService(CreateMockProvider(HealthySnapshot));

        var warnings = await service.GetWarningsAsync();

        // All former static placeholders are gone — every remaining warning
        // is backed by real data (token, TLS, or DB-backed).
        foreach (var code in new[]
                 {
                     "SETUP_INCOMPLETE", "JSIGN_UNAVAILABLE", "TIMESTAMP_UNAVAILABLE",
                     "VERIFICATION_UNAVAILABLE", "HTTPS_URL_MISCONFIG", "ADMIN_MFA_SETUP_MISSING",
                     "NOOP_SCANNER_ACTIVE", "DEBUG_RETENTION_ENABLED", "WORKER_PRIVILEGED",
                     "API_CLIENT_IP_ALLOWLIST_MISSING", "OUTPUT_RETENTION_LONG",
                     "BREAK_GLASS_ADMIN_ENABLED", "SERVICE_RUNNING"
                 })
        {
            Assert.DoesNotContain(warnings, w => w.Code == code);
        }
    }

    // ── Signing-tool readiness (real worker data) ─────────────

    [Fact]
    public async Task GetWarningsAsync_ToolsUnavailable_EmitsCriticalToolWarnings()
    {
        var snapshot = HealthySnapshot with
        {
            JsignAvailable = false,
            VerificationAvailable = false,
            TimestampReachable = false
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w =>
            w.Code == "JSIGN_UNAVAILABLE" && w.Severity == HealthWarningSeverity.Critical);
        Assert.Contains(warnings, w =>
            w.Code == "VERIFICATION_UNAVAILABLE" && w.Severity == HealthWarningSeverity.Critical);
        Assert.Contains(warnings, w =>
            w.Code == "TIMESTAMP_UNAVAILABLE" && w.Severity == HealthWarningSeverity.Warning);
    }

    [Fact]
    public async Task GetWarningsAsync_ToolsAvailable_NoToolWarnings()
    {
        var service = CreateService(CreateMockProvider(HealthySnapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w => w.Code == "JSIGN_UNAVAILABLE");
        Assert.DoesNotContain(warnings, w => w.Code == "VERIFICATION_UNAVAILABLE");
        Assert.DoesNotContain(warnings, w => w.Code == "TIMESTAMP_UNAVAILABLE");
    }

    [Fact]
    public async Task GetWarningsAsync_RegisteredTokenWithoutTimestampAuthority_EmitsWarningNotConfiguredWarning()
    {
        var snapshot = HealthySnapshot with
        {
            TimestampUrl = null,
            TimestampReachable = false
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        var warning = Assert.Single(warnings);
        Assert.Equal("TIMESTAMP_NOT_CONFIGURED", warning.Code);
        Assert.Equal(HealthWarningSeverity.Warning, warning.Severity);
        Assert.Contains("not configured", warning.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetWarningsAsync_UnregisteredTokenDoesNotEmitTimestampWarning()
    {
        // TSA is not required until token enrollment.
        var snapshot = HealthySnapshot with
        {
            TokenRegistered = false,
            TimestampUrl = null,
            TimestampReachable = false,
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.NotConfigured,
                null,
                "No signing token is registered.")
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w =>
            w.Code is "TOKEN_NOT_REGISTERED" or "TOKEN_NOT_CONFIGURED");
        Assert.DoesNotContain(warnings, w => w.Code.StartsWith("TIMESTAMP_", StringComparison.Ordinal));
    }

    [Fact]
    public async Task GetWarningsAsync_UnregisteredTokenWithUnloadableModule_StillWarns()
    {
        var snapshot = HealthySnapshot with
        {
            Status = HardwareTokenStatus.Unavailable,
            TokenRegistered = false,
            Pkcs11Module = new Pkcs11ModuleStatus(
                Pkcs11ModuleState.PresentButNotLoadable,
                Pkcs11ModuleFailureCode.InitializationFailed,
                "PKCS#11 module initialization failed."),
            Token = new HardwareTokenDetails(
                HardwareTokenState.NotQueried,
                null,
                null,
                "PKCS#11 module initialization failed.")
        };

        var warnings = await CreateService(CreateMockProvider(snapshot)).GetWarningsAsync();

        Assert.Contains(warnings, warning => warning.Code == "PKCS11_MODULE_MISSING_UNLOADABLE");
        Assert.DoesNotContain(warnings, warning =>
            warning.Code is "TOKEN_NOT_REGISTERED" or "TOKEN_NOT_CONFIGURED");
    }

    [Fact]
    public async Task GetWarningsAsync_EndpointUnreachable_ToolWarningsSuppressed()
    {
        // Tool state is unknown when the endpoint is unreachable —
        // only TOKEN_STATUS_UNAVAILABLE should surface.
        var snapshot = HealthySnapshot with
        {
            EndpointReachable = false,
            UnreachableMessage = "Worker status endpoint timed out.",
            JsignAvailable = false,
            TimestampReachable = false
        };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.Contains(warnings, w => w.Code == "TOKEN_STATUS_UNAVAILABLE");
        Assert.DoesNotContain(warnings, w => w.Code == "JSIGN_UNAVAILABLE");
        Assert.DoesNotContain(warnings, w => w.Code == "TIMESTAMP_UNAVAILABLE");
    }

    // ── DB-backed warnings (real data) ────────────────────────

    [Fact]
    public async Task GetWarningsAsync_DebugRetentionEnabled_EmitsWarning()
    {
        var service = CreateService(
            CreateMockProvider(HealthySnapshot),
            dataProvider: new StubHealthWarningDataProvider(
                debugRetentionEnabled: true,
                apiClientWithoutAllowlist: false));

        var warnings = await service.GetWarningsAsync();

        var warning = Assert.Single(warnings, w => w.Code == "DEBUG_RETENTION_ENABLED");
        Assert.Equal(HealthWarningSeverity.Warning, warning.Severity);
    }

    [Fact]
    public async Task GetWarningsAsync_DebugRetentionDisabled_NoWarning()
    {
        var service = CreateService(
            CreateMockProvider(HealthySnapshot),
            dataProvider: new StubHealthWarningDataProvider(
                debugRetentionEnabled: false,
                apiClientWithoutAllowlist: false));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w => w.Code == "DEBUG_RETENTION_ENABLED");
    }

    [Fact]
    public async Task GetWarningsAsync_ApiClientWithoutAllowlist_EmitsWarning()
    {
        var service = CreateService(
            CreateMockProvider(HealthySnapshot),
            dataProvider: new StubHealthWarningDataProvider(
                debugRetentionEnabled: false,
                apiClientWithoutAllowlist: true));

        var warnings = await service.GetWarningsAsync();

        var warning = Assert.Single(warnings, w => w.Code == "API_CLIENT_IP_ALLOWLIST_MISSING");
        Assert.Equal(HealthWarningSeverity.Warning, warning.Severity);
    }

    [Fact]
    public async Task GetWarningsAsync_AllApiClientsAllowlisted_NoWarning()
    {
        var service = CreateService(
            CreateMockProvider(HealthySnapshot),
            dataProvider: new StubHealthWarningDataProvider(
                debugRetentionEnabled: false,
                apiClientWithoutAllowlist: false));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w => w.Code == "API_CLIENT_IP_ALLOWLIST_MISSING");
    }

    [Fact]
    public async Task GetWarningsAsync_WithoutDataProvider_NoDbBackedWarnings()
    {
        var service = CreateService(CreateMockProvider(HealthySnapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w => w.Code == "DEBUG_RETENTION_ENABLED");
        Assert.DoesNotContain(warnings, w => w.Code == "API_CLIENT_IP_ALLOWLIST_MISSING");
    }

    // ── Fully healthy token: no token warnings ─────────────────

    [Fact]
    public async Task GetWarningsAsync_FullyHealthy_NoTokenWarningsAtAll()
    {
        var service = CreateService(CreateMockProvider(HealthySnapshot));

        var warnings = await service.GetWarningsAsync();

        var tokenCodes = warnings
            .Where(w => w.Code.StartsWith("TOKEN_", StringComparison.Ordinal)
                     || w.Code == "PIN_SECRET_MISSING"
                     || w.Code == "PIN_PERMISSIONS_TOO_BROAD"
                     || w.Code == "CERT_THUMBPRINT_MISMATCH"
                     || w.Code == "PKCS11_MODULE_MISSING_UNLOADABLE")
            .ToList();

        Assert.Empty(tokenCodes);
    }

    // ── Multi-token (V1 readiness) ──────────────────────────────

    [Fact]
    public async Task GetWarningsAsync_TwoTokensWithDifferentIssues_EmitsTwoSeparateWarnings()
    {
        // Token A: PIN secret missing
        var snapshotA = HealthySnapshot with
        {
            PinSecretFileConfigured = false,
            PinSecretFileExists = false,
            PinSecretFileReadable = false,
            PinSecretFileHasContent = false,
            Token = new HardwareTokenDetails(HardwareTokenState.TokenPresent, "Token-A", "SN-A", null),
            Pkcs11Module = new Pkcs11ModuleStatus(Pkcs11ModuleState.Loaded, null, null),
            TokenRegistered = true
        };

        // Token B: device not detected
        var snapshotB = HealthySnapshot with
        {
            Token = new HardwareTokenDetails(
                HardwareTokenState.NoTokenPresent, "Token-B", "SN-B",
                "No PKCS#11 token is present in the configured module."),
            Pkcs11Module = new Pkcs11ModuleStatus(Pkcs11ModuleState.Loaded, null, null),
            TokenRegistered = true
        };

        var provider = new MultiTokenHealthProvider(new[] { snapshotA, snapshotB });
        var service = CreateService(provider);
        var warnings = await service.GetWarningsAsync();

        // Both warnings must appear, each keyed to its own token
        Assert.Contains(warnings, w => w.Code == "PIN_SECRET_MISSING");
        Assert.Contains(warnings, w =>
            w.Code == "TOKEN_NOT_DETECTED" && w.Message.Contains("[Token-B]", StringComparison.Ordinal));
    }

    [Fact]
    public async Task GetWarningsAsync_TwoTokensBothEndpointUnreachable_EmitsPerTokenUnreachableWarnings()
    {
        var snapshotA = HealthySnapshot with
        {
            EndpointReachable = false,
            UnreachableMessage = "Worker A timed out.",
            Token = new HardwareTokenDetails(HardwareTokenState.NotQueried, "Token-A", null, null),
            Pkcs11Module = new Pkcs11ModuleStatus(Pkcs11ModuleState.NotConfigured, null, null),
            TokenRegistered = true
        };

        var snapshotB = HealthySnapshot with
        {
            EndpointReachable = false,
            UnreachableMessage = "Worker B connection refused.",
            Token = new HardwareTokenDetails(HardwareTokenState.NotQueried, "Token-B", null, null),
            Pkcs11Module = new Pkcs11ModuleStatus(Pkcs11ModuleState.NotConfigured, null, null),
            TokenRegistered = true
        };

        var provider = new MultiTokenHealthProvider(new[] { snapshotA, snapshotB });
        var service = CreateService(provider);
        var warnings = await service.GetWarningsAsync();

        // Two separate TOKEN_STATUS_UNAVAILABLE warnings
        var unavailableWarnings = warnings.Where(w => w.Code == "TOKEN_STATUS_UNAVAILABLE").ToList();
        Assert.Equal(2, unavailableWarnings.Count);
    }

    [Fact]
    public async Task GetWarningsAsync_SingleTokenFlowUnchanged()
    {
        // Verify the single-token flow is identical to before the multi-token refactor.
        var snapshot = HealthySnapshot with
        {
            TokenRegistered = true,
            PinSecretFileConfigured = false,
            PinSecretFileExists = false,
            PinSecretFileReadable = false,
            PinSecretFileHasContent = false
        };

        var service = CreateService(CreateMockProvider(snapshot));
        var warnings = await service.GetWarningsAsync();

        // Single token with PIN missing — should still produce exactly the same codes
        Assert.Contains(warnings, w => w.Code == "PIN_SECRET_MISSING");
        Assert.DoesNotContain(warnings, w => w.Code == "CERT_THUMBPRINT_MISMATCH");
        Assert.DoesNotContain(warnings, w => w.Code == "TOKEN_SOFT_LOCK_ADMIN_REVIEW");
    }

    // ── Swap detection warning ──────────────────────────────────

    [Fact]
    public async Task GetWarningsAsync_SwapActive_EmitsSwapDetectedWarning()
    {
        var snapshot = HealthySnapshot with { SwapActive = true };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        var swapWarning = Assert.Single(warnings,
            w => w.Code == "SWAP_DETECTED");
        Assert.Equal(HealthWarningSeverity.Warning, swapWarning.Severity);
        Assert.Contains("swap", swapWarning.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task GetWarningsAsync_SwapInactive_NoSwapWarning()
    {
        var snapshot = HealthySnapshot with { SwapActive = false };
        var service = CreateService(CreateMockProvider(snapshot));

        var warnings = await service.GetWarningsAsync();

        Assert.DoesNotContain(warnings, w => w.Code == "SWAP_DETECTED");
    }

    // ── Stub implementations ───────────────────────────────────

    private sealed class StubTokenHealthProvider : ITokenHealthProvider
    {
        private readonly TokenHealthSnapshot _snapshot;

        public StubTokenHealthProvider(TokenHealthSnapshot snapshot)
        {
            _snapshot = snapshot;
        }

        public Task<IReadOnlyList<TokenHealthSnapshot>> GetTokenHealthAsync()
            => Task.FromResult<IReadOnlyList<TokenHealthSnapshot>>(new[] { _snapshot });
    }

    private sealed class FailingTokenHealthProvider : ITokenHealthProvider
    {
        private readonly Exception _exception;

        public FailingTokenHealthProvider(Exception exception)
        {
            _exception = exception;
        }

        public Task<IReadOnlyList<TokenHealthSnapshot>> GetTokenHealthAsync()
            => throw _exception;
    }

    private sealed class MultiTokenHealthProvider : ITokenHealthProvider
    {
        private readonly IReadOnlyList<TokenHealthSnapshot> _snapshots;

        public MultiTokenHealthProvider(IReadOnlyList<TokenHealthSnapshot> snapshots)
        {
            _snapshots = snapshots;
        }

        public Task<IReadOnlyList<TokenHealthSnapshot>> GetTokenHealthAsync()
            => Task.FromResult(_snapshots);
    }

    private sealed class StubHealthWarningDataProvider : IHealthWarningDataProvider
    {
        private readonly bool _debugRetentionEnabled;
        private readonly bool _apiClientWithoutAllowlist;

        public StubHealthWarningDataProvider(
            bool debugRetentionEnabled,
            bool apiClientWithoutAllowlist)
        {
            _debugRetentionEnabled = debugRetentionEnabled;
            _apiClientWithoutAllowlist = apiClientWithoutAllowlist;
        }

        public Task<bool> IsDebugRetentionEnabledAsync(
            CancellationToken cancellationToken = default)
            => Task.FromResult(_debugRetentionEnabled);

        public Task<bool> HasApiClientWithoutIpAllowlistAsync(
            CancellationToken cancellationToken = default)
            => Task.FromResult(_apiClientWithoutAllowlist);

        public Task<bool> HasInsecureLdapRealmAsync(
            CancellationToken cancellationToken = default)
            => Task.FromResult(false);
    }
}
