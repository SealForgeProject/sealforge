#pragma warning disable CS8618
#pragma warning disable CS1998
#pragma warning disable CA1416 // Validate platform compatibility — SetUnixFileMode is guarded by [UnixFact]

using System.Runtime.InteropServices;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Domain.Security;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

public class SensitiveDataSanitizerRedactionTests
{
    [Theory]
    [InlineData("password=supersecret123")]
    [InlineData("Password=Admin123!")]
    [InlineData("PASSWORD=myPass")]
    [InlineData("\"password\":\"secret123\"")]
    public void Sanitize_RedactsPasswordVariants(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("supersecret123", result);
        Assert.DoesNotContain("Admin123!", result);
        Assert.DoesNotContain("myPass", result);
        Assert.DoesNotContain("secret123", result);
    }

    [Theory]
    [InlineData("apiKey=sk-abc123def456")]
    [InlineData("api_key=sk-abc123def456")]
    [InlineData("apikey=sk-abc123def456")]
    [InlineData("ApiKey=sk-abc123def456")]
    [InlineData("API_KEY=sk-abc123def456")]
    public void Sanitize_RedactsApiKeyVariants(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sk-abc123def456", result);
    }

    [Theory]
    [InlineData("recoveryCode=ABCD-EFGH-IJKL")]
    [InlineData("RecoveryCode=ABCD-EFGH-IJKL")]
    public void Sanitize_RedactsRecoveryCode(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ABCD-EFGH-IJKL", result);
    }

    [Theory]
    [InlineData("setupCode=SETUP123")]
    [InlineData("SetupCode=SETUP123")]
    public void Sanitize_RedactsSetupCode(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("SETUP123", result);
    }

    [Theory]
    [InlineData("totpSecret=JBSWY3DPEHPK3PXP")]
    [InlineData("TotpSecret=JBSWY3DPEHPK3PXP")]
    public void Sanitize_RedactsTotpSecret(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("JBSWY3DPEHPK3PXP", result);
    }

    [Theory]
    [InlineData("bindSecret=bind-secret-value")]
    [InlineData("BindSecret=bind-secret-value")]
    public void Sanitize_RedactsBindSecret(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("bind-secret-value", result);
    }

    [Theory]
    [InlineData("plaintextCode=PLAIN-123")]
    [InlineData("PlaintextCode=PLAIN-123")]
    public void Sanitize_RedactsPlaintextCode(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("PLAIN-123", result);
    }

    [Theory]
    [InlineData("tokenPin=123456")]
    [InlineData("tokenpin=123456")]
    [InlineData("TokenPin=123456")]
    public void Sanitize_RedactsTokenPin(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("123456", result);
    }

    [Theory]
    [InlineData("pin=9999")]
    [InlineData("Pin=9999")]
    [InlineData("PIN=9999")]
    public void Sanitize_RedactsPin(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("9999", result);
    }

    [Theory]
    [InlineData("secret=my-secret-value")]
    [InlineData("Secret=my-secret-value")]
    public void Sanitize_RedactsSecret(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("my-secret-value", result);
    }

    [Theory]
    [InlineData("privateKey=-----BEGIN RSA PRIVATE KEY-----")]
    [InlineData("PrivateKey=-----BEGIN RSA PRIVATE KEY-----")]
    public void Sanitize_RedactsPrivateKey(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("BEGIN RSA PRIVATE KEY", result);
    }

    [Theory]
    [InlineData("fileContent=base64encodedcontenthere")]
    [InlineData("FileContent=base64encodedcontenthere")]
    public void Sanitize_RedactsFileContent(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("base64encodedcontenthere", result);
    }

    [Theory]
    [InlineData("requestBody={\"user\":\"admin\"}")]
    [InlineData("RequestBody={\"user\":\"admin\"}")]
    public void Sanitize_RedactsRequestBody(string input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("{\"user\":\"admin\"}", result);
    }

    [Theory]
    [InlineData("--storepass mysecretpin", "mysecretpin")]
    [InlineData("--storepass=mysecretpin", "mysecretpin")]
    [InlineData("--storepass 12345678", "12345678")]
    public void Sanitize_RedactsStorePassArgument(string input, string secretValue)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(secretValue, result);
    }

    [Fact]
    public void Sanitize_StorePassFileReference_StillRedacts()
    {
        var input = "--storepass file:/run/secrets/token_pin";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("/run/secrets/token_pin", result);
    }

    [Fact]
    public void Sanitize_MultipleFields_AllRedacted()
    {
        var input = "apiKey=sk-123, password=supersecret, tokenPin=9999, --storepass mypass";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.DoesNotContain("sk-123", result);
        Assert.DoesNotContain("supersecret", result);
        Assert.DoesNotContain("9999", result);
        Assert.DoesNotContain("mypass", result);
    }

    [Fact]
    public void Sanitize_AllSecretKeywords_AllRedacted()
    {
        var input = string.Join(" ",
            "password=p1", "apiKey=ak1", "recoveryCode=rc1", "setupCode=sc1",
            "totpSecret=ts1", "bindSecret=bs1", "plaintextCode=pc1",
            "tokenPin=tp1", "pin=pin1", "secret=s1",
            "privateKey=pk1", "fileContent=fc1", "requestBody=rb1",
            "--storepass sp1");
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sanitize_ColonSeparator_Redacted()
    {
        var input = "password: supersecret, apiKey: sk-abc, tokenPin: 9999";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("supersecret", result);
        Assert.DoesNotContain("sk-abc", result);
        Assert.DoesNotContain("9999", result);
    }

    [Fact]
    public void Sanitize_JsonStyleKeys_Redacted()
    {
        var input = "{\"password\": \"pwd123\", \"apiKey\": \"key456\", \"tokenPin\": \"pin789\"}";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.DoesNotContain("pwd123", result);
        Assert.DoesNotContain("key456", result);
        Assert.DoesNotContain("pin789", result);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Sanitize_NullOrWhitespace_ReturnsEmpty(string? input)
    {
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Equal(string.Empty, result);
    }

    [Fact]
    public void Sanitize_NoSensitiveData_ReturnsOriginal()
    {
        var input = "username=john, role=admin, status=active, jobId=abc-123";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Equal(input, result);
        Assert.DoesNotContain("[REDACTED]", result);
    }

    [Fact]
    public void Sanitize_PlainTextNoKeys_ReturnsUnchanged()
    {
        var input = "File signed successfully. Duration: 1500ms. Artifact: test.exe";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Equal(input, result);
        Assert.DoesNotContain("[REDACTED]", result);
    }

    [Fact]
    public void Sanitize_PinInsideLongerWord()
    {
        var input = "spin=value";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sanitize_KeyAloneWithoutValue()
    {
        var input = "password";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Equal("password", result);
    }

    [Fact]
    public void Sanitize_ApiKeyWithEqualsInValue()
    {
        var input = "apiKey=value=with=equals";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SanitizeNullable_ReturnsNullForNull()
    {
        var result = SensitiveDataSanitizer.SanitizeNullable(null);
        Assert.Null(result);
    }

    [Fact]
    public void SanitizeNullable_RedactsForNonNull()
    {
        var result = SensitiveDataSanitizer.SanitizeNullable("password=test123");
        Assert.Contains("[REDACTED]", result!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("test123", result);
    }

    [Fact]
    public void Sanitize_Pkcs11SessionError_RedactsTokenPin()
    {
        var input = "PKCS#11 tokenPin=fake-test-pin session error: CKR_PIN_LOCKED";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.DoesNotContain("fake-test-pin", result);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("CKR_PIN_LOCKED", result);
    }

    [Fact]
    public void Sanitize_JsignCommandDoesNotLeakPin()
    {
        var input = "--keystore /usr/lib/libpkcs11.so --storetype PKCS11 --alias ABC123 --tsaurl http://tsa --storepass mysecretpin file.exe";
        var result = SensitiveDataSanitizer.Sanitize(input);
        Assert.DoesNotContain("mysecretpin", result);
        Assert.Contains("[REDACTED]", result, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("--keystore", result);
        Assert.Contains("PKCS11", result);
        Assert.Contains("file.exe", result);
    }

    [Fact]
    public void SanitizeDiagnosticOutput_RemovesPathsSecretsAndCertificateIdentity()
    {
        var input = string.Join('\n',
            "Subject: CN=Semih Kiroglu <semih@example.test>",
            "artifact=/var/lib/sealforge/artifacts/customer.exe",
            "password=should-not-leak",
            "error 20 at 0 depth lookup: unable to get local issuer certificate");

        var result = SensitiveDataSanitizer.SanitizeDiagnosticOutput(input);

        Assert.Contains("[REDACTED_CERTIFICATE_IDENTITY]", result, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", result, StringComparison.Ordinal);
        Assert.Contains("unable to get local issuer certificate", result, StringComparison.Ordinal);
        Assert.DoesNotContain("Semih Kiroglu", result, StringComparison.Ordinal);
        Assert.DoesNotContain("semih@example.test", result, StringComparison.Ordinal);
        Assert.DoesNotContain("/var/lib/sealforge/artifacts/customer.exe", result, StringComparison.Ordinal);
        Assert.DoesNotContain("should-not-leak", result, StringComparison.Ordinal);
    }
}

public class AuditEventSanitizeFieldsTests
{
    [Fact]
    public void SanitizeFields_RemovesAllProhibitedFields()
    {
        var fields = new Dictionary<string, object?>
        {
            ["userId"] = Guid.NewGuid(),
            ["password"] = "secret-pass",
            ["apiKey"] = "sk-abc",
            ["recoveryCode"] = "RC-123",
            ["setupCode"] = "SETUP-456",
            ["totpSecret"] = "TOTP-SECRET",
            ["bindSecret"] = "bind-val",
            ["plaintextCode"] = "plain-789",
            ["tokenPin"] = "9999",
            ["pin"] = "1234",
            ["secret"] = "my-secret",
            ["privateKey"] = "RSA-KEY",
            ["fileContent"] = "base64data",
            ["requestBody"] = "{\"data\":\"val\"}",
            ["safeField"] = "safe-value"
        };
        var result = AuditEvent.SanitizeFields(fields);

        Assert.False(result.ContainsKey("password"));
        Assert.False(result.ContainsKey("apiKey"));
        Assert.False(result.ContainsKey("recoveryCode"));
        Assert.False(result.ContainsKey("setupCode"));
        Assert.False(result.ContainsKey("totpSecret"));
        Assert.False(result.ContainsKey("bindSecret"));
        Assert.False(result.ContainsKey("plaintextCode"));
        Assert.False(result.ContainsKey("tokenPin"));
        Assert.False(result.ContainsKey("pin"));
        Assert.False(result.ContainsKey("secret"));
        Assert.False(result.ContainsKey("privateKey"));
        Assert.False(result.ContainsKey("fileContent"));
        Assert.False(result.ContainsKey("requestBody"));
        Assert.True(result.ContainsKey("userId"));
        Assert.True(result.ContainsKey("safeField"));
        Assert.Equal("safe-value", result["safeField"]);
    }

    [Fact]
    public void SanitizeFields_EmptyDictionary_ReturnsEmpty()
    {
        var result = AuditEvent.SanitizeFields(new Dictionary<string, object?>());
        Assert.Empty(result);
    }

    [Fact]
    public void SanitizeFields_CaseInsensitiveMatching()
    {
        var fields = new Dictionary<string, object?>
        {
            ["Password"] = "pass1",
            ["APIKEY"] = "key1",
            ["TokenPin"] = "pin1"
        };
        var result = AuditEvent.SanitizeFields(fields);
        Assert.False(result.ContainsKey("Password"));
        Assert.False(result.ContainsKey("APIKEY"));
        Assert.False(result.ContainsKey("TokenPin"));
    }

    [Fact]
    public void SanitizeFields_SnakeCaseProhibited()
    {
        var fields = new Dictionary<string, object?>
        {
            ["api_key"] = "key-val",
            ["apiKey"] = "key-val2",
            ["token_pin"] = "pin-val",
            ["safe_field"] = "safe"
        };
        var result = AuditEvent.SanitizeFields(fields);
        Assert.False(result.ContainsKey("apiKey"));
        Assert.True(result.ContainsKey("safe_field"));
        var removedCount = new[] { "api_key", "apiKey", "token_pin" }.Count(k => !result.ContainsKey(k));
        Assert.True(removedCount == 3, $"Expected 3 removed, got {removedCount}");
    }

    [Fact]
    public void SanitizeFields_AllowsNonProhibited()
    {
        var fields = new Dictionary<string, object?>
        {
            ["eventType"] = "SignSuccess",
            ["jobId"] = Guid.NewGuid().ToString(),
            ["durationMs"] = 1500,
            ["artifactName"] = "test.exe",
            ["algorithm"] = "SHA256"
        };
        var result = AuditEvent.SanitizeFields(fields);
        Assert.Equal(fields.Count, result.Count);
        Assert.True(result.ContainsKey("eventType"));
        Assert.True(result.ContainsKey("jobId"));
    }
}

public class JsignCommandBuilderPinSecurityTests
{
    private const string GeneratedConfigPath = "/run/secrets/sealforge/generated-pkcs11.cfg";
    private const string ValidatedAlias = "token-certificate-label";

    private static readonly JsignOptions DefaultOptions = new()
    {
        ExecutablePath = "/usr/local/bin/jsign",
        Pkcs11ModulePath = TestModulePaths.Existing,
        Pkcs11Slot = "0",
        Pkcs11ConfigPath = GeneratedConfigPath,
        PinSecretFilePath = "/run/secrets/token_pin",
        TimestampUrl = "http://timestamp.digicert.com"
    };

    private static SealForge.Application.Dtos.SigningTarget Target => new(
        RegisteredTokenId: Guid.NewGuid(),
        TokenCertificateId: Guid.NewGuid(),
        ModulePath: TestModulePaths.Existing,
        SlotId: 7,
        TokenSerial: "TOKEN-SERIAL-1",
        TokenManufacturer: "Vendor",
        CertificateThumbprint: new string('A', 40),
        CertificateFingerprint: new string('B', 64),
        CertificateLabel: "database-copy-label",
        KeyId: "A1B2");

    private static IReadOnlyList<string> BuildArgs(JsignOptions options)
        => new JsignCommandBuilder().BuildSignArgs("test.exe", ArtifactType.Exe, Target, ValidatedAlias, options);

    [Fact]
    public void BuildSignArgs_UsesFilePrefix()
    {
        var args = BuildArgs(DefaultOptions);
        Assert.Contains("--storepass", args);
        Assert.Contains(args, argument => argument.StartsWith("file:", StringComparison.Ordinal));
    }

    [Fact]
    public void BuildSignArgs_NeverContainsRawPin()
    {
        var args = BuildArgs(DefaultOptions);
        Assert.DoesNotContain("123456", args);
        Assert.DoesNotContain("mypin", args);
        var storePassIndex = args.ToList().IndexOf("--storepass");
        if (storePassIndex >= 0)
            Assert.StartsWith("file:", args[storePassIndex + 1]);
    }

    [Fact]
    public void BuildSignArgs_NoPinSecretFilePath_NoStorePass()
    {
        var options = new JsignOptions
        {
            ExecutablePath = "/usr/local/bin/jsign",
            Pkcs11ModulePath = TestModulePaths.Existing,
            Pkcs11Slot = "0",
            Pkcs11ConfigPath = GeneratedConfigPath,
            PinSecretFilePath = null,
            TimestampUrl = "http://timestamp.digicert.com"
        };
        var args = BuildArgs(options);
        Assert.DoesNotContain("--storepass", args);
        Assert.DoesNotContain(args, argument => argument.StartsWith("file:", StringComparison.Ordinal));
    }

    [Fact]
    public void BuildSignArgs_EmptyPinSecretFilePath_NoStorePass()
    {
        var options = new JsignOptions
        {
            ExecutablePath = "/usr/local/bin/jsign",
            Pkcs11ModulePath = TestModulePaths.Existing,
            Pkcs11Slot = "0",
            Pkcs11ConfigPath = GeneratedConfigPath,
            PinSecretFilePath = "",
            TimestampUrl = "http://timestamp.digicert.com"
        };
        var args = BuildArgs(options);
        Assert.DoesNotContain("--storepass", args);
    }

    [Fact]
    public void AuthenticodeVerificationOptions_DoesNotContainPinReference()
    {
        var propertyNames = typeof(AuthenticodeVerificationOptions)
            .GetProperties()
            .Select(property => property.Name);

        Assert.DoesNotContain(propertyNames, name =>
            name.Contains("pin", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void BuildSignProcess_NeverContainsRawPin()
    {
        var process = new JsignCommandBuilder()
            .BuildSignProcess("test.exe", ArtifactType.Exe, Target, ValidatedAlias, DefaultOptions);

        Assert.DoesNotContain("123456", process.ArgumentList);
    }

    [Fact]
    public void BuildSignArgs_WithoutTimestampUrl_OmitsTsaurl()
    {
        var options = new JsignOptions
        {
            ExecutablePath = "/usr/local/bin/jsign",
            Pkcs11ModulePath = TestModulePaths.Existing,
            Pkcs11Slot = "0",
            Pkcs11ConfigPath = GeneratedConfigPath,
            PinSecretFilePath = "/run/secrets/token_pin",
            TimestampUrl = null
        };
        var args = BuildArgs(options);
        Assert.DoesNotContain("--tsaurl", args);
    }
}

public class SanitizationIdempotencyTests
{
    [Fact]
    public void Sanitize_Idempotent()
    {
        var first = SensitiveDataSanitizer.Sanitize("password=secret123");
        var second = SensitiveDataSanitizer.Sanitize(first);
        Assert.Equal(first, second);
    }

    [Fact]
    public void Sanitize_AlreadyRedacted_StaysSame()
    {
        var input = "[REDACTED] something [REDACTED]";
        Assert.Equal(input, SensitiveDataSanitizer.Sanitize(input));
    }

    [Fact]
    public void AuditEvent_Sanitize_Idempotent()
    {
        var ae = new AuditEvent("Test", "password=secret123");
        var first = ae.SanitizedData;
        ae.Sanitize();
        Assert.Equal(first, ae.SanitizedData);
    }

    [Fact]
    public void AuditEvent_Constructor_SanitizesAutomatically()
    {
        var ae = new AuditEvent("Security", "apiKey=sk-abc, password=supersecret");
        Assert.Contains("[REDACTED]", ae.SanitizedData, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sk-abc", ae.SanitizedData);
        Assert.DoesNotContain("supersecret", ae.SanitizedData);
    }

    [Fact]
    public void AuditEvent_Resanitize_AfterUpdate()
    {
        var ae = new AuditEvent("Security", "safe=value");
        typeof(AuditEvent).GetProperty("SanitizedData")!.SetValue(ae, "password=new-secret-value");
        ae.Sanitize();
        Assert.Contains("[REDACTED]", ae.SanitizedData, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("new-secret-value", ae.SanitizedData);
    }
}
