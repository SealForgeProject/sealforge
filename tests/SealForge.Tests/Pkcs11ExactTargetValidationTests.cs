#pragma warning disable CA1416 // This test file is guarded by UnixFact / SoftHSM availability.

using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Pkcs11Probe;
using SealForge.Tests.Infrastructure.SoftHsm;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>
/// Native exact-target validation tests: one token, many certificates, and a
/// per-permission target that must match slot, serial, manufacturer, DER hash
/// and CKA_ID exactly. Every mismatch fails closed.
/// </summary>
[Collection("SoftHsmColl")]
public sealed class Pkcs11ExactTargetValidationTests : IAsyncLifetime
{
    private SoftHsmPkcs11TestToken _token = null!;
    private SoftHsmTestCertificate _codeSigning = null!;
    private SoftHsmTestCertificate _serverAuth = null!;
    private string _pinLeaseRoot = null!;

    public async Task InitializeAsync()
    {
        if (!SoftHsmPkcs11TestToken.IsAvailable())
            throw new InvalidOperationException("SoftHSM is required for the native PKCS#11 test set.");

        _token = await SoftHsmPkcs11TestToken.CreateAsync();
        _codeSigning = _token.AddCertificate(
            "sf-code-signing", RandomNumberGenerator.GetBytes(8), "sf-code-signing");
        _serverAuth = _token.AddCertificate(
            "sf-server-auth", RandomNumberGenerator.GetBytes(8), "sf-server-auth", codeSigningEku: false);
        _pinLeaseRoot = Directory.CreateTempSubdirectory("sealforge-native-key-access-").FullName;
    }

    public async Task DisposeAsync()
    {
        await _token.DisposeAsync();
        TryDelete(_pinLeaseRoot);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WithExactTarget_ValidatesAndResolvesTokenAlias()
    {
        using var store = CreatePinStore(_pinLeaseRoot, _token.TokenPin);

        var result = await new Pkcs11KeyAccessProvider(store)
            .SelectKeyAsync(Target(_codeSigning));

        Assert.True(result.Success, result.Message);
        Assert.Equal(_codeSigning.CkaIdHex, result.KeyId);
        Assert.Equal(_codeSigning.Label, result.CertificateLabel);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WithUnchangedIneligibleCertificate_FailsClosedAndExplainsEku()
    {
        // The server-auth certificate is readable and enrolled, but not eligible.
        using var store = CreatePinStore(_pinLeaseRoot, _token.TokenPin);

        var result = await new Pkcs11KeyAccessProvider(store)
            .SelectKeyAsync(Target(_serverAuth));

        Assert.False(result.Success);
        Assert.Contains("code-signing eligible", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WithUnknownFingerprint_DoesNotFallBackToAnotherCertificate()
    {
        using var store = CreatePinStore(_pinLeaseRoot, _token.TokenPin);

        var tampered = Target(_codeSigning) with
        {
            CertificateFingerprint = FlipLastHexDigit(_codeSigning.Sha256Fingerprint)
        };

        var result = await new Pkcs11KeyAccessProvider(store).SelectKeyAsync(tampered);

        Assert.False(result.Success);
        Assert.Contains("not present", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WithMismatchedThumbprintForTheAuthorizedCertificate_FailsClosed()
    {
        using var store = CreatePinStore(_pinLeaseRoot, _token.TokenPin);

        // The authorized fingerprint resolves to a real certificate, but the
        // SHA-1 display thumbprint belongs to a different certificate.
        var tampered = Target(_serverAuth) with
        {
            CertificateThumbprint = _codeSigning.Sha1Thumbprint
        };

        var result = await new Pkcs11KeyAccessProvider(store).SelectKeyAsync(tampered);

        Assert.False(result.Success);
        Assert.Contains("SHA-1", result.Message, StringComparison.Ordinal);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WithWrongKeyId_FailsClosed()
    {
        using var store = CreatePinStore(_pinLeaseRoot, _token.TokenPin);

        var tampered = Target(_codeSigning) with { KeyId = _serverAuth.CkaIdHex };

        var result = await new Pkcs11KeyAccessProvider(store).SelectKeyAsync(tampered);

        Assert.False(result.Success);
        Assert.Contains("CKA_ID", result.Message, StringComparison.Ordinal);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WithWrongSerial_FailsClosed()
    {
        using var store = CreatePinStore(_pinLeaseRoot, _token.TokenPin);

        var tampered = Target(_codeSigning) with { TokenSerial = "0000000000000000" };

        var result = await new Pkcs11KeyAccessProvider(store).SelectKeyAsync(tampered);

        Assert.False(result.Success);
        Assert.Null(result.KeyId);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WithWrongManufacturer_FailsClosed()
    {
        using var store = CreatePinStore(_pinLeaseRoot, _token.TokenPin);

        var tampered = Target(_codeSigning) with { TokenManufacturer = "Other Vendor" };

        var result = await new Pkcs11KeyAccessProvider(store).SelectKeyAsync(tampered);

        Assert.False(result.Success);
        Assert.Null(result.KeyId);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WithMissingModulePath_FailsClosed()
    {
        using var store = CreatePinStore(_pinLeaseRoot, _token.TokenPin);

        var missingModule = Path.Combine(_pinLeaseRoot, "not-a-pkcs11-module.so");
        var tampered = Target(_codeSigning) with { ModulePath = missingModule };

        var result = await new Pkcs11KeyAccessProvider(store).SelectKeyAsync(tampered);

        Assert.False(result.Success);
        Assert.Contains("module", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WithEmptyPinStore_FailsClosedWithoutTokenAccess()
    {
        using var store = CreatePinStore(_pinLeaseRoot, pin: null);

        var result = await new Pkcs11KeyAccessProvider(store).SelectKeyAsync(Target(_codeSigning));

        Assert.False(result.Success);
        Assert.Contains("PIN", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [SoftHsmFact]
    public void Provider_DoesNotAcceptAnyGlobalSelectionInput()
    {
        // No JsignOptions, selector, subject or environment input may exist on
        // the provider: the authorized target is the only key selection input.
        var parameters = typeof(Pkcs11KeyAccessProvider)
            .GetConstructors()
            .SelectMany(constructor => constructor.GetParameters())
            .Select(parameter => parameter.ParameterType)
            .ToArray();

        Assert.Equal(new[] { typeof(ISecretFileLeaseProvider) }, parameters);
    }

    [SoftHsmFact]
    public async Task OpenSigningSessionAsync_SignsWithSingleHashAndVerifiesWithCertificateKey()
    {
        using var store = CreatePinStore(_pinLeaseRoot, _token.TokenPin);
        var provider = new Pkcs11KeyAccessProvider(store);
        var target = Target(_codeSigning);
        var opened = await provider.OpenSigningSessionAsync(target);

        Assert.True(opened.Success, opened.Message);
        Assert.NotNull(opened.Session);
        await using var session = opened.Session!;
        var data = System.Text.Encoding.UTF8.GetBytes("vsto canli oturum imza testi");
        var signature = session.SignSha256RsaPkcs(data);
        using var certificate = X509CertificateLoader.LoadCertificate(_codeSigning.Der);
        using var rsa = certificate.GetRSAPublicKey();
        Assert.NotNull(rsa);
        Assert.True(rsa!.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [SoftHsmFact]
    public async Task TokenSlotChildProcess_InventoriesEveryReadableCertificateWithActualDerAndKeyId()
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "dotnet",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add(typeof(Pkcs11KeyAccessProvider).Assembly.Location);
        startInfo.ArgumentList.Add("--pkcs11-token-slots-child");
        startInfo.ArgumentList.Add(_token.ModulePath);
        startInfo.Environment["SOFTHSM2_CONF"] = _token.ConfigurationPath;

        using var process = new Process { StartInfo = startInfo };
        process.Start();
        var standardOutputTask = process.StandardOutput.ReadToEndAsync();
        var standardErrorTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var standardOutput = await standardOutputTask;
        var standardError = await standardErrorTask;

        Assert.True(
            process.ExitCode == 0,
            $"PKCS#11 token-slot child failed: {standardOutput}{standardError}");

        var response = System.Text.Json.JsonSerializer.Deserialize<Pkcs11ChildScanResponse>(
            standardOutput,
            new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
        Assert.NotNull(response);
        Assert.True(response!.Loaded);

        // SoftHSM also reports its uninitialized slot; select the test token by serial.
        var token = Assert.Single(
            response.Tokens, candidate => string.Equals(candidate.Serial, _token.TokenSerial, StringComparison.Ordinal));
        Assert.NotNull(token.Certificates);
        // Both readable certificates are inventoried, including the one that is
        // not code-signing eligible: detection is not eligibility.
        Assert.Equal(2, token.Certificates!.Count);
        foreach (var fixtureCertificate in new[] { _codeSigning, _serverAuth })
        {
            var entry = Assert.Single(
                token.Certificates,
                certificate => string.Equals(certificate.Thumbprint, fixtureCertificate.Sha1Thumbprint, StringComparison.OrdinalIgnoreCase));
            Assert.Equal(fixtureCertificate.Label, entry.Label);
            Assert.Equal(fixtureCertificate.CkaIdHex, entry.KeyId);
            Assert.NotNull(entry.Der);
            Assert.Equal(
                fixtureCertificate.Sha256Fingerprint,
                Convert.ToHexString(SHA256.HashData(entry.Der!)),
                ignoreCase: true);
            Assert.Null(entry.Error);
        }
    }

    [SoftHsmFact]
    public async Task ProbeChildProcess_WithExactTarget_ValidatesAuthorizedCertificate()
    {
        var targetFile = Path.Combine(_pinLeaseRoot, "target.json");
        await File.WriteAllTextAsync(
            targetFile,
            System.Text.Json.JsonSerializer.Serialize(
                Target(_codeSigning),
                new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)));

        var startInfo = new ProcessStartInfo
        {
            FileName = "dotnet",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add(typeof(Pkcs11ProbeMarker).Assembly.Location);
        var physicalModule = new FileInfo(_token.ModulePath).ResolveLinkTarget(returnFinalTarget: true)?.FullName
            ?? _token.ModulePath;
        var physicalModuleDirectory = Path.GetDirectoryName(physicalModule);
        if (!string.IsNullOrWhiteSpace(physicalModuleDirectory))
        {
            startInfo.ArgumentList.Add("--trusted-root");
            startInfo.ArgumentList.Add(physicalModuleDirectory);
        }
        startInfo.ArgumentList.Add("--target");
        startInfo.ArgumentList.Add(targetFile);
        startInfo.ArgumentList.Add(_token.TokenPin);
        startInfo.Environment["SOFTHSM2_CONF"] = _token.ConfigurationPath;

        using var process = new Process { StartInfo = startInfo };
        process.Start();
        var standardOutputTask = process.StandardOutput.ReadToEndAsync();
        var standardErrorTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var standardOutput = await standardOutputTask;
        var standardError = await standardErrorTask;

        Assert.True(
            process.ExitCode == 0,
            $"PKCS#11 target probe failed: {standardOutput}{standardError}");
        Assert.Contains(_codeSigning.CkaIdHex, standardOutput, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(_codeSigning.Label, standardOutput, StringComparison.Ordinal);
    }

    private static string FlipLastHexDigit(string hex)
        => hex[..^1] + (hex[^1] == 'A' ? 'B' : 'A');

    private SigningTarget Target(SoftHsmTestCertificate certificate) => new(
        RegisteredTokenId: Guid.NewGuid(),
        TokenCertificateId: Guid.NewGuid(),
        ModulePath: _token.ModulePath,
        SlotId: _token.SlotId,
        TokenSerial: _token.TokenSerial,
        TokenManufacturer: _token.TokenManufacturer,
        CertificateThumbprint: certificate.Sha1Thumbprint,
        CertificateFingerprint: certificate.Sha256Fingerprint,
        CertificateLabel: certificate.Label,
        KeyId: certificate.CkaIdHex);

    internal static EncryptedPinStore CreatePinStore(string root, string? pin)
    {
        var store = new EncryptedPinStore(new EncryptedPinStoreOptions
        {
            BlobPath = Path.Combine(root, Guid.NewGuid().ToString("N"), "pin", "encrypted-pin.blob"),
            LeaseDirectory = Path.Combine(root, Guid.NewGuid().ToString("N"), "leases")
        });

        if (pin is not null)
            store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, pin)).GetAwaiter().GetResult();

        return store;
    }

    internal static EncryptedPinBlob Encrypt(PinPublicKeyResponse publicKey, string pin)
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(
            Convert.FromBase64String(publicKey.PublicKeySpkiBase64),
            out _);

        var aesKey = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = System.Text.Encoding.UTF8.GetBytes(pin);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        try
        {
            using var aes = new AesGcm(aesKey, 16);
            aes.Encrypt(nonce, plaintext, ciphertext, tag);
            var authenticatedCiphertext = new byte[ciphertext.Length + tag.Length];
            Buffer.BlockCopy(ciphertext, 0, authenticatedCiphertext, 0, ciphertext.Length);
            Buffer.BlockCopy(tag, 0, authenticatedCiphertext, ciphertext.Length, tag.Length);
            return new EncryptedPinBlob(
                publicKey.KeyId,
                Convert.ToBase64String(rsa.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256)),
                Convert.ToBase64String(nonce),
                Convert.ToBase64String(authenticatedCiphertext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aesKey);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(ciphertext);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    internal static void TryDelete(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch (IOException)
        {
            // Best effort; the directory lives under the temp root.
        }
    }
}

/// <summary>
/// Two signing keys sharing one CKA_LABEL make Jsign's alias selection
/// ambiguous: the provider must refuse instead of signing with either key.
/// </summary>
[Collection("SoftHsmColl")]
public sealed class Pkcs11AliasAmbiguityTests : IAsyncLifetime
{
    private SoftHsmPkcs11TestToken _token = null!;
    private SoftHsmTestCertificate _first = null!;
    private string _root = null!;

    public async Task InitializeAsync()
    {
        if (!SoftHsmPkcs11TestToken.IsAvailable())
            throw new InvalidOperationException("SoftHSM is required for the native PKCS#11 test set.");

        _token = await SoftHsmPkcs11TestToken.CreateAsync();
        _first = _token.AddCertificate("sf-shared-label", RandomNumberGenerator.GetBytes(8), "sf-shared-a");
        _token.AddCertificate("sf-shared-label", RandomNumberGenerator.GetBytes(8), "sf-shared-b");
        _root = Directory.CreateTempSubdirectory("sealforge-native-alias-").FullName;
    }

    public async Task DisposeAsync()
    {
        await _token.DisposeAsync();
        Pkcs11ExactTargetValidationTests.TryDelete(_root);
    }

    [SoftHsmFact]
    public async Task SelectKeyAsync_WhenAliasIsSharedByTwoSigningKeys_FailsClosed()
    {
        using var store = Pkcs11ExactTargetValidationTests.CreatePinStore(_root, _token.TokenPin);

        var result = await new Pkcs11KeyAccessProvider(store).SelectKeyAsync(new SigningTarget(
            RegisteredTokenId: Guid.NewGuid(),
            TokenCertificateId: Guid.NewGuid(),
            ModulePath: _token.ModulePath,
            SlotId: _token.SlotId,
            TokenSerial: _token.TokenSerial,
            TokenManufacturer: _token.TokenManufacturer,
            CertificateThumbprint: _first.Sha1Thumbprint,
            CertificateFingerprint: _first.Sha256Fingerprint,
            CertificateLabel: _first.Label,
            KeyId: _first.CkaIdHex));

        Assert.False(result.Success);
        Assert.Contains("not unique", result.Message, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>
/// Eligibility is a decision about the certificate DER, independent of any
/// token: detection is not eligibility.
/// </summary>
public sealed class CodeSigningCertificatePolicyTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    [Fact]
    public void Validate_WithRsa2048CodeSigningCertificate_ReturnsNull()
        => Assert.Null(CodeSigningCertificatePolicy.Validate(CreateCertificate(), Now));

    [Fact]
    public void Validate_WithEcP256CodeSigningCertificate_ReturnsNull()
        => Assert.Null(CodeSigningCertificatePolicy.Validate(CreateCertificate(ecdsa: true), Now));

    [Fact]
    public void Validate_WithoutCodeSigningEku_ReturnsReason()
    {
        var reason = CodeSigningCertificatePolicy.Validate(CreateCertificate(codeSigningEku: false), Now);

        Assert.NotNull(reason);
        Assert.Contains("code signing", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_WithRsa1024_ReturnsReason()
    {
        var reason = CodeSigningCertificatePolicy.Validate(CreateCertificate(rsaBits: 1024), Now);

        Assert.NotNull(reason);
        Assert.Contains("2048", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Validate_WithExpiredCertificate_ReturnsReason()
    {
        var reason = CodeSigningCertificatePolicy.Validate(
            CreateCertificate(notBeforeDays: -60, notAfterDays: -10), Now);

        Assert.NotNull(reason);
        Assert.Contains("expired", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_WithNotYetValidCertificate_ReturnsReason()
    {
        var reason = CodeSigningCertificatePolicy.Validate(
            CreateCertificate(notBeforeDays: 5, notAfterDays: 60), Now);

        Assert.NotNull(reason);
        Assert.Contains("not yet valid", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_WithCaCertificate_ReturnsReason()
    {
        var reason = CodeSigningCertificatePolicy.Validate(
            CreateCertificate(certificateAuthority: true), Now);

        Assert.NotNull(reason);
        Assert.Contains("authority", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_WithoutDigitalSignatureKeyUsage_ReturnsReason()
    {
        var reason = CodeSigningCertificatePolicy.Validate(
            CreateCertificate(keyUsage: X509KeyUsageFlags.KeyEncipherment), Now);

        Assert.NotNull(reason);
        Assert.Contains("digital signatures", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Validate_WithMalformedDer_ReturnsReason()
        => Assert.NotNull(CodeSigningCertificatePolicy.Validate("not-a-certificate"u8.ToArray(), Now));

    [Fact]
    public void Validate_WithEmptyDer_ReturnsReason()
        => Assert.NotNull(CodeSigningCertificatePolicy.Validate(Array.Empty<byte>(), Now));

    private static byte[] CreateCertificate(
        bool codeSigningEku = true,
        int rsaBits = 2048,
        bool ecdsa = false,
        bool certificateAuthority = false,
        X509KeyUsageFlags keyUsage = X509KeyUsageFlags.DigitalSignature,
        int notBeforeDays = -1,
        int notAfterDays = 30)
    {
        using var rsaKey = ecdsa ? null : RSA.Create(rsaBits);
        using var ecKey = ecdsa ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
        var subject = new X500DistinguishedName("CN=sealforge-policy-test");
        var request = ecdsa
            ? new CertificateRequest(subject, ecKey!, HashAlgorithmName.SHA256)
            : new CertificateRequest(subject, rsaKey!, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection
            {
                new Oid(codeSigningEku ? "1.3.6.1.5.5.7.3.3" : "1.3.6.1.5.5.7.3.1")
            },
            false));

        using var certificate = request.CreateSelfSigned(
            Now.AddDays(notBeforeDays),
            Now.AddDays(notAfterDays));
        return certificate.Export(X509ContentType.Cert);
    }
}
