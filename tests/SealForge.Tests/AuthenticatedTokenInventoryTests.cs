#pragma warning disable CA1416 // Linux-only native PKCS#11 tests, guarded by SoftHSM availability.

using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Tests.Infrastructure.SoftHsm;
using SealForge.Web.Services;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>
/// Registration-time authenticated inventory on a real SoftHSM token: the
/// encrypted PIN lease is the only authentication source, every certificate
/// object (public and PIN-protected) is returned with its actual DER/CKA_ID,
/// and nothing is silently dropped, defaulted or retried.
/// </summary>
[Collection("SoftHsmColl")]
public sealed class AuthenticatedTokenInventoryTests : IAsyncLifetime
{
    private const string PinSecretName = "token_pin";

    private SoftHsmPkcs11TestToken _token = null!;
    private SoftHsmTestCertificate _publicCertificate = null!;
    private TestCertificateObject _pinProtectedCertificate = null!;
    private string _root = null!;

    public async Task InitializeAsync()
    {
        if (!SoftHsmPkcs11TestToken.IsAvailable())
            throw new InvalidOperationException("SoftHSM is required for the authenticated token inventory test set.");

        _token = await SoftHsmPkcs11TestToken.CreateAsync();
        _publicCertificate = _token.AddCertificate(
            "sf-public-cert", RandomNumberGenerator.GetBytes(8), "sf-public-cert");
        _pinProtectedCertificate = AddCertificateObject(
            _token,
            "sf-pin-protected-cert",
            CreateSelfSignedCertificate("sf-pin-protected-cert"),
            ckaPrivate: true);
        _root = Directory.CreateTempSubdirectory("sealforge-authenticated-inventory-").FullName;
    }

    public async Task DisposeAsync()
    {
        await _token.DisposeAsync();
        TryDelete(_root);
    }

    [SoftHsmFact]
    public async Task AuthenticatedEnrollment_InventoriesPublicAndPinProtectedCertificatesWithActualDerAndCkaId()
    {
        using var store = CreatePinStore(_root, _token.TokenPin);

        var inventory = await new Pkcs11KeyAccessProvider(store).ReadEnrollmentInventoryAsync(RequestedIdentity());

        Assert.Equal(TokenSlotStatus.Operable, inventory.Status);
        Assert.Null(inventory.ErrorCode);
        Assert.Equal(_token.SlotId, inventory.SlotId);
        Assert.Equal(_token.TokenSerial, inventory.Serial);
        Assert.Equal(_token.TokenManufacturer, inventory.Manufacturer);
        Assert.NotNull(inventory.Certificates);
        Assert.Equal(2, inventory.Certificates!.Count);

        var privateEntry = Assert.Single(
            inventory.Certificates, entry => entry.KeyId == _pinProtectedCertificate.CkaIdHex);
        Assert.Null(privateEntry.Error);
        Assert.Equal(_pinProtectedCertificate.Label, privateEntry.Label);
        Assert.Equal(_pinProtectedCertificate.Der, privateEntry.Der);
        Assert.Equal(
            _pinProtectedCertificate.Sha256Fingerprint,
            Convert.ToHexString(SHA256.HashData(privateEntry.Der!)),
            ignoreCase: true);

        var publicEntry = Assert.Single(
            inventory.Certificates, entry => entry.KeyId == _publicCertificate.CkaIdHex);
        Assert.Null(publicEntry.Error);
        Assert.Equal(_publicCertificate.Der, publicEntry.Der);
        Assert.Equal(
            _publicCertificate.Sha256Fingerprint,
            Convert.ToHexString(SHA256.HashData(publicEntry.Der!)),
            ignoreCase: true);

        // Eligibility is a later permission decision, not an inventory filter:
        // the ineligible PIN-protected certificate is still inventoried with its
        // real DER (only its permissions would be disabled downstream).
        Assert.Null(CodeSigningCertificatePolicy.Validate(publicEntry.Der!, DateTimeOffset.UtcNow));
        Assert.NotNull(CodeSigningCertificatePolicy.Validate(privateEntry.Der!, DateTimeOffset.UtcNow));

        // A successful enrollment must not consume the PIN lease.
        Assert.True((await store.GetStatusAsync(PinSecretName)).Available);
    }

    [SoftHsmFact]
    public async Task TransientLease_ReadsInventoryWithProvidedPinWithoutChangingActiveStore()
    {
        using var store = CreatePinStore(
            _root,
            Convert.ToHexString(RandomNumberGenerator.GetBytes(12)));
        var correctBlob = Encrypt(store.PublicKey, _token.TokenPin);
        await using var transientLease = await store.MaterializeEncryptedBlobAsync(
            correctBlob,
            "migration-preview");

        var inventory = await new Pkcs11KeyAccessProvider(store)
            .ReadEnrollmentInventoryWithLeaseAsync(RequestedIdentity(), transientLease);

        Assert.Equal(TokenSlotStatus.Operable, inventory.Status);
        Assert.NotNull(inventory.Certificates);
        Assert.Equal(2, inventory.Certificates!.Count);
        Assert.True((await store.GetStatusAsync(PinSecretName)).Available);
    }

    [SoftHsmFact]
    public async Task UnauthenticatedDiscovery_MissesPinProtectedCertificate_ThatAuthenticatedEnrollmentIncludes()
    {
        // The read-only discovery scan never logs in, so it cannot see
        // PIN-protected certificate objects even though it reports the token.
        var discovery = await ScanWithoutLoginAsync();
        var discovered = Assert.Single(
            discovery.Tokens, token => string.Equals(token.Serial, _token.TokenSerial, StringComparison.Ordinal));
        Assert.NotNull(discovered.Certificates);
        Assert.DoesNotContain(
            discovered.Certificates!, entry => entry.KeyId == _pinProtectedCertificate.CkaIdHex);

        using var store = CreatePinStore(_root, _token.TokenPin);
        var inventory = await new Pkcs11KeyAccessProvider(store).ReadEnrollmentInventoryAsync(RequestedIdentity());

        Assert.Equal(TokenSlotStatus.Operable, inventory.Status);
        Assert.Contains(inventory.Certificates!, entry => entry.KeyId == _pinProtectedCertificate.CkaIdHex);
        Assert.True(
            inventory.Certificates!.Count > discovered.Certificates!.Count,
            "The authenticated inventory must be strictly richer than the unauthenticated discovery.");
    }

    [SoftHsmFact]
    public async Task EnrollmentWithoutPinLease_FailsClosedBeforeAnyTokenSession()
    {
        using var store = CreatePinStore(_root, pin: null);

        // The module reference exists but is not a PKCS#11 library: the failure
        // must come from the missing PIN lease, never from touching the token.
        var requested = RequestedIdentity() with { SourceLib = _token.ConfigurationPath };
        var inventory = await new Pkcs11KeyAccessProvider(store).ReadEnrollmentInventoryAsync(requested);

        Assert.Equal(TokenSlotStatus.PinRequired, inventory.Status);
        Assert.Contains("PIN", inventory.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Null(inventory.Certificates);
    }

    [SoftHsmFact]
    public async Task EnrollmentWithMismatchedIdentity_FailsClosedWithoutFallback()
    {
        using var serialStore = CreatePinStore(_root, _token.TokenPin);
        var wrongSerial = await new Pkcs11KeyAccessProvider(serialStore)
            .ReadEnrollmentInventoryAsync(RequestedIdentity() with { Serial = "0000000000000000" });
        Assert.NotEqual(TokenSlotStatus.Operable, wrongSerial.Status);
        Assert.Null(wrongSerial.Certificates);

        using var manufacturerStore = CreatePinStore(_root, _token.TokenPin);
        var wrongManufacturer = await new Pkcs11KeyAccessProvider(manufacturerStore)
            .ReadEnrollmentInventoryAsync(RequestedIdentity() with { Manufacturer = "Other Vendor" });
        Assert.NotEqual(TokenSlotStatus.Operable, wrongManufacturer.Status);
        Assert.Null(wrongManufacturer.Certificates);

    }

    [SoftHsmFact]
    public async Task FailedPinIsZeroizedAndNeverRetriedAutomatically()
    {
        var wrongPin = Convert.ToHexString(RandomNumberGenerator.GetBytes(12));
        using var store = CreatePinStore(_root, wrongPin);
        var provider = new Pkcs11KeyAccessProvider(store);

        var first = await provider.ReadEnrollmentInventoryAsync(RequestedIdentity());
        Assert.NotEqual(TokenSlotStatus.Operable, first.Status);

        // The failed PIN must not survive the failed session.
        var afterFailure = await store.GetStatusAsync(PinSecretName);
        Assert.False(afterFailure.Available);
        Assert.True(afterFailure.IsZeroized);

        // A queued retry must fail on the missing lease, without a token session.
        var second = await provider.ReadEnrollmentInventoryAsync(RequestedIdentity());
        Assert.Equal(TokenSlotStatus.PinRequired, second.Status);
        Assert.Contains("PIN", second.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Null(second.Certificates);
    }

    [SoftHsmFact]
    public async Task MalformedCertificateObject_StaysInTheInventoryAsErrorEntry()
    {
        var malformedDer = "this-is-not-a-certificate"u8.ToArray();
        var malformed = AddCertificateObject(_token, "sf-malformed-cert", malformedDer, ckaPrivate: false);

        using var store = CreatePinStore(_root, _token.TokenPin);
        var inventory = await new Pkcs11KeyAccessProvider(store).ReadEnrollmentInventoryAsync(RequestedIdentity());

        Assert.Equal(TokenSlotStatus.Operable, inventory.Status);
        Assert.NotNull(inventory.Certificates);
        var certificates = inventory.Certificates!;
        Assert.Equal(3, certificates.Count);
        var malformedEntry = Assert.Single(certificates, entry => entry.Error is not null);
        Assert.Equal("CERTIFICATE_MALFORMED", malformedEntry.Error);
        Assert.Equal(malformed.CkaIdHex, malformedEntry.KeyId);
        Assert.Equal(malformedDer, malformedEntry.Der);
        Assert.Equal(2, certificates.Count(entry => entry.Error is null));
    }

    [SoftHsmFact]
    public void KeyAccessContract_DoesNotExposeTheRegistrationInventory()
    {
        // The authenticated inventory is a worker-internal registration call on
        // the concrete provider; the key-access contract stays target-bound.
        Assert.Single(typeof(IKeyAccessProvider).GetMethods());
        Assert.NotNull(typeof(Pkcs11KeyAccessProvider)
            .GetMethod("ReadEnrollmentInventoryAsync",
                [typeof(TokenSlotInfo), typeof(Guid?), typeof(CancellationToken)]));
    }

    private TokenSlotInfo RequestedIdentity() => new(
        SlotId: _token.SlotId,
        Label: _token.TokenLabel,
        Serial: _token.TokenSerial,
        Manufacturer: _token.TokenManufacturer,
        SourceLib: _token.ModulePath,
        Status: TokenSlotStatus.PinRequired);

    private async Task<Pkcs11ChildScanResponse> ScanWithoutLoginAsync()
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
        startInfo.ArgumentList.Add(IsolatedPkcs11TokenSlotChildProcess.ChildArgument);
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

        var response = JsonSerializer.Deserialize<Pkcs11ChildScanResponse>(
            standardOutput,
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(response);
        Assert.True(response!.Loaded);
        return response;
    }

    private static byte[] CreateSelfSignedCertificate(string commonName)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            new X500DistinguishedName($"CN={commonName}"), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return certificate.Export(X509ContentType.Cert);
    }

    // Writes one CKO_CERTIFICATE object; CKA_PRIVATE=true hides it from every
    // unauthenticated session, exactly like a PIN-protected hardware token.
    private static TestCertificateObject AddCertificateObject(
        SoftHsmPkcs11TestToken token,
        string label,
        byte[] der,
        bool ckaPrivate,
        byte[]? ckaId = null)
    {
        var id = ckaId ?? RandomNumberGenerator.GetBytes(8);
        _ = LibdlResolver.Value;
        var factories = new Pkcs11InteropFactories();
        using var library = factories.Pkcs11LibraryFactory.LoadPkcs11Library(
            factories, token.ModulePath, AppType.SingleThreaded);
        var slot = library.GetSlotList(SlotsType.WithTokenPresent)
            .Single(candidate => string.Equals(candidate.GetTokenInfo().Label, token.TokenLabel, StringComparison.Ordinal));
        using var session = slot.OpenSession(SessionType.ReadWrite);
        session.Login(CKU.CKU_USER, token.TokenPin);
        try
        {
            session.CreateObject(new List<IObjectAttribute>
            {
                factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE),
                factories.ObjectAttributeFactory.Create(CKA.CKA_TOKEN, true),
                factories.ObjectAttributeFactory.Create(CKA.CKA_PRIVATE, ckaPrivate),
                factories.ObjectAttributeFactory.Create(CKA.CKA_CERTIFICATE_TYPE, CKC.CKC_X_509),
                factories.ObjectAttributeFactory.Create(CKA.CKA_LABEL, label),
                factories.ObjectAttributeFactory.Create(CKA.CKA_ID, id),
                factories.ObjectAttributeFactory.Create(CKA.CKA_VALUE, der),
                factories.ObjectAttributeFactory.Create(CKA.CKA_SUBJECT, "sealforge-test-subject"u8.ToArray()),
            });
        }
        finally
        {
            try
            {
                session.Logout();
            }
            catch (Pkcs11Exception)
            {
                // Session disposal still closes it.
            }
        }

        return new TestCertificateObject(
            label,
            Convert.ToHexString(id),
            der,
            Convert.ToHexString(SHA256.HashData(der)),
            Convert.ToHexString(SHA1.HashData(der)));
    }

    private static EncryptedPinStore CreatePinStore(string root, string? pin)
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

    private static EncryptedPinBlob Encrypt(PinPublicKeyResponse publicKey, string pin)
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

    private static void TryDelete(string path)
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

    // Pkcs11Interop 5.x P/Invokes "libdl", but glibc >= 2.34 only ships libdl.so.2.
    private static readonly Lazy<bool> LibdlResolver = new(() =>
    {
        try
        {
            NativeLibrary.SetDllImportResolver(
                typeof(Pkcs11InteropFactories).Assembly,
                (name, _, _) => OperatingSystem.IsLinux() &&
                    string.Equals(name, "libdl", StringComparison.Ordinal) &&
                    NativeLibrary.TryLoad("libdl.so.2", out var handle)
                        ? handle
                        : IntPtr.Zero);
        }
        catch (InvalidOperationException)
        {
            // Another component registered a resolver for that assembly first.
        }

        return true;
    });

    private sealed record TestCertificateObject(
        string Label,
        string CkaIdHex,
        byte[] Der,
        string Sha256Fingerprint,
        string Sha1Thumbprint);
}

/// <summary>
/// Web-side registration: enrollment must read the fresh authenticated
/// inventory through the worker's enrollment route (never the unauthenticated
/// discovery scan), refuse incomplete inventories and re-check the fresh MFA
/// session after the worker round trip.
/// </summary>
public sealed class AdminTokenRegistrationInventoryTests
{
    private const string EnrollmentPath = "/api/v1/token-enrollment-inventory";
    private const string DiscoveryPath = "/api/v1/token-slots";

    [Fact]
    public async Task RegisterAsync_UsesAuthenticatedEnrollmentInventory_NotTheDiscoveryScan()
    {
        await using var db = CreateDbContext();
        var admin = SeedAdmin(db);
        var inventory = CreateInventory();
        var handler = new RecordingWorkerHandler(inventory);
        var worker = new WorkerTokenSlotsService(CreateWorkerClient(handler));
        var service = CreateService(db, new StubAuthorization(admin.Id), new StubSessionGuard(true),
            new StubAudit(), worker);

        var result = await service.RegisterAsync(RequestedToken(), Settings(), Pin());

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal(EnrollmentPath, Assert.Single(handler.RequestPaths));
        Assert.DoesNotContain(DiscoveryPath, handler.RequestPaths);

        var registration = Assert.Single(db.RegisteredTokens.Include(token => token.Certificates));
        Assert.Equal("SoftHSM probe", registration.Serial);
        Assert.Equal(2, registration.Certificates.Count);
        foreach (var item in inventory.Certificates!)
        {
            Assert.Contains(registration.Certificates, certificate =>
                certificate.Fingerprint == FingerprintOf(item.Der!));
        }

        // V1 remains one enabled physical registration.
        var second = await service.RegisterAsync(RequestedToken(), Settings(), Pin());
        Assert.False(second.Succeeded);
    }

    [Fact]
    public async Task RegisterAsync_RefusesInventoryWithErrorEntries_WithoutChangingTheDatabase()
    {
        await using var db = CreateDbContext();
        var admin = SeedAdmin(db);
        var complete = CreateInventory();
        var inventory = complete with
        {
            Certificates =
            [
                complete.Certificates![0],
                new TokenCertificateInfo(new string('C', 40), "sf-broken", Error: "CERTIFICATE_MALFORMED")
            ]
        };
        var handler = new RecordingWorkerHandler(inventory);
        var service = CreateService(db, new StubAuthorization(admin.Id), new StubSessionGuard(true),
            new StubAudit(), new WorkerTokenSlotsService(CreateWorkerClient(handler)));

        var result = await service.RegisterAsync(RequestedToken(), Settings(), Pin());

        Assert.False(result.Succeeded);
        Assert.Empty(db.RegisteredTokens);
        Assert.Empty(db.TokenCertificates);
    }

    [Fact]
    public async Task RegisterAsync_RechecksFreshMfaAfterTheWorkerCall()
    {
        await using var db = CreateDbContext();
        var admin = SeedAdmin(db);
        var handler = new RecordingWorkerHandler(CreateInventory());
        var service = CreateService(db, new StubAuthorization(admin.Id), new StubSessionGuard(true, false),
            new StubAudit(), new WorkerTokenSlotsService(CreateWorkerClient(handler)));

        var result = await service.RegisterAsync(RequestedToken(), Settings(), Pin());

        Assert.False(result.Succeeded);
        Assert.Contains("MFA", result.Error!, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(EnrollmentPath, Assert.Single(handler.RequestPaths));
        Assert.Empty(db.RegisteredTokens);
    }

    [Fact]
    public async Task RegisterAsync_WhenTheWorkerRefuses_FailsWithoutChangingTheDatabase()
    {
        await using var db = CreateDbContext();
        var admin = SeedAdmin(db);
        var handler = new RecordingWorkerHandler(CreateInventory() with
        {
            Status = TokenSlotStatus.Error,
            Certificates = null,
            Message = "The selected token is no longer uniquely available in the configured PKCS#11 discovery. Scan again."
        });
        var service = CreateService(db, new StubAuthorization(admin.Id), new StubSessionGuard(true),
            new StubAudit(), new WorkerTokenSlotsService(CreateWorkerClient(handler)));

        var result = await service.RegisterAsync(RequestedToken(), Settings(), Pin());

        Assert.False(result.Succeeded);
        Assert.Contains("no longer uniquely available", result.Error!, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(db.RegisteredTokens);
    }

    private static AdminTokenConfigurationService CreateService(
        SealForgeDbContext db,
        IAdminActionAuthorizationService authorization,
        ISessionAuthorizationGuard guard,
        IAuditService audit,
        WorkerTokenSlotsService worker)
    {
        var pinSecrets = new WorkerPinSecretService(
            new HttpClient(new UiHttpMessageHandler(request => request.Method == HttpMethod.Put
                ? new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new PinStoreOperationResponse(true))
                }
                : new HttpResponseMessage(HttpStatusCode.OK)))
            {
                BaseAddress = new Uri("http://localhost/")
            },
            authorization);

        return new AdminTokenConfigurationService(
            db, authorization, guard, worker, pinSecrets,
            new TestScopeFactory(db, audit));
    }

    private static TokenOperationalSettings Settings() => new(string.Empty, false);

    private static EncryptedPinBlob Pin() => new("key", "wrapped", "nonce", "cipher");

    private sealed class TestScopeFactory(SealForgeDbContext db, IAuditService audit) : IServiceScopeFactory
    {
        public IServiceScope CreateScope() => new TestScope(db, audit);

        private sealed class TestScope(SealForgeDbContext db, IAuditService audit)
            : IServiceScope, IServiceProvider
        {
            public IServiceProvider ServiceProvider => this;

            public object? GetService(Type serviceType) =>
                serviceType == typeof(SealForgeDbContext) ? db
                : serviceType == typeof(IAuditService) ? audit
                : null;

            public void Dispose()
            {
            }
        }
    }

    private static TokenSlotInfo CreateInventory()
    {
        var codeSigning = CreateCertificateDer(1);
        var pinProtected = CreateCertificateDer(2);
        return new TokenSlotInfo(
            SlotId: 7,
            Label: "SoftHSM probe",
            Serial: "SoftHSM probe",
            Manufacturer: "SoftHSM project",
            SourceLib: "/usr/lib/softhsm/libsofthsm2.so",
            Status: TokenSlotStatus.Operable,
            Certificates:
            [
                new TokenCertificateInfo(
                    Convert.ToHexString(SHA1.HashData(codeSigning)), "sf-code-signing", codeSigning, "A1B2"),
                new TokenCertificateInfo(
                    Convert.ToHexString(SHA1.HashData(pinProtected)), "sf-pin-protected", pinProtected, "C3D4")
            ]);
    }

    private static TokenSlotInfo RequestedToken() => new(
        SlotId: 7,
        Label: "SoftHSM probe",
        Serial: "SoftHSM probe",
        Manufacturer: "SoftHSM project",
        SourceLib: "/usr/lib/softhsm/libsofthsm2.so",
        Status: TokenSlotStatus.PinRequired);

    private static byte[] CreateCertificateDer(int seed)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            new X500DistinguishedName($"CN=sealforge-test-{seed}"),
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1 - seed), DateTimeOffset.UtcNow.AddDays(30));
        return certificate.Export(X509ContentType.Cert);
    }

    private static string FingerprintOf(byte[] der) => Convert.ToHexString(SHA256.HashData(der));

    private static User SeedAdmin(SealForgeDbContext db)
    {
        var admin = new User("Admin", isAdmin: true);
        db.Users.Add(admin);
        db.SaveChanges();
        return admin;
    }

    private static SealForgeDbContext CreateDbContext() =>
        new(new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"AuthenticatedTokenInventory-{Guid.NewGuid()}")
            .Options);

    private static HttpClient CreateWorkerClient(HttpMessageHandler handler) =>
        new(handler) { BaseAddress = new Uri("http://worker.test/") };

    private static AdminActionAuthorization FreshAdmin(Guid adminId) => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = true,
        AdminUserId = adminId.ToString()
    };

    private sealed class RecordingWorkerHandler(TokenSlotInfo inventory) : HttpMessageHandler
    {
        public List<string> RequestPaths { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            RequestPaths.Add(path);

            // The unauthenticated discovery scan must never be used for enrollment.
            if (path == DiscoveryPath)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError));

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(inventory)
            });
        }
    }

    private sealed class StubAuthorization(Guid adminId) : IAdminActionAuthorizationService
    {
        public Task<AdminActionAuthorization> GetCurrentAsync() =>
            Task.FromResult(FreshAdmin(adminId));
    }

    private sealed class StubSessionGuard(params bool[] results) : ISessionAuthorizationGuard
    {
        private int _calls;

        public Task<SessionGuardResult> AuthorizeAsync(
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new SessionGuardResult(Next(), null));

        public Task<SessionGuardResult> AuthorizeAsync(
            System.Security.Claims.ClaimsPrincipal principal,
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default) =>
            AuthorizeAsync(category, requireAdmin, requireMfaFresh, cancellationToken);

        private bool Next() => results[Math.Min(_calls++, results.Length - 1)];
    }

    private sealed class StubAudit : IAuditService
    {
        public List<AuditRecord> Records { get; } = [];

        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
        {
            Records.Add(record);
            return Task.CompletedTask;
        }

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;
    }
}

/// <summary>
/// Wire contract of the worker's internal enrollment route: the Web service
/// posts the selected identity, never certificate or status metadata, and maps
/// the worker's failure status to an admin-visible message.
/// </summary>
public sealed class WorkerTokenSlotsEnrollmentContractTests
{
    [Fact]
    public async Task EnrollmentInventory_PostsSelectedIdentityToTheWorkerRoute()
    {
        string? body = null;
        var handler = new StubHandler(async request =>
        {
            body = request.Method == HttpMethod.Post
                ? await request.Content!.ReadAsStringAsync()
                : null;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new TokenSlotInfo(
                    SlotId: 3, Label: "t", Serial: "s", Manufacturer: "m",
                    SourceLib: "/usr/lib/softhsm/libsofthsm2.so",
                    Status: TokenSlotStatus.Operable,
                    Certificates: [new TokenCertificateInfo("AA", "label", [0x30, 0x00], "01")]))
            };
        });
        var service = new WorkerTokenSlotsService(new HttpClient(handler)
        {
            BaseAddress = new Uri("http://worker.test/")
        });

        var result = await service.GetEnrollmentInventoryAsync(new TokenSlotInfo(
            SlotId: 3, Label: "t", Serial: "s", Manufacturer: "m",
            SourceLib: "/usr/lib/softhsm/libsofthsm2.so", Status: TokenSlotStatus.PinRequired,
            Certificates: [new TokenCertificateInfo("FF", "stale", Error: "STALE")]));

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal(TokenSlotStatus.Operable, result.Token!.Status);
        Assert.NotNull(body);
        Assert.Contains("\"serial\":\"s\"", body, StringComparison.Ordinal);
        Assert.Contains("\"slotId\":3", body, StringComparison.Ordinal);
        Assert.Equal("/api/v1/token-enrollment-inventory", handler.LastPath);
        // Only the worker's freshly read inventory is surfaced; the request's
        // stale certificate entries never leak into the result.
        Assert.NotNull(result.Token.Certificates);
        Assert.DoesNotContain(result.Token.Certificates!, entry => entry.Error is not null);
    }

    [Fact]
    public async Task EnrollmentInventory_MapsWorkerRefusalToTheAdminMessage()
    {
        var handler = new StubHandler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(new TokenSlotInfo(
                SlotId: 3, Label: null, Serial: "s", Manufacturer: "m",
                SourceLib: "/usr/lib/softhsm/libsofthsm2.so", Status: TokenSlotStatus.PinRequired,
                Message: "Provision the encrypted token PIN before enrolling the token."))
        }));
        var service = new WorkerTokenSlotsService(new HttpClient(handler)
        {
            BaseAddress = new Uri("http://worker.test/")
        });

        var result = await service.GetEnrollmentInventoryAsync(new TokenSlotInfo(
            SlotId: 3, Label: null, Serial: "s", Manufacturer: "m",
            SourceLib: "/usr/lib/softhsm/libsofthsm2.so", Status: TokenSlotStatus.Operable));

        Assert.False(result.Succeeded);
        Assert.Contains("PIN", result.Error!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EnrollmentInventory_MapsAnUnexpectedStatusToFailure()
    {
        var handler = new StubHandler(_ => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var service = new WorkerTokenSlotsService(new HttpClient(handler)
        {
            BaseAddress = new Uri("http://worker.test/")
        });

        var result = await service.GetEnrollmentInventoryAsync(new TokenSlotInfo(
            SlotId: 3, Label: null, Serial: "s", Manufacturer: "m",
            SourceLib: "/usr/lib/softhsm/libsofthsm2.so", Status: TokenSlotStatus.Operable));

        Assert.False(result.Succeeded);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public async Task EnrollmentPreview_PostsEncryptedPinToThePreviewRoute()
    {
        string? body = null;
        var handler = new StubHandler(async request =>
        {
            body = request.Method == HttpMethod.Post
                ? await request.Content!.ReadAsStringAsync()
                : null;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new TokenSlotInfo(
                    SlotId: 3, Label: "t", Serial: "s", Manufacturer: "m",
                    SourceLib: "/usr/lib/softhsm/libsofthsm2.so",
                    Status: TokenSlotStatus.Operable,
                    Certificates: [new TokenCertificateInfo("AA", "label", [0x30, 0x00], "01")]))
            };
        });
        var service = new WorkerTokenSlotsService(new HttpClient(handler)
        {
            BaseAddress = new Uri("http://worker.test/")
        });

        var result = await service.GetEnrollmentInventoryWithPinAsync(
            new TokenSlotInfo(
                SlotId: 3, Label: "t", Serial: "s", Manufacturer: "m",
                SourceLib: "/usr/lib/softhsm/libsofthsm2.so",
                Status: TokenSlotStatus.PinRequired),
            new EncryptedPinBlob("key", "wrapped", "nonce", "cipher"));

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal("/api/v1/token-enrollment-inventory/preview", handler.LastPath);
        Assert.NotNull(body);
        Assert.Contains("\"ciphertext\":\"cipher\"", body, StringComparison.Ordinal);
    }

    private sealed class StubHandler(
        Func<HttpRequestMessage, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        public string? LastPath { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastPath = request.RequestUri!.AbsolutePath;
            return responder(request);
        }
    }
}
