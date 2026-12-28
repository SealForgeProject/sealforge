using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Tests.Infrastructure.SoftHsm;
using SealForge.Web.Services;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

[Collection("SoftHsmColl")]
public sealed class AdminTokenConfigurationServiceTests
{
    [Fact]
    public async Task RegisterAsync_EnrollsMatchingWorkerTokenWithFullCertificateInventoryAndAudits()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var release = CertificateInfo("Release");
        var backup = CertificateInfo("Backup");
        // The third inventory entry is the very same object: a duplicate fingerprint
        // is allowed while label and key id agree, and is collapsed to one record.
        var token = TokenSlot(release, backup, release);
        var audit = new StubAuditService();
        var events = new List<string>();
        var service = CreateService(db, FreshAdmin(admin.Id), audit, SlotResponse(token), events);

        var settings = new TokenOperationalSettings("https://tsa.example.test/timestamp", true);
        var result = await service.RegisterAsync(token, settings, Pin());

        Assert.True(result.Succeeded, result.Error);
        Assert.Equal(new[] { "pin-store", "enroll" }, events);

        var registration = await service.GetRegistrationAsync();
        Assert.NotNull(registration);
        Assert.Equal("Example Test Token", registration.TokenLabel);
        Assert.Equal("12345678", registration.TokenSerial);
        Assert.Equal("SafeNet", registration.TokenManufacturer);
        Assert.Equal(settings.TimestampUrl, registration.TimestampUrl);
        Assert.True(registration.PinPersist);
        // Every readable certificate is inventoried; none is selected as a default.
        Assert.Equal(2, registration.Certificates.Count);
        Assert.Contains(registration.Certificates, certificate => certificate.Thumbprint == release.Thumbprint);
        Assert.Contains(registration.Certificates, certificate => certificate.Thumbprint == backup.Thumbprint);

        var persisted = await db.RegisteredTokens.Include(item => item.Certificates).SingleAsync();
        Assert.True(persisted.Enabled);
        Assert.Equal(2, persisted.Certificates.Count);

        Assert.Contains(audit.Records, record =>
            record.EventType == "TokenConfigurationRegistered" &&
            record.Outcome == AuditOutcomes.Success &&
            record.ActorUserId == admin.Id &&
            record.Metadata is not null &&
            record.Metadata["certificateCount"] is 2);
    }

    [Fact]
    public async Task RegisterAsync_RejectsTokenWithoutCertificateInventory()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit, SlotResponse(TokenSlot()));

        var result = await service.RegisterAsync(TokenSlot(), Settings(), Pin());

        Assert.False(result.Succeeded);
        Assert.Null(await service.GetRegistrationAsync());
        Assert.Empty(await db.RegisteredTokens.ToListAsync());
        Assert.Empty(await db.TokenCertificates.ToListAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task RegisterAsync_RejectsCertificateReadErrorWithoutDatabaseChange()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var audit = new StubAuditService();
        var token = TokenSlot(
            CertificateInfo("Release"),
            new TokenCertificateInfo(null, "unreadable", Error: "CKR_FUNCTION_FAILED"));
        var service = CreateService(db, FreshAdmin(admin.Id), audit, SlotResponse(token));

        var result = await service.RegisterAsync(token, Settings(), Pin());

        Assert.False(result.Succeeded);
        Assert.Contains("missing its public DER data", result.Error);
        Assert.Empty(await db.RegisteredTokens.ToListAsync());
        Assert.Empty(await db.TokenCertificates.ToListAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task RegisterAsync_RejectsAmbiguousDuplicateCertificatesWithoutDatabaseChange()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var audit = new StubAuditService();
        var release = CertificateInfo("Release");
        // Same fingerprint but a different label: ambiguous object, not a duplicate.
        var token = TokenSlot(release, release with { Label = "same-fingerprint-different-label" });
        var service = CreateService(db, FreshAdmin(admin.Id), audit, SlotResponse(token));

        var result = await service.RegisterAsync(token, Settings(), Pin());

        Assert.False(result.Succeeded);
        Assert.Contains("ambiguous duplicate", result.Error);
        Assert.Empty(await db.RegisteredTokens.ToListAsync());
        Assert.Empty(await db.TokenCertificates.ToListAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task RegisterAsync_RejectsWhenWorkerInventoryHasNoUniqueMatch()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var audit = new StubAuditService();
        var requested = TokenSlot(CertificateInfo("Release"));
        var otherToken = requested with { SlotId = 4, Serial = "OTHER-SERIAL" };
        var service = CreateService(db, FreshAdmin(admin.Id), audit, SlotResponse(otherToken));

        var result = await service.RegisterAsync(requested, Settings(), Pin());

        Assert.False(result.Succeeded);
        Assert.Contains("HTTP 409", result.Error);
        Assert.Empty(await db.RegisteredTokens.ToListAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task RegisterAsync_RejectsWhenWorkerInventoryReportsTheSameTokenTwice()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var audit = new StubAuditService();
        var token = TokenSlot(CertificateInfo("Release"));
        var service = CreateService(db, FreshAdmin(admin.Id), audit, SlotResponse(token, token));

        var result = await service.RegisterAsync(token, Settings(), Pin());

        Assert.False(result.Succeeded);
        Assert.Contains("HTTP 409", result.Error);
        Assert.Empty(await db.RegisteredTokens.ToListAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task RegisterAsync_WhenATokenIsAlreadyEnrolled_FailsWithoutDatabaseChange()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        SeedRegistration(db);
        var registrationCount = await db.RegisteredTokens.CountAsync();
        var certificateCount = await db.TokenCertificates.CountAsync();
        var audit = new StubAuditService();
        var token = TokenSlot(CertificateInfo("Release"));
        var service = CreateService(db, FreshAdmin(admin.Id), audit, SlotResponse(token));

        var result = await service.RegisterAsync(token, Settings(), Pin());

        Assert.False(result.Succeeded);
        Assert.Equal(
            "V1 supports one registered signing token. Remove it before enrolling another.",
            result.Error);
        Assert.Equal(registrationCount, await db.RegisteredTokens.CountAsync());
        Assert.Equal(certificateCount, await db.TokenCertificates.CountAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task RemoveAsync_RetiresEnabledRegistrationAndAudits()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var seeded = SeedRegistration(db);
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.RemoveAsync(seeded.Id);

        Assert.True(result.Succeeded, result.Error);
        Assert.Null(await service.GetRegistrationAsync());

        var retired = await db.RegisteredTokens.SingleAsync();
        Assert.Equal(seeded.Id, retired.Id);
        Assert.False(retired.Enabled);
        // Retirement keeps the certificate inventory; it is not a deletion.
        Assert.Single(await db.TokenCertificates.ToListAsync());

        Assert.Contains(audit.Records, record =>
            record.EventType == "TokenConfigurationRemoved" &&
            record.Outcome == AuditOutcomes.Success &&
            record.ActorUserId == admin.Id);
    }

    [Fact]
    public async Task RemoveAsync_WhenNoRegistrationIsPersisted_RejectsTheStaleRequest()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.RemoveAsync(Guid.NewGuid());

        Assert.False(result.Succeeded);
        Assert.Contains("stale", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Null(await service.GetRegistrationAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task RemoveAsync_WithoutFreshMfaIsDeniedAndKeepsRegistration()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var seeded = SeedRegistration(db);
        var audit = new StubAuditService();
        var service = CreateService(db, StaleAdmin(admin.Id), audit);

        var result = await service.RemoveAsync(seeded.Id);

        Assert.False(result.Succeeded);
        Assert.NotNull(await service.GetRegistrationAsync());
        Assert.True((await db.RegisteredTokens.SingleAsync()).Enabled);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task RemoveAsync_NonAdminIsDeniedAndKeepsRegistration()
    {
        await using var db = CreateDbContext();
        var nonAdmin = new User("User");
        db.Users.Add(nonAdmin);
        await db.SaveChangesAsync();
        var seeded = SeedRegistration(db);
        var audit = new StubAuditService();
        var service = CreateService(db, new AdminActionAuthorization
        {
            IsAdmin = false,
            IsMfaAuthenticated = true,
            IsMfaFresh = true,
            AdminUserId = nonAdmin.Id.ToString()
        }, audit);

        var result = await service.RemoveAsync(seeded.Id);

        Assert.False(result.Succeeded);
        Assert.NotNull(await service.GetRegistrationAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task ReEnableKeyAccessAsync_RequiresFreshAdminAndRecordsAudit()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var seeded = SeedRegistration(db);
        var state = new KeyAccessState($"token:{seeded.Id:N}", seeded.Label);
        state.SoftLock("CKR_PIN_LOCKED");
        db.KeyAccessStates.Add(state);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();

        var stale = await CreateService(db, StaleAdmin(admin.Id), audit)
            .ReEnableKeyAccessAsync(state.Id, KeyAccessState.ReEnableConfirmationPhrase);
        Assert.False(stale.Succeeded);
        Assert.True(state.IsLocked);

        var result = await CreateService(db, FreshAdmin(admin.Id), audit)
            .ReEnableKeyAccessAsync(state.Id, KeyAccessState.ReEnableConfirmationPhrase);

        Assert.True(result.Succeeded, result.Error);
        Assert.False(state.IsLocked);
        Assert.Contains(audit.Records, record =>
            record.EventType == "TokenReEnabled" &&
            record.ActorUserId == admin.Id &&
            record.Outcome == AuditOutcomes.Success);
    }

    [Fact]
    public async Task ReEnableKeyAccessAsync_RequeuesTokenBlockedJobs()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var seeded = SeedRegistration(db);
        var state = new KeyAccessState($"token:{seeded.Id:N}", seeded.Label);
        state.SoftLock("CKR_PIN_LOCKED");
        db.KeyAccessStates.Add(state);
        var job = new SigningJob("blocked.exe", ArtifactType.Exe);
        job.AssignToUser(Guid.NewGuid());
        job.Enqueue();
        job.BlockByTokenState();
        typeof(SigningJob).GetProperty(nameof(SigningJob.RegisteredTokenId))!
            .SetValue(job, seeded.Id);
        db.SigningJobs.Add(job);
        await db.SaveChangesAsync();

        var result = await CreateService(db, FreshAdmin(admin.Id), new StubAuditService())
            .ReEnableKeyAccessAsync(state.Id, KeyAccessState.ReEnableConfirmationPhrase);

        Assert.True(result.Succeeded, result.Error);
        Assert.Contains("requeued", result.Warning, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(SigningJobStatus.Queued, job.Status);
        Assert.Null(job.FailureReason);
    }

    [Fact]
    public async Task UpdateSettingsAsync_RejectsClearingTimestampOnceConfigured()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var seeded = SeedRegistration(db);
        seeded.SetOperationalSettings("https://tsa.example.test/timestamp", false);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.UpdateSettingsAsync(
            seeded.Id,
            new TokenOperationalSettings("https://tsa.example.test/timestamp", false),
            new TokenOperationalSettings(string.Empty, false));

        Assert.False(result.Succeeded);
        Assert.Contains("cannot be cleared", result.Error);
        Assert.Equal("https://tsa.example.test/timestamp", (await service.GetRegistrationAsync())!.TimestampUrl);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task UpdateSettingsAsync_SavesPinPersistWithoutChangingTimestamp()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var seeded = SeedRegistration(db);
        seeded.SetOperationalSettings("https://tsa.example.test/timestamp", false);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.UpdateSettingsAsync(
            seeded.Id,
            new TokenOperationalSettings("https://tsa.example.test/timestamp", false),
            new TokenOperationalSettings("https://tsa.example.test/timestamp", true));

        Assert.True(result.Succeeded, result.Error);
        var registration = await service.GetRegistrationAsync();
        Assert.True(registration!.PinPersist);
        Assert.Equal("https://tsa.example.test/timestamp", registration.TimestampUrl);
        Assert.Contains(audit.Records, record => record.EventType == "TokenConfigurationSettingsChanged");
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"AdminTokenConfiguration-{Guid.NewGuid()}")
            .Options;
        return new SealForgeDbContext(options);
    }

    private static async Task<User> AddAdminAsync(SealForgeDbContext db)
    {
        var admin = new User("Admin", isAdmin: true);
        db.Users.Add(admin);
        await db.SaveChangesAsync();
        return admin;
    }

    private static RegisteredToken SeedRegistration(SealForgeDbContext db)
    {
        var token = SigningTestInventory.Token();
        token.Certificates.Add(SigningTestInventory.Certificate(token, "Release"));
        db.RegisteredTokens.Add(token);
        db.SaveChanges();
        return token;
    }

    // Real X.509 material: the service recomputes the SHA-1 of the DER and compares it.
    private static TokenCertificateInfo CertificateInfo(string label)
    {
        var certificate = SigningTestInventory.Certificate(SigningTestInventory.Token(), label);
        return new TokenCertificateInfo(certificate.Thumbprint, certificate.Label, certificate.Der, certificate.KeyId);
    }

    private static TokenSlotInfo TokenSlot(params TokenCertificateInfo[] certificates) =>
        new(0, "Example Test Token", "12345678", "SafeNet", "/usr/lib/pkcs11/libeToken.so",
            TokenSlotStatus.Operable, Certificates: certificates);

    private static TokenSlotsResponse SlotResponse(params TokenSlotInfo[] tokens) =>
        new(Tokens: tokens, LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
            CheckedAtUtc: DateTimeOffset.UtcNow);

    private static AdminTokenConfigurationService CreateService(
        SealForgeDbContext db,
        AdminActionAuthorization authorization,
        IAuditService auditService,
        TokenSlotsResponse? workerResponse = null,
        List<string>? events = null)
    {
        var authorizationService = new StubAdminActionAuthorizationService(authorization);
        var inventory = new WorkerTokenSlotsService(new HttpClient(new UiHttpMessageHandler(request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("/api/v1/token-enrollment-inventory", request.RequestUri?.AbsolutePath);
            var selected = System.Text.Json.JsonSerializer.Deserialize<TokenSlotInfo>(
                request.Content!.ReadAsStringAsync().GetAwaiter().GetResult(),
                new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web))!;
            events?.Add("enroll");
            var matches = (workerResponse ?? SlotResponse()).Tokens.Where(item =>
                item.SourceLib == selected.SourceLib &&
                item.Serial == selected.Serial && item.Manufacturer == selected.Manufacturer).ToArray();
            return matches.Length == 1
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(matches[0]) }
                : new HttpResponseMessage(HttpStatusCode.Conflict);
        }))
        {
            BaseAddress = new Uri("http://localhost/")
        });
        var pinSecrets = new WorkerPinSecretService(
            new HttpClient(new UiHttpMessageHandler(request =>
            {
                if (request.Method == HttpMethod.Put)
                {
                    events?.Add("pin-store");
                    return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new PinStoreOperationResponse(true))
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.OK);
            }))
            {
                BaseAddress = new Uri("http://localhost/")
            },
            authorizationService);

        return new AdminTokenConfigurationService(
            db,
            authorizationService,
            new StubSessionAuthorizationGuard(),
            inventory,
            pinSecrets,
            new TestScopeFactory(db, auditService));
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

    private static AdminActionAuthorization FreshAdmin(Guid adminId) => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = true,
        AdminUserId = adminId.ToString()
    };

    private static AdminActionAuthorization StaleAdmin(Guid adminId) => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = false,
        AdminUserId = adminId.ToString()
    };
}


internal sealed class StubCertificateKeyVerifier : ICertificateKeyVerifier
{
    public Task<KeyAccessResult> VerifyAsync(SigningTarget target, CancellationToken cancellationToken = default)
        => Task.FromResult(new KeyAccessResult(true, target.KeyId, CertificateLabel: target.CertificateLabel, SlotId: target.SlotId));
}


internal sealed class FailingCertificateKeyVerifier : ICertificateKeyVerifier
{
    public Task<KeyAccessResult> VerifyAsync(SigningTarget target, CancellationToken cancellationToken = default)
        => Task.FromResult(new KeyAccessResult(false, Message: "validation failed"));
}
