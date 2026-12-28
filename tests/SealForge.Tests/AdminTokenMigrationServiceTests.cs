using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class AdminTokenMigrationServiceTests
{
    [Fact]
    public async Task PreviewCurrentToken_ReportsKnownFoundAndAssignmentDiffWithoutWriting()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var release = SigningTestInventory.Certificate(token, "Release");
        var backup = SigningTestInventory.Certificate(token, "Backup");
        token.Certificates.Add(release);
        token.Certificates.Add(backup);
        var user = new User("Alice");
        var releaseAssignment = Assignment("Alice Release", user.Id, release, enabled: true);
        var backupAssignment = Assignment("Alice Backup", user.Id, backup, enabled: false);
        db.AddRange(token, user, releaseAssignment, backupAssignment);
        await db.SaveChangesAsync();

        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Renewed");
        var service = CreateService(
            db,
            FreshAdmin(admin.Id),
            Slot(token, release, renewed));
        var originalCertificateCount = token.Certificates.Count;

        var result = await service.PreviewCurrentTokenAsync(token.Id);

        Assert.True(result.Succeeded, result.Error);
        var preview = Assert.IsType<TokenMigrationPreview>(result.Preview);
        Assert.Equal(TokenMigrationMode.CurrentTokenCertificates, preview.Mode);
        Assert.Equal(token.Id, preview.Source.RegistrationId);
        Assert.Contains(preview.UnchangedFingerprints, fingerprint => fingerprint == release.Fingerprint);
        Assert.Contains(preview.MissingFingerprints, fingerprint => fingerprint == backup.Fingerprint);
        Assert.Contains(preview.NewCertificates, certificate => certificate.Fingerprint == renewed.Fingerprint);
        var missing = Assert.Single(preview.OldCertificates, certificate => certificate.CertificateId == backup.Id);
        Assert.False(missing.IsRetired);
        Assert.Equal(0, missing.Assignments.EnabledCount);
        Assert.Equal(1, missing.Assignments.DisabledCount);
        Assert.Contains("Alice", missing.Assignments.DisabledPrincipals);
        Assert.Equal(2, preview.Snapshot.Assignments.Count);
        Assert.Equal(originalCertificateCount, token.Certificates.Count);
        Assert.Null(preview.BlockingReason);
    }

    [Fact]
    public async Task PreviewCurrentToken_WhenTokenIsNotAttached_ReturnsFailure()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token, "Release");
        token.Certificates.Add(certificate);
        db.RegisteredTokens.Add(token);
        await db.SaveChangesAsync();

        var service = CreateService(db, FreshAdmin(admin.Id), failure: true);

        var result = await service.PreviewCurrentTokenAsync(token.Id);

        Assert.False(result.Succeeded);
        Assert.Contains("inventory", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task PreviewCurrentToken_WithUnreadableCertificate_FailsClosed()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token, "Release");
        token.Certificates.Add(certificate);
        db.RegisteredTokens.Add(token);
        await db.SaveChangesAsync();

        var unreadable = new TokenCertificateInfo(
            Thumbprint: null,
            Label: "Broken",
            Der: null,
            KeyId: null,
            Error: "certificate value unreadable");
        var service = CreateService(
            db,
            FreshAdmin(admin.Id),
            Slot(token, certificate, unreadable));

        var result = await service.PreviewCurrentTokenAsync(token.Id);

        Assert.False(result.Succeeded);
        Assert.Contains("DER", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task PreviewCurrentToken_WithoutChanges_ReportsNoChange()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token, "Release");
        token.Certificates.Add(certificate);
        db.RegisteredTokens.Add(token);
        await db.SaveChangesAsync();

        var service = CreateService(db, FreshAdmin(admin.Id), Slot(token, certificate));

        var result = await service.PreviewCurrentTokenAsync(token.Id);

        Assert.True(result.Succeeded, result.Error);
        Assert.Contains("No certificate change detected", result.Preview!.BlockingReason);
        Assert.Empty(result.Preview.MissingFingerprints);
        Assert.Empty(result.Preview.ReactivatableFingerprints);
    }

    [Fact]
    public async Task CommitCurrentToken_MapsEnabledCertificateAndBumpsRevision()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(token, "Release");
        token.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(token, user, assignment);
        await db.SaveChangesAsync();
        var oldRevision = assignment.Revision;
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), Slot(token, renewed), audit: audit);

        var preview = await service.PreviewCurrentTokenAsync(token.Id);
        Assert.True(preview.Succeeded, preview.Error);
        var result = await service.CommitCurrentTokenAsync(new TokenCurrentCertificateCommitRequest(
            token.Id,
            [new TokenCertificateMapping(oldCertificate.Id, renewed.Fingerprint)],
            ReactivateFingerprints: [],
            preview.Preview!.Snapshot));

        Assert.True(result.Succeeded, result.Error);
        Assert.True(oldCertificate.IsRetired);
        var newCertificate = Assert.Single(
            token.Certificates,
            certificate => certificate.Fingerprint == renewed.Fingerprint);
        Assert.Equal(newCertificate.Id, assignment.TokenCertificateId);
        Assert.NotEqual(oldRevision, assignment.Revision);
        Assert.True(assignment.Enabled);
        Assert.Contains(audit.Records, record =>
            record.EventType == "TokenCertificatesMigrated" &&
            record.Metadata is not null &&
            record.Metadata["updated"] is 1);
    }

    [Fact]
    public async Task CommitCurrentToken_DisabledOnlyMissingCertificateRetiresWithoutMapping()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(token, "Backup");
        token.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Backup", user.Id, oldCertificate, enabled: false);
        db.AddRange(token, user, assignment);
        await db.SaveChangesAsync();
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var service = CreateService(db, FreshAdmin(admin.Id), Slot(token, renewed));

        var preview = await service.PreviewCurrentTokenAsync(token.Id);
        Assert.True(preview.Succeeded, preview.Error);
        var result = await service.CommitCurrentTokenAsync(new TokenCurrentCertificateCommitRequest(
            token.Id,
            Mappings: [],
            ReactivateFingerprints: [],
            preview.Preview!.Snapshot));

        Assert.True(result.Succeeded, result.Error);
        Assert.True(oldCertificate.IsRetired);
        Assert.False(assignment.Enabled);
        Assert.Equal(oldCertificate.Id, assignment.TokenCertificateId);
        var newCertificate = Assert.Single(
            token.Certificates,
            certificate => certificate.Fingerprint == renewed.Fingerprint);
        Assert.DoesNotContain(db.SigningAssignments,
            candidate => candidate.TokenCertificateId == newCertificate.Id);
    }

    [Fact]
    public async Task CommitCurrentToken_MissingEnabledCertificateWithoutMappingFails()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(token, "Release");
        token.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(token, user, assignment);
        await db.SaveChangesAsync();
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var service = CreateService(db, FreshAdmin(admin.Id), Slot(token, renewed));
        var preview = await service.PreviewCurrentTokenAsync(token.Id);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitCurrentTokenAsync(new TokenCurrentCertificateCommitRequest(
            token.Id,
            Mappings: [],
            ReactivateFingerprints: [],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.Contains("mapping", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.False(oldCertificate.IsRetired);
        Assert.DoesNotContain(token.Certificates,
            certificate => certificate.Fingerprint == renewed.Fingerprint);
    }

    [Fact]
    public async Task CommitCurrentToken_DuplicatePrincipalTargetFails()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var first = SigningTestInventory.Certificate(token, "Release");
        var second = SigningTestInventory.Certificate(token, "Backup");
        token.Certificates.Add(first);
        token.Certificates.Add(second);
        var user = new User("Alice");
        var firstAssignment = Assignment("Alice Release", user.Id, first, enabled: true);
        var secondAssignment = Assignment("Alice Backup", user.Id, second, enabled: true);
        db.AddRange(token, user, firstAssignment, secondAssignment);
        await db.SaveChangesAsync();
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Combined");
        var service = CreateService(db, FreshAdmin(admin.Id), Slot(token, renewed));
        var preview = await service.PreviewCurrentTokenAsync(token.Id);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitCurrentTokenAsync(new TokenCurrentCertificateCommitRequest(
            token.Id,
            [
                new TokenCertificateMapping(first.Id, renewed.Fingerprint),
                new TokenCertificateMapping(second.Id, renewed.Fingerprint)
            ],
            ReactivateFingerprints: [],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.Contains("duplicate", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.False(first.IsRetired);
        Assert.False(second.IsRetired);
        Assert.DoesNotContain(token.Certificates,
            certificate => certificate.Fingerprint == renewed.Fingerprint);
    }

    [Fact]
    public async Task CommitCurrentToken_ChainedMappingFailsBeforeWriting()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var first = SigningTestInventory.Certificate(token, "Release");
        var second = SigningTestInventory.Certificate(token, "Backup");
        token.Certificates.Add(first);
        token.Certificates.Add(second);
        var user = new User("Alice");
        var firstAssignment = Assignment("Alice Release", user.Id, first, enabled: true);
        var secondAssignment = Assignment("Alice Backup", user.Id, second, enabled: true);
        db.AddRange(token, user, firstAssignment, secondAssignment);
        await db.SaveChangesAsync();
        var combined = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Combined");
        var service = CreateService(db, FreshAdmin(admin.Id), Slot(token, second, combined));
        var preview = await service.PreviewCurrentTokenAsync(token.Id);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitCurrentTokenAsync(new TokenCurrentCertificateCommitRequest(
            token.Id,
            [
                new TokenCertificateMapping(first.Id, second.Fingerprint),
                new TokenCertificateMapping(second.Id, combined.Fingerprint)
            ],
            ReactivateFingerprints: [],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.Contains("being replaced", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.False(first.IsRetired);
        Assert.False(second.IsRetired);
        Assert.Equal(first.Id, firstAssignment.TokenCertificateId);
        Assert.Equal(second.Id, secondAssignment.TokenCertificateId);
    }

    [Fact]
    public async Task CommitCurrentToken_SnapshotMismatchFailsBeforeWriting()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(token, "Release");
        token.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(token, user, assignment);
        await db.SaveChangesAsync();
        var previewService = CreateService(db, FreshAdmin(admin.Id), Slot(token, oldCertificate));
        var preview = await previewService.PreviewCurrentTokenAsync(token.Id);
        Assert.True(preview.Succeeded, preview.Error);
        var changed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Changed After Preview");
        var commitService = CreateService(db, FreshAdmin(admin.Id), Slot(token, changed));

        var result = await commitService.CommitCurrentTokenAsync(new TokenCurrentCertificateCommitRequest(
            token.Id,
            [new TokenCertificateMapping(oldCertificate.Id, changed.Fingerprint)],
            ReactivateFingerprints: [],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.Contains("changed", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.False(oldCertificate.IsRetired);
        Assert.DoesNotContain(token.Certificates,
            certificate => certificate.Fingerprint == changed.Fingerprint);
    }

    [Fact]
    public async Task CommitCurrentToken_FailsWhenTargetKeyVerificationFails()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(token, "Release");
        token.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(token, user, assignment);
        await db.SaveChangesAsync();
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var service = CreateService(
            db,
            FreshAdmin(admin.Id),
            Slot(token, renewed),
            keyVerifier: new FailingCertificateKeyVerifier());
        var preview = await service.PreviewCurrentTokenAsync(token.Id);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitCurrentTokenAsync(new TokenCurrentCertificateCommitRequest(
            token.Id,
            [new TokenCertificateMapping(oldCertificate.Id, renewed.Fingerprint)],
            ReactivateFingerprints: [],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.Contains("private-key", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.False(oldCertificate.IsRetired);
        Assert.DoesNotContain(token.Certificates,
            certificate => certificate.Fingerprint == renewed.Fingerprint);
    }

    [Fact]
    public async Task CommitCurrentToken_ReactivatesSelectedRetiredCertificate()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var retired = SigningTestInventory.Certificate(token, "Release");
        retired.Retire();
        token.Certificates.Add(retired);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, retired, enabled: true);
        db.AddRange(token, user, assignment);
        await db.SaveChangesAsync();
        var oldRevision = assignment.Revision;
        var service = CreateService(db, FreshAdmin(admin.Id), Slot(token, retired));
        var preview = await service.PreviewCurrentTokenAsync(token.Id);
        Assert.True(preview.Succeeded, preview.Error);
        Assert.Contains(retired.Fingerprint, preview.Preview!.ReactivatableFingerprints);

        var result = await service.CommitCurrentTokenAsync(new TokenCurrentCertificateCommitRequest(
            token.Id,
            Mappings: [],
            ReactivateFingerprints: [retired.Fingerprint],
            preview.Preview.Snapshot));

        Assert.True(result.Succeeded, result.Error);
        Assert.False(retired.IsRetired);
        Assert.Equal(retired.Id, assignment.TokenCertificateId);
        Assert.True(assignment.Enabled);
        Assert.NotEqual(oldRevision, assignment.Revision);
    }

    [Fact]
    public async Task PreviewCurrentToken_ReactivatableCertificateWithoutAssignmentsIsListed()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var token = SigningTestInventory.Token();
        var retired = SigningTestInventory.Certificate(token, "Old");
        retired.Retire();
        token.Certificates.Add(retired);
        db.RegisteredTokens.Add(token);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), Slot(token, retired));

        var preview = await service.PreviewCurrentTokenAsync(token.Id);

        Assert.True(preview.Succeeded, preview.Error);
        Assert.Contains(retired.Fingerprint, preview.Preview!.ReactivatableFingerprints);
        Assert.Contains(
            preview.Preview.OldCertificates,
            certificate => certificate.Fingerprint == retired.Fingerprint);
    }

    [Fact]
    public async Task CommitNewToken_ReplacesTokenAndRepointsPermissions()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(source, user, assignment);
        await db.SaveChangesAsync();
        var oldRevision = assignment.Revision;
        var target = new RegisteredToken(
            9, "/usr/lib/pkcs11/libeToken.so", "New Token", "NEW-SERIAL", "SafeNet");
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var targetSlot = Slot(target, renewed);
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), targetSlot, audit: audit);
        var targetIdentity = TargetOf(targetSlot);
        var pin = new EncryptedPinBlob("key", "wrapped", "nonce", "cipher");
        var preview = await service.PreviewNewTokenAsync(source.Id, targetIdentity, pin);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitNewTokenAsync(new TokenNewTokenCommitRequest(
            source.Id,
            targetIdentity,
            new TokenMigrationSettings(string.Empty, false),
            pin,
            [new TokenCertificateMapping(oldCertificate.Id, renewed.Fingerprint)],
            preview.Preview!.Snapshot));

        Assert.True(result.Succeeded, result.Error);
        Assert.Contains("replaced", result.Warning, StringComparison.OrdinalIgnoreCase);
        Assert.False(source.Enabled);
        Assert.True(oldCertificate.IsRetired);
        var active = await db.RegisteredTokens.Include(token => token.Certificates)
            .SingleAsync(token => token.Enabled);
        Assert.Equal("NEW-SERIAL", active.Serial);
        var newCertificate = Assert.Single(
            active.Certificates,
            certificate => certificate.Fingerprint == renewed.Fingerprint);
        Assert.Equal(newCertificate.Id, assignment.TokenCertificateId);
        Assert.NotEqual(oldRevision, assignment.Revision);
        Assert.True(assignment.Enabled);
        Assert.Contains(audit.Records, record =>
            record.EventType == "TokenMigrated" &&
            record.Metadata is not null &&
            record.Metadata["updated"] is 1);
    }

    [Fact]
    public async Task CommitNewToken_RequiresMappingForEnabledPermission()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(source, user, assignment);
        await db.SaveChangesAsync();
        var target = new RegisteredToken(
            9, "/usr/lib/pkcs11/libeToken.so", "New Token", "NEW-SERIAL", "SafeNet");
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var targetSlot = Slot(target, renewed);
        var service = CreateService(db, FreshAdmin(admin.Id), targetSlot);
        var targetIdentity = TargetOf(targetSlot);
        var pin = new EncryptedPinBlob("key", "wrapped", "nonce", "cipher");
        var preview = await service.PreviewNewTokenAsync(source.Id, targetIdentity, pin);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitNewTokenAsync(new TokenNewTokenCommitRequest(
            source.Id,
            targetIdentity,
            new TokenMigrationSettings(string.Empty, false),
            pin,
            Mappings: [],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.Contains("mapping", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.True(source.Enabled);
        Assert.False(oldCertificate.IsRetired);
        Assert.DoesNotContain(db.RegisteredTokens, token => token.Enabled && token.Serial == "NEW-SERIAL");
    }

    [Fact]
    public async Task CommitNewToken_WhenPreparationFails_DoesNotChangeDatabase()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(source, user, assignment);
        await db.SaveChangesAsync();
        var target = new RegisteredToken(
            9, "/usr/lib/pkcs11/libeToken.so", "New Token", "NEW-SERIAL", "SafeNet");
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var targetSlot = Slot(target, renewed);
        var service = CreateService(
            db,
            FreshAdmin(admin.Id),
            targetSlot,
            pinHandler: request => request.RequestUri?.AbsolutePath == "/api/v1/pin/blob/prepare"
                ? new HttpResponseMessage(HttpStatusCode.BadRequest)
                : new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new PinStoreOperationResponse(true))
                });
        var targetIdentity = TargetOf(targetSlot);
        var pin = new EncryptedPinBlob("key", "wrapped", "nonce", "cipher");
        var preview = await service.PreviewNewTokenAsync(source.Id, targetIdentity, pin);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitNewTokenAsync(new TokenNewTokenCommitRequest(
            source.Id,
            targetIdentity,
            new TokenMigrationSettings(string.Empty, false),
            pin,
            [new TokenCertificateMapping(oldCertificate.Id, renewed.Fingerprint)],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.True(source.Enabled);
        Assert.False(oldCertificate.IsRetired);
        Assert.DoesNotContain(db.RegisteredTokens, token => token.Enabled && token.Serial == "NEW-SERIAL");
    }

    [Fact]
    public async Task CommitNewToken_WhenPinInvalidationFails_DoesNotChangeDatabase()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(source, user, assignment);
        await db.SaveChangesAsync();
        var target = new RegisteredToken(
            9, "/usr/lib/pkcs11/libeToken.so", "New Token", "NEW-SERIAL", "SafeNet");
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var targetSlot = Slot(target, renewed);
        var service = CreateService(
            db,
            FreshAdmin(admin.Id),
            targetSlot,
            pinHandler: request => request.RequestUri?.AbsolutePath == "/api/v1/pin/blob/invalidate"
                ? new HttpResponseMessage(HttpStatusCode.BadRequest)
                : new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new PinStoreOperationResponse(true))
                });
        var targetIdentity = TargetOf(targetSlot);
        var pin = new EncryptedPinBlob("key", "wrapped", "nonce", "cipher");
        var preview = await service.PreviewNewTokenAsync(source.Id, targetIdentity, pin);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitNewTokenAsync(new TokenNewTokenCommitRequest(
            source.Id,
            targetIdentity,
            new TokenMigrationSettings(string.Empty, false),
            pin,
            [new TokenCertificateMapping(oldCertificate.Id, renewed.Fingerprint)],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.True(source.Enabled);
        Assert.False(oldCertificate.IsRetired);
        Assert.DoesNotContain(db.RegisteredTokens, token => token.Enabled && token.Serial == "NEW-SERIAL");
    }

    [Fact]
    public async Task CommitNewToken_WhenActivationFails_CommitsWithWarning()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(source, user, assignment);
        await db.SaveChangesAsync();
        var target = new RegisteredToken(
            9, "/usr/lib/pkcs11/libeToken.so", "New Token", "NEW-SERIAL", "SafeNet");
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var targetSlot = Slot(target, renewed);
        var service = CreateService(
            db,
            FreshAdmin(admin.Id),
            targetSlot,
            pinHandler: request => request.RequestUri?.AbsolutePath == "/api/v1/pin/blob/activate"
                ? new HttpResponseMessage(HttpStatusCode.BadRequest)
                : new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new PinStoreOperationResponse(true))
                });
        var targetIdentity = TargetOf(targetSlot);
        var pin = new EncryptedPinBlob("key", "wrapped", "nonce", "cipher");
        var preview = await service.PreviewNewTokenAsync(source.Id, targetIdentity, pin);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitNewTokenAsync(new TokenNewTokenCommitRequest(
            source.Id,
            targetIdentity,
            new TokenMigrationSettings(string.Empty, false),
            pin,
            [new TokenCertificateMapping(oldCertificate.Id, renewed.Fingerprint)],
            preview.Preview!.Snapshot));

        Assert.True(result.Succeeded, result.Error);
        Assert.Contains("PIN activation", result.Warning, StringComparison.OrdinalIgnoreCase);
        Assert.False(source.Enabled);
        var active = await db.RegisteredTokens.Include(token => token.Certificates)
            .SingleAsync(token => token.Enabled);
        Assert.Equal("NEW-SERIAL", active.Serial);
        Assert.Equal(
            active.Certificates.Single(certificate => certificate.Fingerprint == renewed.Fingerprint).Id,
            assignment.TokenCertificateId);
    }

    [Fact]
    public async Task CommitNewToken_WhenTargetKeyVerificationFails_DoesNotChangeDatabase()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(source, user, assignment);
        await db.SaveChangesAsync();
        var target = new RegisteredToken(
            9, "/usr/lib/pkcs11/libeToken.so", "New Token", "NEW-SERIAL", "SafeNet");
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var targetSlot = Slot(target, renewed);
        var service = CreateService(
            db,
            FreshAdmin(admin.Id),
            targetSlot,
            transientKeyVerifier: new FailingCertificateKeyVerifierWithPin());
        var targetIdentity = TargetOf(targetSlot);
        var pin = new EncryptedPinBlob("key", "wrapped", "nonce", "cipher");
        var preview = await service.PreviewNewTokenAsync(source.Id, targetIdentity, pin);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitNewTokenAsync(new TokenNewTokenCommitRequest(
            source.Id,
            targetIdentity,
            new TokenMigrationSettings(string.Empty, false),
            pin,
            [new TokenCertificateMapping(oldCertificate.Id, renewed.Fingerprint)],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.Contains("private-key", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.True(source.Enabled);
        Assert.False(oldCertificate.IsRetired);
        Assert.DoesNotContain(db.RegisteredTokens, token => token.Enabled && token.Serial == "NEW-SERIAL");
    }

    [Fact]
    public async Task CommitNewToken_DuplicatePrincipalTargetFails()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var first = SigningTestInventory.Certificate(source, "Release");
        var second = SigningTestInventory.Certificate(source, "Backup");
        source.Certificates.Add(first);
        source.Certificates.Add(second);
        var user = new User("Alice");
        var firstAssignment = Assignment("Alice Release", user.Id, first, enabled: true);
        var secondAssignment = Assignment("Alice Backup", user.Id, second, enabled: true);
        db.AddRange(source, user, firstAssignment, secondAssignment);
        await db.SaveChangesAsync();
        var target = new RegisteredToken(
            9, "/usr/lib/pkcs11/libeToken.so", "New Token", "NEW-SERIAL", "SafeNet");
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Combined");
        var targetSlot = Slot(target, renewed);
        var service = CreateService(db, FreshAdmin(admin.Id), targetSlot);
        var targetIdentity = TargetOf(targetSlot);
        var pin = new EncryptedPinBlob("key", "wrapped", "nonce", "cipher");
        var preview = await service.PreviewNewTokenAsync(source.Id, targetIdentity, pin);
        Assert.True(preview.Succeeded, preview.Error);

        var result = await service.CommitNewTokenAsync(new TokenNewTokenCommitRequest(
            source.Id,
            targetIdentity,
            new TokenMigrationSettings(string.Empty, false),
            pin,
            [
                new TokenCertificateMapping(first.Id, renewed.Fingerprint),
                new TokenCertificateMapping(second.Id, renewed.Fingerprint)
            ],
            preview.Preview!.Snapshot));

        Assert.False(result.Succeeded);
        Assert.Contains("duplicate", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.True(source.Enabled);
        Assert.DoesNotContain(db.RegisteredTokens, token => token.Enabled && token.Serial == "NEW-SERIAL");
    }

    [Fact]
    public async Task PreviewNewToken_ReturnsSourceAssignmentsAndTargetCertificates()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var oldCertificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(oldCertificate);
        var user = new User("Alice");
        var assignment = Assignment("Alice Release", user.Id, oldCertificate, enabled: true);
        db.AddRange(source, user, assignment);
        await db.SaveChangesAsync();
        var target = new RegisteredToken(
            9,
            "/usr/lib/pkcs11/libeToken.so",
            "New Token",
            "NEW-SERIAL",
            "SafeNet");
        var renewed = SigningTestInventory.Certificate(
            SigningTestInventory.Token(), "Release 2027");
        var targetSlot = Slot(target, renewed);
        var service = CreateService(db, FreshAdmin(admin.Id), targetSlot);
        var originalCertificateCount = source.Certificates.Count;

        var result = await service.PreviewNewTokenAsync(
            source.Id,
            TargetOf(targetSlot),
            new EncryptedPinBlob("key", "wrapped", "nonce", "cipher"));

        Assert.True(result.Succeeded, result.Error);
        var preview = Assert.IsType<TokenMigrationPreview>(result.Preview);
        Assert.Equal(TokenMigrationMode.NewToken, preview.Mode);
        Assert.Null(preview.Source.Attached);
        Assert.Equal(source.Id, preview.Source.RegistrationId);
        var oldEntry = Assert.Single(
            preview.OldCertificates,
            certificate => certificate.CertificateId == oldCertificate.Id);
        Assert.Equal(1, oldEntry.Assignments.EnabledCount);
        Assert.Contains(oldCertificate.Fingerprint, preview.MissingFingerprints);
        Assert.Contains(
            preview.NewCertificates,
            certificate => certificate.Fingerprint == renewed.Fingerprint);
        Assert.Contains(
            renewed.Fingerprint,
            preview.Snapshot.TargetCertificateFingerprints);
        Assert.Null(preview.BlockingReason);
        Assert.Equal(originalCertificateCount, source.Certificates.Count);
    }

    [Fact]
    public async Task PreviewNewToken_RejectsTheCurrentPhysicalTokenAsTarget()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(certificate);
        db.RegisteredTokens.Add(source);
        await db.SaveChangesAsync();
        // Same physical token (module + serial + manufacturer) in a new slot.
        var sameToken = Slot(source, certificate) with { SlotId = 9 };
        var service = CreateService(db, FreshAdmin(admin.Id), sameToken);

        var result = await service.PreviewNewTokenAsync(
            source.Id,
            TargetOf(sameToken),
            new EncryptedPinBlob("key", "wrapped", "nonce", "cipher"));

        Assert.False(result.Succeeded);
        Assert.Contains("current registered token", result.Error);
    }

    [Fact]
    public async Task PreviewNewToken_WithRejectedPin_ReturnsFailure()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(certificate);
        db.RegisteredTokens.Add(source);
        await db.SaveChangesAsync();
        var target = new RegisteredToken(
            9, "/usr/lib/pkcs11/libeToken.so", "New Token", "NEW-SERIAL", "SafeNet");
        var rejected = Slot(target, certificate) with
        {
            Status = TokenSlotStatus.Error,
            Message = "The encrypted token PIN could not be authenticated."
        };
        var service = CreateService(db, FreshAdmin(admin.Id), rejected);

        var result = await service.PreviewNewTokenAsync(
            source.Id,
            TargetOf(rejected),
            new EncryptedPinBlob("key", "wrapped", "nonce", "cipher"));

        Assert.False(result.Succeeded);
        Assert.Contains("PIN", result.Error);
    }

    [Fact]
    public async Task PreviewNewToken_WithUnreadableTargetCertificate_FailsClosed()
    {
        await using var db = CreateDbContext();
        var admin = await AddAdminAsync(db);
        var source = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(source, "Release");
        source.Certificates.Add(certificate);
        db.RegisteredTokens.Add(source);
        await db.SaveChangesAsync();
        var target = new RegisteredToken(
            9, "/usr/lib/pkcs11/libeToken.so", "New Token", "NEW-SERIAL", "SafeNet");
        var broken = new TokenCertificateInfo(
            Thumbprint: null,
            Label: "Broken",
            Der: null,
            KeyId: null,
            Error: "certificate value unreadable");
        var targetSlot = Slot(target, broken);
        var service = CreateService(db, FreshAdmin(admin.Id), targetSlot);

        var result = await service.PreviewNewTokenAsync(
            source.Id,
            TargetOf(targetSlot),
            new EncryptedPinBlob("key", "wrapped", "nonce", "cipher"));

        Assert.False(result.Succeeded);
        Assert.Contains("DER", result.Error);
    }

    private static TokenMigrationTarget TargetOf(TokenSlotInfo slot) => new(
        slot.SlotId,
        slot.Label,
        slot.Serial,
        slot.Manufacturer,
        slot.SourceLib);

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"AdminTokenMigration-{Guid.NewGuid()}")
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

    private static SigningAssignment Assignment(
        string name,
        Guid userId,
        TokenCertificate certificate,
        bool enabled)
    {
        var assignment = new SigningAssignment(name);
        assignment.Configure(name, userId, null, certificate.Id, enabled);
        return assignment;
    }

    private static TokenSlotInfo Slot(RegisteredToken token, params object[] certificates)
        => new(
            token.SlotId,
            token.Label,
            token.Serial,
            token.Manufacturer,
            token.ModulePath,
            TokenSlotStatus.Operable,
            Certificates: certificates.Select(item => item switch
            {
                TokenCertificate certificate => new TokenCertificateInfo(
                    certificate.Thumbprint,
                    certificate.Label,
                    certificate.Der,
                    certificate.KeyId),
                TokenCertificateInfo info => info,
                _ => throw new ArgumentException("Unsupported certificate fixture.")
            }).ToArray());

    private static AdminTokenMigrationService CreateService(
        SealForgeDbContext db,
        AdminActionAuthorization authorization,
        TokenSlotInfo? slot = null,
        bool failure = false,
        StubAuditService? audit = null,
        ICertificateKeyVerifier? keyVerifier = null,
        ICertificateKeyVerifierWithPin? transientKeyVerifier = null,
        Func<HttpRequestMessage, HttpResponseMessage>? pinHandler = null)
    {
        var inventory = new WorkerTokenSlotsService(new HttpClient(new UiHttpMessageHandler(_ =>
        {
            if (failure)
                return new HttpResponseMessage(HttpStatusCode.Conflict);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(slot!)
            };
        }))
        {
            BaseAddress = new Uri("http://localhost/")
        });
        var authorizationService = new StubAdminActionAuthorizationService(authorization);
        var pinSecrets = new WorkerPinSecretService(
            new HttpClient(new UiHttpMessageHandler(pinHandler ?? (_ =>
                new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new PinStoreOperationResponse(true))
                })))
            {
                BaseAddress = new Uri("http://localhost/")
            },
            authorizationService);
        audit ??= new StubAuditService();

        return new AdminTokenMigrationService(
            db,
            authorizationService,
            new StubSessionAuthorizationGuard(),
            inventory,
            keyVerifier ?? new StubCertificateKeyVerifier(),
            transientKeyVerifier ?? new StubCertificateKeyVerifierWithPin(),
            pinSecrets,
            new TestScopeFactory(db, audit),
            new TestDatabaseLockService());
    }

    private sealed class TestScopeFactory(SealForgeDbContext db, IAuditService audit)
        : IServiceScopeFactory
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
}

internal sealed class StubCertificateKeyVerifierWithPin : ICertificateKeyVerifierWithPin
{
    public Task<KeyAccessResult> VerifyWithPinAsync(
        SigningTarget target,
        EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new KeyAccessResult(
            true,
            target.KeyId,
            CertificateLabel: target.CertificateLabel));
}

internal sealed class FailingCertificateKeyVerifierWithPin : ICertificateKeyVerifierWithPin
{
    public Task<KeyAccessResult> VerifyWithPinAsync(
        SigningTarget target,
        EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default)
        => Task.FromResult(new KeyAccessResult(
            false,
            Message: "validation failed"));
}
