using Microsoft.EntityFrameworkCore;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class AdminSigningAssignmentManagementServiceTests
{
    [Fact]
    public async Task CreateAsync_CreatesUserAssignment()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var (certificate, _) = AddEnrolledCertificate(db);
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.CreateAsync(new SigningAssignmentChange(
            "Windows signing",
            target.Id,
            null,
            certificate.Id,
            Enabled: true));

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.NotNull(result.AssignmentId);
        var assignment = await db.SigningAssignments.SingleAsync();
        Assert.Equal(target.Id, assignment.UserId);
        Assert.Null(assignment.ApiClientId);
        Assert.Equal(certificate.Id, assignment.TokenCertificateId);
        Assert.Equal(certificate.Thumbprint, (await db.TokenCertificates.SingleAsync()).Thumbprint);
        Assert.Contains(audit.Records, r =>
            r.EventType == AuditEventTypes.SigningAssignmentCreated &&
            r.Outcome == AuditOutcomes.Success &&
            r.ActorUserId == admin.Id);
    }

    [Fact]
    public async Task UpdateAsync_ReassignsUserAssignmentToApiClient()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var client = new ApiClient("CI", "ci_", "hash", "sign");
        var (certificate, token) = AddEnrolledCertificate(db);
        var replacementCertificate = SigningTestInventory.Certificate(token, "Replacement");
        var assignment = new SigningAssignment("Windows signing");
        assignment.Configure("Windows signing", target.Id, null, certificate.Id, enabled: true);
        db.AddRange(admin, target, client, replacementCertificate, assignment);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.UpdateAsync(assignment.Id, new SigningAssignmentChange(
            "Release signing",
            null,
            client.Id,
            replacementCertificate.Id,
            Enabled: false));

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.Null(assignment.UserId);
        Assert.Equal(client.Id, assignment.ApiClientId);
        Assert.Equal(replacementCertificate.Id, assignment.TokenCertificateId);
        Assert.Equal("Release signing", assignment.Name);
        Assert.False(assignment.Enabled);
        Assert.Contains(audit.Records, r =>
            r.EventType == AuditEventTypes.SigningAssignmentUpdated &&
            r.Outcome == AuditOutcomes.Success &&
            r.ActorUserId == admin.Id);
    }

    [Fact]
    public async Task CreateAsync_DisabledPermissionStillRejectsRetiredToken()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var (certificate, token) = AddEnrolledCertificate(db);
        token.Retire();
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var result = await service.CreateAsync(new SigningAssignmentChange(
            "Windows signing",
            target.Id,
            null,
            certificate.Id,
            Enabled: false));

        Assert.False(result.Succeeded);
        Assert.Contains("usable enrolled token", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(await db.SigningAssignments.ToListAsync());
    }

    [Fact]
    public async Task SetEnabledAsync_DisablesPermissionWithoutChangingItsBinding()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var (certificate, _) = AddEnrolledCertificate(db);
        var assignment = new SigningAssignment("Windows signing");
        assignment.Configure("Windows signing", target.Id, null, certificate.Id, enabled: true);
        var originalRevision = assignment.Revision;
        db.AddRange(admin, target, assignment);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.SetEnabledAsync(assignment.Id, enabled: false);

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.False(assignment.Enabled);
        Assert.Equal("Windows signing", assignment.Name);
        Assert.Equal(target.Id, assignment.UserId);
        Assert.Equal(certificate.Id, assignment.TokenCertificateId);
        Assert.NotEqual(originalRevision, assignment.Revision);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.SigningAssignmentUpdated &&
            record.ActorUserId == admin.Id);
    }

    [Fact]
    public async Task DeleteAsync_RemovesPermissionAndAuditsTheAssignment()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var (certificate, _) = AddEnrolledCertificate(db);
        var assignment = new SigningAssignment("Windows signing");
        assignment.Configure("Windows signing", target.Id, null, certificate.Id, enabled: true);
        db.AddRange(admin, target, assignment);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.DeleteAsync(assignment.Id);

        Assert.True(result.Succeeded);
        Assert.True(result.Changed);
        Assert.Equal(assignment.Id, result.AssignmentId);
        Assert.Empty(await db.SigningAssignments.ToListAsync());
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.SigningAssignmentDeleted &&
            record.ActorUserId == admin.Id &&
            record.Metadata!.ContainsKey("assignmentId"));
    }

    [Fact]
    public async Task DeleteAsync_StaleMfaIsDeniedWithoutMutation()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var (certificate, _) = AddEnrolledCertificate(db);
        var assignment = new SigningAssignment("Windows signing");
        assignment.Configure("Windows signing", target.Id, null, certificate.Id, enabled: true);
        db.AddRange(admin, target, assignment);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, StaleAdmin(admin.Id), audit);

        var result = await service.DeleteAsync(assignment.Id);

        Assert.False(result.Succeeded);
        Assert.False(result.Changed);
        Assert.Single(await db.SigningAssignments.ToListAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task CreateAsync_StaleMfaIsDeniedWithoutMutation()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, StaleAdmin(admin.Id), audit);

        var result = await service.CreateAsync(new SigningAssignmentChange(
            "Windows signing",
            target.Id,
            null,
            Guid.NewGuid(),
            Enabled: true));

        Assert.False(result.Succeeded);
        Assert.False(result.Changed);
        Assert.Empty(db.SigningAssignments);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task CreateAsync_UnknownPrincipalIsRejected()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        db.Users.Add(admin);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.CreateAsync(new SigningAssignmentChange(
            "Windows signing",
            Guid.NewGuid(),
            null,
            Guid.NewGuid(),
            Enabled: true));

        Assert.False(result.Succeeded);
        Assert.Empty(db.SigningAssignments);
        Assert.Contains("not found", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task CreateAsync_RequiresExactlyOnePrincipal()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var client = new ApiClient("CI", "ci_", "hash", "sign");
        db.AddRange(admin, target, client);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.CreateAsync(new SigningAssignmentChange(
            "Windows signing",
            target.Id,
            client.Id,
            Guid.NewGuid(),
            Enabled: true));

        Assert.False(result.Succeeded);
        Assert.Empty(db.SigningAssignments);
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task CreateAndNumericUpdate_StoreOverridesWithoutChangingAuthorizationRevision()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var (certificate, _) = AddEnrolledCertificate(db);
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var created = await service.CreateAsync(new SigningAssignmentChange(
            "Windows signing", target.Id, null, certificate.Id, Enabled: true,
            NupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 16)));
        var assignment = await db.SigningAssignments.SingleAsync();
        var revision = assignment.Revision;

        var updated = await service.UpdateAsync(assignment.Id, new SigningAssignmentChange(
            assignment.Name, target.Id, null, certificate.Id, Enabled: true,
            NupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 96, MaxEntries: 600)));

        Assert.True(created.Succeeded);
        Assert.True(updated.Succeeded);
        Assert.True(updated.Changed);
        Assert.Equal(revision, assignment.Revision);
        Assert.Equal(96, assignment.NupkgInnerMaxTargets);
        Assert.Equal(600, assignment.NupkgInnerMaxEntries);
        Assert.Contains(audit.Records, record =>
            record.EventType == AuditEventTypes.SigningAssignmentUpdated &&
            Equals(record.Metadata!["nupkgInnerMaxTargets"], 96));
    }

    [Fact]
    public async Task SetEnabled_PreservesOverrides_ButPrincipalTransferClearsThem()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var replacement = new User("Replacement");
        var (certificate, _) = AddEnrolledCertificate(db);
        var assignment = new SigningAssignment("Windows signing");
        assignment.Configure("Windows signing", target.Id, null, certificate.Id, true,
            nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 32));
        db.AddRange(admin, target, replacement, assignment);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var disabled = await service.SetEnabledAsync(assignment.Id, false);
        Assert.True(disabled.Succeeded);
        Assert.Equal(32, assignment.NupkgInnerMaxTargets);

        var transfer = await service.UpdateAsync(assignment.Id, new SigningAssignmentChange(
            assignment.Name, replacement.Id, null, certificate.Id, Enabled: false,
            NupkgInnerLimitPolicy: assignment.NupkgInnerLimitPolicy,
            NupkgInnerLimitOverrides: assignment.GetNupkgInnerLimitOverrides()));

        Assert.True(transfer.Succeeded);
        Assert.Equal(replacement.Id, assignment.UserId);
        Assert.Null(assignment.NupkgInnerMaxTargets);
    }

    [Fact]
    public async Task UpdateAsync_RejectsInvalidThresholdWithoutMutation()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var (certificate, _) = AddEnrolledCertificate(db);
        db.Users.AddRange(admin, target);
        await db.SaveChangesAsync();
        var audit = new StubAuditService();
        var service = CreateService(db, FreshAdmin(admin.Id), audit);

        var result = await service.CreateAsync(new SigningAssignmentChange(
            "Windows signing", target.Id, null, certificate.Id, Enabled: true,
            NupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 257)));

        Assert.False(result.Succeeded);
        Assert.Empty(await db.SigningAssignments.ToListAsync());
        Assert.Empty(audit.Records);
    }

    [Fact]
    public async Task UpdateAsync_TokenMigrationPreservesThresholds()
    {
        await using var db = CreateDbContext();
        var admin = new User("Admin", isAdmin: true);
        var target = new User("Target");
        var (certificate, token) = AddEnrolledCertificate(db);
        var replacement = SigningTestInventory.Certificate(token, "Replacement");
        var assignment = new SigningAssignment("Windows signing");
        assignment.Configure("Windows signing", target.Id, null, certificate.Id, true,
            nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxEntries: 1200, MaxTotalMiB: 2048));
        db.AddRange(admin, target, replacement, assignment);
        await db.SaveChangesAsync();
        var service = CreateService(db, FreshAdmin(admin.Id), new StubAuditService());

        var result = await service.UpdateAsync(assignment.Id, new SigningAssignmentChange(
            assignment.Name, target.Id, null, replacement.Id, Enabled: true));

        Assert.True(result.Succeeded);
        Assert.Equal(replacement.Id, assignment.TokenCertificateId);
        Assert.Equal(1200, assignment.NupkgInnerMaxEntries);
        Assert.Equal(2048, assignment.NupkgInnerMaxTotalMiB);
    }

    private static SealForgeDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"SigningAssignmentManagement-{Guid.NewGuid()}")
            .Options;
        return new SealForgeDbContext(options);
    }

    private static AdminSigningAssignmentManagementService CreateService(
        SealForgeDbContext db,
        AdminActionAuthorization authorization,
        IAuditService auditService) =>
        new(db, new StubAdminActionAuthorizationService(authorization),
            new StubSessionAuthorizationGuard(), auditService, new StubCertificateKeyVerifier(),
            new TestDatabaseLockService());

    /// <summary>
    /// Seeds one real enrolled token and code-signing certificate (real X.509 DER)
    /// and returns them so permission changes reference an actual certificate id.
    /// </summary>
    private static (SealForge.Domain.Entities.TokenCertificate Certificate, SealForge.Domain.Entities.RegisteredToken Token)
        AddEnrolledCertificate(SealForgeDbContext db)
    {
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        db.AddRange(token, certificate);
        return (certificate, token);
    }

    /// <summary>
    /// Test verification of the private-key proof: it reports success only for the
    /// exact requested target identity, mirroring the production contract that the
    /// activation verifier must return the certificate's own key id and label.
    /// </summary>
    private sealed class StubCertificateKeyVerifier : ICertificateKeyVerifier
    {
        public Task<KeyAccessResult> VerifyAsync(SigningTarget target, CancellationToken cancellationToken = default)
            => Task.FromResult(new KeyAccessResult(true, target.KeyId, null, target.CertificateLabel, target.SlotId));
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
