using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

public sealed class AdminSigningAssignmentManagementService(
    SealForgeDbContext db,
    IAdminActionAuthorizationService authorizationService,
    ISessionAuthorizationGuard sessionGuard,
    IAuditService auditService,
    ICertificateKeyVerifier keyVerifier) : ISigningAssignmentManagementService
{
    public Task<SigningAssignmentManagementResult> CreateAsync(SigningAssignmentChange change, CancellationToken cancellationToken = default)
        => SaveAsync(null, change, null, cancellationToken);

    public Task<SigningAssignmentManagementResult> UpdateAsync(Guid assignmentId, SigningAssignmentChange change, CancellationToken cancellationToken = default)
        => SaveAsync(assignmentId, change, null, cancellationToken);

    public Task<SigningAssignmentManagementResult> SetEnabledAsync(Guid assignmentId, bool enabled, CancellationToken cancellationToken = default)
        => SaveAsync(assignmentId, null, enabled, cancellationToken);

    public async Task<SigningAssignmentManagementResult> DeleteAsync(Guid assignmentId, CancellationToken cancellationToken = default)
    {
        var guard = await sessionGuard.AuthorizeAsync("SigningPermission", requireAdmin: true, requireMfaFresh: true, cancellationToken);
        var auth = await authorizationService.GetCurrentAsync();
        if (!guard.IsAuthorized || !auth.IsAdmin || !auth.IsMfaAuthenticated || !auth.IsMfaFresh ||
            !Guid.TryParse(auth.AdminUserId, out var adminId) ||
            !await db.Users.AsNoTracking().AnyAsync(user => user.Id == adminId && user.IsAdmin && user.Enabled, cancellationToken))
            return SigningAssignmentManagementResult.Failure("A fresh MFA-authenticated administrator session is required.");

        var assignment = await db.SigningAssignments
            .Include(permission => permission.TokenCertificate)
            .SingleOrDefaultAsync(permission => permission.Id == assignmentId, cancellationToken);
        if (assignment is null)
            return SigningAssignmentManagementResult.Failure("Signing permission was not found.");

        try
        {
            await using var transaction = db.Database.IsRelational()
                ? await db.Database.BeginTransactionAsync(cancellationToken)
                : null;
            await TokenMigrationLock.AcquireAsync(
                db, assignment.TokenCertificate.RegisteredTokenId, cancellationToken);
            if (!await db.SigningAssignments.AnyAsync(
                    permission => permission.Id == assignmentId, cancellationToken))
                return SigningAssignmentManagementResult.Failure(
                    "Signing permission was removed by another operation. Reload and retry.");
            db.SigningAssignments.Remove(assignment);
            await auditService.RecordAuditAsync(new AuditRecord(
                "SigningPermission",
                AuditEventTypes.SigningAssignmentDeleted,
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: adminId,
                Metadata: new Dictionary<string, object?>
                {
                    ["assignmentId"] = assignment.Id,
                    ["name"] = assignment.Name,
                    ["userId"] = assignment.UserId,
                    ["apiClientId"] = assignment.ApiClientId,
                    ["certificateId"] = assignment.TokenCertificateId
                }), cancellationToken);
            await db.SaveChangesAsync(cancellationToken);
            if (transaction is not null)
                await transaction.CommitAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            return SigningAssignmentManagementResult.Failure("Permission could not be deleted. Reload and retry.");
        }

        return SigningAssignmentManagementResult.Success(assignmentId, true);
    }

    private async Task<SigningAssignmentManagementResult> SaveAsync(
        Guid? id,
        SigningAssignmentChange? change,
        bool? enabledOverride,
        CancellationToken ct)
    {
        var guard = await sessionGuard.AuthorizeAsync("SigningPermission", requireAdmin: true, requireMfaFresh: true, ct);
        var auth = await authorizationService.GetCurrentAsync();
        if (!guard.IsAuthorized || !auth.IsAdmin || !auth.IsMfaAuthenticated || !auth.IsMfaFresh ||
            !Guid.TryParse(auth.AdminUserId, out var adminId) ||
            !await db.Users.AsNoTracking().AnyAsync(u => u.Id == adminId && u.IsAdmin && u.Enabled, ct))
            return SigningAssignmentManagementResult.Failure("A fresh MFA-authenticated administrator session is required.");
        var assignment = id.HasValue ? await db.SigningAssignments.SingleOrDefaultAsync(p => p.Id == id, ct) : null;
        if (id.HasValue && assignment is null)
            return SigningAssignmentManagementResult.Failure("Signing permission was not found.");
        if (enabledOverride.HasValue && assignment is not null)
        {
            change = new SigningAssignmentChange(
                assignment.Name,
                assignment.UserId,
                assignment.ApiClientId,
                assignment.TokenCertificateId,
                enabledOverride.Value,
                assignment.RequiresAdminApproval,
                assignment.NupkgInnerLimitPolicy,
                assignment.GetNupkgInnerLimitOverrides(),
                assignment.SupportsVsto);
        }
        if (change is null)
            return SigningAssignmentManagementResult.Failure("Permission update is invalid.");
        if (string.IsNullOrWhiteSpace(change.Name) || change.Name.Trim().Length > 255)
            return SigningAssignmentManagementResult.Failure("Permission name is required and must not exceed 255 characters.");
        if (change.UserId.HasValue == change.ApiClientId.HasValue || change.UserId == Guid.Empty || change.ApiClientId == Guid.Empty)
            return SigningAssignmentManagementResult.Failure("Exactly one user or client must be assigned.");
        if (change.NupkgInnerLimitOverrides?.Validate() is { } limitError)
            return SigningAssignmentManagementResult.Failure(limitError);
        if (change.UserId.HasValue && !await db.Users.AsNoTracking().AnyAsync(u => u.Id == change.UserId && (!change.Enabled || u.Enabled), ct))
            return SigningAssignmentManagementResult.Failure("Assigned user was not found or is disabled.");
        if (change.ApiClientId.HasValue)
        {
            var client = await db.ApiClients.AsNoTracking().SingleOrDefaultAsync(
                c => c.Id == change.ApiClientId && c.DeletedAt == null && (!change.Enabled || c.Enabled), ct);
            if (client is null || (change.Enabled && client.IsExpired()))
                return SigningAssignmentManagementResult.Failure("Assigned client was not found, is disabled or has expired.");
        }
        var certificate = await db.TokenCertificates.AsNoTracking().Include(c => c.RegisteredToken)
            .SingleOrDefaultAsync(c => c.Id == change.TokenCertificateId, ct);
        if (certificate is null)
            return SigningAssignmentManagementResult.Failure("Select an enrolled certificate.");
        if (change.SupportsVsto && !CodeSigningCertificatePolicy.SupportsVsto(certificate.Der))
            return SigningAssignmentManagementResult.Failure(
                "VSTO signing requires an RSA code-signing certificate.");
        // A disabled permission may be created to stage access, but its bound
        // certificate/token material must already be usable. Existing enabled
        // permissions can still be disabled for revocation even when the token
        // or certificate has since become unavailable.
        var validateMaterial = !id.HasValue || change.Enabled;
        if (validateMaterial)
        {
            if (!certificate.RegisteredToken.Enabled || certificate.IsRetired ||
                string.IsNullOrWhiteSpace(certificate.Label) || string.IsNullOrWhiteSpace(certificate.KeyId))
                return SigningAssignmentManagementResult.Failure("The certificate has no usable enrolled token/key identity.");
            var eligibility = CodeSigningCertificatePolicy.Validate(certificate.Der, DateTimeOffset.UtcNow);
            if (eligibility is not null) return SigningAssignmentManagementResult.Failure(eligibility);
        }
        if (change.Enabled)
        {
            var key = await keyVerifier.VerifyAsync(SigningPermissionDecision.ToTarget(certificate), ct);
            if (!key.Success || key.KeyId != certificate.KeyId || key.CertificateLabel != certificate.Label)
                return SigningAssignmentManagementResult.Failure(key.Message ?? "The matching private key could not be verified.");
        }
        if (await db.SigningAssignments.AsNoTracking().AnyAsync(p => p.Id != id && p.UserId == change.UserId &&
            p.ApiClientId == change.ApiClientId && p.TokenCertificateId == certificate.Id, ct))
            return SigningAssignmentManagementResult.Failure("This principal already has a permission for this certificate. Edit the existing permission.");
        var principalTransferred = assignment is not null &&
            (assignment.UserId.HasValue || assignment.ApiClientId.HasValue) &&
            (assignment.UserId != change.UserId || assignment.ApiClientId != change.ApiClientId);
        var desiredOverrides = principalTransferred
            ? NupkgInnerLimitOverrides.Empty
            : change.NupkgInnerLimitOverrides ??
              assignment?.GetNupkgInnerLimitOverrides() ??
              NupkgInnerLimitOverrides.Empty;
        if (assignment is not null && assignment.Name == change.Name.Trim() && assignment.UserId == change.UserId &&
            assignment.ApiClientId == change.ApiClientId && assignment.TokenCertificateId == certificate.Id &&
            assignment.Enabled == change.Enabled && assignment.RequiresAdminApproval == change.RequiresAdminApproval &&
            assignment.NupkgInnerLimitPolicy == change.NupkgInnerLimitPolicy &&
            assignment.SupportsVsto == change.SupportsVsto &&
            assignment.GetNupkgInnerLimitOverrides() == desiredOverrides)
            return SigningAssignmentManagementResult.Success(assignment.Id, false);
        var currentGuard = await sessionGuard.AuthorizeAsync("SigningPermission", requireAdmin: true, requireMfaFresh: true, ct);
        var currentAuth = await authorizationService.GetCurrentAsync();
        if (!currentGuard.IsAuthorized || !currentAuth.IsAdmin || !currentAuth.IsMfaAuthenticated || !currentAuth.IsMfaFresh ||
            currentAuth.AdminUserId != auth.AdminUserId || !await db.Users.AsNoTracking().AnyAsync(u => u.Id == adminId && u.Enabled && u.IsAdmin, ct))
            return SigningAssignmentManagementResult.Failure("Administrator authorization changed during certificate validation.");
        assignment ??= new SigningAssignment(change.Name);
        try
        {
            await using var transaction = db.Database.IsRelational()
                ? await db.Database.BeginTransactionAsync(ct)
                : null;
            var sourceIds = new SortedSet<Guid> { certificate.RegisteredTokenId };
            if (assignment.TokenCertificateId != certificate.Id)
            {
                var oldSourceId = await db.TokenCertificates.AsNoTracking()
                    .Where(item => item.Id == assignment.TokenCertificateId)
                    .Select(item => (Guid?)item.RegisteredTokenId)
                    .SingleOrDefaultAsync(ct);
                if (oldSourceId.HasValue)
                    sourceIds.Add(oldSourceId.Value);
            }
            foreach (var sourceId in sourceIds)
                await TokenMigrationLock.AcquireAsync(db, sourceId, ct);

            var lockedCertificate = await db.TokenCertificates.AsNoTracking()
                .Include(item => item.RegisteredToken)
                .SingleAsync(item => item.Id == certificate.Id, ct);
            if (validateMaterial)
            {
                if (!lockedCertificate.RegisteredToken.Enabled || lockedCertificate.IsRetired ||
                    string.IsNullOrWhiteSpace(lockedCertificate.Label) ||
                    string.IsNullOrWhiteSpace(lockedCertificate.KeyId))
                    return SigningAssignmentManagementResult.Failure(
                        "The certificate has no usable enrolled token/key identity.");
                if (change.SupportsVsto && !CodeSigningCertificatePolicy.SupportsVsto(lockedCertificate.Der))
                    return SigningAssignmentManagementResult.Failure(
                        "VSTO signing requires an RSA code-signing certificate.");
                var lockedEligibility = CodeSigningCertificatePolicy.Validate(
                    lockedCertificate.Der, DateTimeOffset.UtcNow);
                if (lockedEligibility is not null)
                    return SigningAssignmentManagementResult.Failure(lockedEligibility);
            }
            if (await db.SigningAssignments.AsNoTracking().AnyAsync(p => p.Id != id &&
                p.UserId == change.UserId && p.ApiClientId == change.ApiClientId &&
                p.TokenCertificateId == certificate.Id, ct))
                return SigningAssignmentManagementResult.Failure(
                    "This principal already has a permission for this certificate. Edit the existing permission.");

            var previousRevision = assignment.Revision;
            assignment.Configure(
                change.Name,
                change.UserId,
                change.ApiClientId,
                certificate.Id,
                change.Enabled,
                change.RequiresAdminApproval,
                change.NupkgInnerLimitPolicy,
                desiredOverrides,
                change.SupportsVsto);
            if (!id.HasValue) db.SigningAssignments.Add(assignment);
            await db.SaveChangesAsync(ct);
            await auditService.RecordAuditAsync(new AuditRecord("SigningPermission",
                id.HasValue ? AuditEventTypes.SigningAssignmentUpdated : AuditEventTypes.SigningAssignmentCreated,
                AuditOutcomes.Success, AuditActorTypes.AdminUser, ActorUserId: adminId,
                Metadata: new Dictionary<string, object?> { ["assignmentId"] = assignment.Id, ["certificateId"] = certificate.Id,
                    ["userId"] = change.UserId, ["apiClientId"] = change.ApiClientId, ["enabled"] = change.Enabled,
                    ["requiresAdminApproval"] = change.RequiresAdminApproval,
                    ["supportsVsto"] = change.SupportsVsto,
                    ["nupkgInnerLimitPolicy"] = change.NupkgInnerLimitPolicy.ToString(),
                    ["nupkgInnerMaxEntries"] = assignment.NupkgInnerMaxEntries,
                    ["nupkgInnerMaxTargets"] = assignment.NupkgInnerMaxTargets,
                    ["nupkgInnerMaxEntryMiB"] = assignment.NupkgInnerMaxEntryMiB,
                    ["nupkgInnerMaxTotalMiB"] = assignment.NupkgInnerMaxTotalMiB,
                    ["numericLimitRevisionPreserved"] = previousRevision == assignment.Revision }), ct);
            if (transaction is not null)
                await transaction.CommitAsync(ct);
        }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            return SigningAssignmentManagementResult.Failure("Permission update conflicted with another operation. Reload and retry.");
        }
        return SigningAssignmentManagementResult.Success(assignment.Id, true);
    }
}
