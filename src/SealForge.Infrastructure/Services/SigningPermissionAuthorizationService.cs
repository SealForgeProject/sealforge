using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Services;

/// <summary>The same fail-closed decision is used at submission and before private-key access.</summary>
public sealed class SigningPermissionAuthorizationService(SealForgeDbContext db) : ISigningPermissionAuthorizationService
{
    public async Task<SigningPermissionDecision> AuthorizeAsync(Guid assignmentId, Guid? userId, Guid? apiClientId,
        CancellationToken cancellationToken = default)
    {
        if (assignmentId == Guid.Empty || userId.HasValue == apiClientId.HasValue ||
            userId == Guid.Empty || apiClientId == Guid.Empty)
            return SigningPermissionDecision.Denied();
        var assignment = await db.SigningAssignments.AsNoTracking()
            .Include(p => p.TokenCertificate).ThenInclude(c => c.RegisteredToken)
            .SingleOrDefaultAsync(p => p.Id == assignmentId && p.Enabled && p.UserId == userId && p.ApiClientId == apiClientId,
                cancellationToken);
        if (assignment is null || !assignment.TokenCertificate.RegisteredToken.Enabled ||
            assignment.TokenCertificate.IsRetired)
            return SigningPermissionDecision.Denied();
        if (userId.HasValue && !await db.Users.AsNoTracking().AnyAsync(u => u.Id == userId && u.Enabled, cancellationToken))
            return SigningPermissionDecision.Denied();
        if (apiClientId.HasValue)
        {
            var client = await db.ApiClients.AsNoTracking().Where(c => c.Id == apiClientId && c.Enabled && c.DeletedAt == null)
                .Select(c => new { c.ExpiresAt, c.Scopes }).SingleOrDefaultAsync(cancellationToken);
            if (client is null || client.ExpiresAt <= DateTimeOffset.UtcNow ||
                !(client.Scopes?.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Contains("submit", StringComparer.OrdinalIgnoreCase) ?? false))
                return SigningPermissionDecision.Denied();
        }
        var certificate = assignment.TokenCertificate;
        if (string.IsNullOrWhiteSpace(certificate.Label) || string.IsNullOrWhiteSpace(certificate.KeyId) ||
            CodeSigningCertificatePolicy.Validate(certificate.Der, DateTimeOffset.UtcNow) is not null)
            return SigningPermissionDecision.Denied();
        return new(assignment, certificate);
    }

    public async Task<SigningPermissionDecision> AuthorizeJobAsync(SigningJob job, CancellationToken cancellationToken = default)
    {
        if (!job.SigningAssignmentId.HasValue)
            return SigningPermissionDecision.Denied();
        var decision = await AuthorizeAsync(job.SigningAssignmentId.Value, job.UserId, job.ApiClientId, cancellationToken);
        if (!decision.MatchesJob(job) || (job.RequiresAdminApproval && job.ApprovedAt is null))
            return SigningPermissionDecision.Denied();
        return decision;
    }
}
