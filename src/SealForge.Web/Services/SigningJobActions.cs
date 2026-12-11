using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;

namespace SealForge.Web.Services;

public enum SigningJobAction { Cancel, Approve, Reject }

public enum SigningJobActionOutcome { Success, NotFound, Forbidden, Conflict }

public sealed record SigningJobActionResult(SigningJobActionOutcome Outcome, string? Error = null, SigningJob? Job = null);

public sealed class SigningJobActions(IServiceScopeFactory scopeFactory, ISessionAuthorizationGuard sessionGuard)
{
    public async Task<SigningJobActionResult> ApplyInteractiveAsync(Guid jobId, ClaimsPrincipal principal,
        SigningJobAction action, bool asAdmin, CancellationToken ct = default)
    {
        var guard = await sessionGuard.AuthorizeAsync(principal, "SigningLifecycle", asAdmin, asAdmin, ct);
        if (!guard.IsAuthorized || (!asAdmin && action != SigningJobAction.Cancel) ||
            !Guid.TryParse(principal.FindFirstValue(ClaimTypes.NameIdentifier), out var userId) ||
            !Guid.TryParse(principal.FindFirstValue(AuthConstants.AdminUserIdClaim), out var sessionUserId) ||
            sessionUserId != userId)
            return new(SigningJobActionOutcome.Forbidden, guard.FailureReason ?? "You are not authorized for this action.");

        return await ApplyAsync(jobId, action, userId, asAdmin ? AuditActorTypes.AdminUser : AuditActorTypes.User, ct);
    }

    public Task<SigningJobActionResult> CancelApiAsync(Guid jobId, ClaimsPrincipal principal, CancellationToken ct = default)
    {
        if (principal.Identity is not { IsAuthenticated: true } ||
            !principal.HasClaim(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodApiKey) ||
            !Guid.TryParse(principal.FindFirstValue(ClaimTypes.NameIdentifier), out var clientId))
            return Task.FromResult(new SigningJobActionResult(SigningJobActionOutcome.Forbidden));

        // The API route requires the submit scope through the API-client policy.
        return ApplyAsync(jobId, SigningJobAction.Cancel, clientId, AuditActorTypes.ApiClient, ct);
    }

    private async Task<SigningJobActionResult> ApplyAsync(Guid jobId, SigningJobAction action, Guid actorId,
        string actorType, CancellationToken ct)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        // Interactive users act as job owners only; approval stays an administrator action.
        if (actorType == AuditActorTypes.User && action != SigningJobAction.Cancel)
            return new(SigningJobActionOutcome.Forbidden, "Only an administrator can approve or reject a signing job.");
        if (actorType == AuditActorTypes.AdminUser && !await db.Users.AsNoTracking()
            .AnyAsync(user => user.Id == actorId && user.IsAdmin && user.Enabled, ct))
            return new(SigningJobActionOutcome.Forbidden, "A current administrator account is required.");

        var query = db.SigningJobs.AsQueryable();
        if (actorType == AuditActorTypes.ApiClient)
            query = query.Where(job => job.ApiClientId == actorId && job.UserId == null);
        else if (actorType == AuditActorTypes.User)
            query = query.VisibleToInteractiveUser(db, actorId);

        var job = await query.SingleOrDefaultAsync(job => job.Id == jobId, ct);
        if (job is null)
            return new(SigningJobActionOutcome.NotFound, "Signing job not found.");

        string eventType;
        switch (action)
        {
            case SigningJobAction.Cancel when job.CanCancel:
                job.Cancel();
                eventType = AuditEventTypes.JobCancelled;
                break;
            case SigningJobAction.Approve when job.Status == SigningJobStatus.PendingApproval:
                var permissions = scope.ServiceProvider.GetRequiredService<ISigningPermissionAuthorizationService>();
                if (!job.RequiresAdminApproval || job.SigningAssignmentId is not { } permissionId ||
                    !(await permissions.AuthorizeAsync(permissionId, job.UserId, job.ApiClientId, ct)).MatchesJob(job))
                    return new(SigningJobActionOutcome.Conflict, "The signing permission changed or is unavailable.");

                job.Approve();
                eventType = AuditEventTypes.JobApproved;
                break;
            case SigningJobAction.Reject when job.Status == SigningJobStatus.PendingApproval:
                job.Reject();
                eventType = AuditEventTypes.JobRejected;
                break;
            default:
                return new(SigningJobActionOutcome.Conflict, action == SigningJobAction.Cancel
                    ? "This job has been picked up by a worker or is no longer cancellable."
                    : "This job is no longer awaiting approval.");
        }

        db.AuditEvents.Add(new AuditEvent("SigningLifecycle", eventType, AuditOutcomes.Success, actorType,
            actorUserId: actorType == AuditActorTypes.ApiClient ? null : actorId,
            actorApiClientId: actorType == AuditActorTypes.ApiClient ? actorId : null,
            jobId: job.Id, clientCorrelationId: job.ClientCorrelationId,
            data: actorType == AuditActorTypes.User && job.ApiClientId is { } actedForClientId
                ? $"Acted for API client {actedForClientId}."
                : null));
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            return new(SigningJobActionOutcome.Conflict, "Another action changed this job. Refresh and try again.");
        }

        return new(SigningJobActionOutcome.Success, Job: job);
    }
}
