using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

/// <summary>
/// One authorization boundary for interactive job reads and cancellation:
/// a user sees own interactive jobs and jobs of non-deleted API clients they currently own.
/// </summary>
public static class SigningJobAccess
{
    public static IQueryable<SigningJob> VisibleToInteractiveUser(
        this IQueryable<SigningJob> jobs, SealForgeDbContext db, Guid userId) =>
        jobs.Where(job =>
            (job.UserId == userId && job.ApiClientId == null) ||
            (job.UserId == null && job.ApiClientId != null &&
             db.ApiClients.Any(client =>
                 client.Id == job.ApiClientId &&
                 client.OwnerUserId == userId &&
                 client.DeletedAt == null)));
}
