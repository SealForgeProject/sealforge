using Microsoft.EntityFrameworkCore;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Persistence;

/// <summary>
/// Single call site for the database authorization locks. The worker role has
/// only EXECUTE on the SECURITY DEFINER functions, not table UPDATE rights.
/// </summary>
public static class SigningAuthorizationLock
{
    public static Task AcquireAsync(
        SealForgeDbContext db,
        Guid? assignmentId,
        Guid? certificateId,
        Guid? tokenId,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlInterpolatedAsync(
            $@"SELECT public.sealforge_lock_signing_authorization(
                {assignmentId}, {certificateId}, {tokenId})",
            cancellationToken);

    public static Task AcquireForUpdateAsync(
        SealForgeDbContext db,
        Guid? assignmentId,
        Guid? certificateId,
        Guid? tokenId,
        CancellationToken cancellationToken = default) =>
        db.Database.ExecuteSqlInterpolatedAsync(
            $@"SELECT public.sealforge_lock_signing_authorization_for_update(
                {assignmentId}, {certificateId}, {tokenId})",
            cancellationToken);
}
