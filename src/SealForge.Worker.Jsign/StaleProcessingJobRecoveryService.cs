using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Recovers signing jobs left in Processing after a worker crash or OOM kill.
/// The artifact is verified against the job's authorized certificate fingerprint
/// before it is finalized. No signing operation is replayed: an in-place artifact
/// may already be signed, so the safe outcomes are verified-ready or failed-closed.
/// </summary>
public sealed class StaleProcessingJobRecoveryService(
    SealForgeDbContext db,
    IArtifactStorage storage,
    IVerificationTool verification,
    ISigningPermissionAuthorizationService permissions,
    ILogger<StaleProcessingJobRecoveryService> logger,
    string? nupkgWorkspaceRoot = null)
{
    private readonly string _nupkgWorkspaceRoot =
        string.IsNullOrWhiteSpace(nupkgWorkspaceRoot) ? string.Empty : nupkgWorkspaceRoot;

    private const string RecoveryErrorCode = "WORKER_INTERRUPTED";

    private enum RecoveryOutcome { Recovered, Failed, LostClaim }

    // Marks a row another recovery pass already picked up. The lease stays
    // expired so the finalize path still accepts the recovered output.
    private const string RecoveryLeasePrefix = "recovery:";
    private const string RecoveryFailedReason =
        "Worker interrupted before completion. The artifact could not be verified; resubmit the job.";

    public async Task<int> RecoverAsync(CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var nullLeaseCutoff = now.AddMinutes(-5);
        var staleIds = await db.SigningJobs
            .Where(job =>
                job.Status == SigningJobStatus.Processing &&
                ((job.LeaseExpiresAt != null && job.LeaseExpiresAt <= now) ||
                 (job.LeaseExpiresAt == null &&
                  (job.LeasedAt ?? job.CreatedAt) <= nullLeaseCutoff)))
            .OrderBy(job => job.LeaseExpiresAt ?? job.CreatedAt)
            .Take(20)
            .Select(job => job.Id)
            .ToListAsync(cancellationToken);

        var recovered = 0;
        var recoveryOwner = RecoveryLeasePrefix + Guid.NewGuid().ToString("N");
        foreach (var jobId in staleIds)
        {
            // Claim the still-expired lease atomically before any storage work.
            // A heartbeat that renewed the lease between the select and this
            // point makes the claim match nothing, so a live job is never
            // treated as stale.
            if (!await TryClaimAsync(jobId, recoveryOwner, now, nullLeaseCutoff, cancellationToken))
                continue;

            // Re-query after every failure. ChangeTracker.Clear() detaches the
            // remaining candidates; reusing those detached entities could save
            // nothing and still delete their inputs.
            var job = await db.SigningJobs.SingleOrDefaultAsync(
                candidate => candidate.Id == jobId, cancellationToken);
            if (job is null || job.Status != SigningJobStatus.Processing ||
                !string.Equals(job.LeasedBy, recoveryOwner, StringComparison.Ordinal))
                continue;

            try
            {
                if (await RecoverJobAsync(job, recoveryOwner, cancellationToken))
                    recovered++;
            }
            catch (DbUpdateConcurrencyException)
            {
                logger.LogInformation(
                    "Skipped stale job {JobId}; another process changed it during recovery.",
                    job.Id);
                db.ChangeTracker.Clear();
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Could not recover stale job {JobId}.", job.Id);
                db.ChangeTracker.Clear();
            }
        }

        if (recovered > 0)
            logger.LogInformation("Recovered {Count} stale signing job(s).", recovered);

        return recovered;
    }

    private async Task<bool> TryClaimAsync(
        Guid jobId,
        string recoveryOwner,
        DateTimeOffset now,
        DateTimeOffset nullLeaseCutoff,
        CancellationToken cancellationToken)
    {
        var claimNow = DateTimeOffset.UtcNow;
        var claimUntil = claimNow.AddMinutes(30);
        if (db.Database.IsRelational())
        {
            var claimed = await db.SigningJobs
                .Where(job =>
                    job.Id == jobId &&
                    job.Status == SigningJobStatus.Processing &&
                    // A live recovery claim excludes other recoverers; a
                    // crashed claim becomes reclaimable when it expires.
                    (job.LeasedBy == null ||
                     !job.LeasedBy.StartsWith(RecoveryLeasePrefix) ||
                     (job.LeaseExpiresAt != null && job.LeaseExpiresAt <= now)) &&
                    ((job.LeaseExpiresAt != null && job.LeaseExpiresAt <= now) ||
                     (job.LeaseExpiresAt == null &&
                      (job.LeasedAt ?? job.CreatedAt) <= nullLeaseCutoff)))
                .ExecuteUpdateAsync(
                    setters => setters
                        .SetProperty(job => job.LeasedBy, recoveryOwner)
                        .SetProperty(job => job.LeasedAt, claimNow)
                        .SetProperty(job => job.LeaseExpiresAt, claimUntil),
                    cancellationToken);
            return claimed == 1;
        }

        // In-memory tests: the provider supports neither ExecuteUpdate nor
        // multi-process updates, so the expiry check is sufficient.
        var candidate = await db.SigningJobs.SingleOrDefaultAsync(
            job => job.Id == jobId, cancellationToken);
        if (candidate is null || candidate.Status != SigningJobStatus.Processing)
            return false;
        var expired = candidate.LeaseExpiresAt is { } leaseExpiry
            ? leaseExpiry <= now
            : (candidate.LeasedAt ?? candidate.CreatedAt) <= nullLeaseCutoff;
        var recoveryClaimed = candidate.LeasedBy?.StartsWith(RecoveryLeasePrefix, StringComparison.Ordinal) == true;
        if (recoveryClaimed && !expired)
            return false;
        if (!expired || !candidate.TryClaimExpiredLease(recoveryOwner, TimeSpan.FromMinutes(30)))
            return false;
        await db.SaveChangesAsync(cancellationToken);
        return true;
    }

    private async Task<bool> RecoverJobAsync(
        SigningJob job,
        string recoveryOwner,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(job.InputArtifactReference) ||
            string.IsNullOrWhiteSpace(job.CertificateFingerprint))
        {
            await FailAsync(
                job,
                "The uploaded artifact or authorized signer fingerprint is missing; resubmit the job.",
                detail: null,
                cancellationToken);
            await DeleteJobProcessingDataAsync(job);
            return false;
        }

        // A recovered package proves only the outer package signature. For a
        // job that also signs files inside the package, the completed inner
        // signatures leave no durable evidence after a crash, so a partially
        // rebuilt package must not be published as a success.
        if (job.HasNupkgInnerSelection)
        {
            await FailAsync(
                job,
                "Worker interrupted during NuGet inner-file signing. The completed inner " +
                "signatures cannot be proven; resubmit the job.",
                detail: null,
                cancellationToken);
            await DeleteJobProcessingDataAsync(job);
            return false;
        }

        if (job.ArtifactType == ArtifactType.Vsto)
        {
            await FailAsync(
                job,
                "Worker interrupted during VSTO manifest signing. A partial or unverified bundle is never published; resubmit the job.",
                detail: null,
                cancellationToken);
            await DeleteJobProcessingDataAsync(job);
            return false;
        }

        string processingCopyPath;
        try
        {
            processingCopyPath = await storage.CreateProcessingCopyAsync(
                job.InputArtifactReference,
                job.Id.ToString("N"),
                cancellationToken);
        }
        catch (Exception ex)
        {
            await FailAsync(
                job,
                "The uploaded artifact is no longer available; resubmit the job.",
                ex.Message,
                cancellationToken);
            await DeleteJobProcessingDataAsync(job);
            return false;
        }

        var terminalStateSaved = false;
        try
        {
            var outcome = await RecoverJobWithCopyAsync(
                job, processingCopyPath, recoveryOwner, cancellationToken);
            if (outcome == RecoveryOutcome.LostClaim)
                return false; // another owner won; leave its files alone

            // Both the success and failure paths persist a terminal state
            // before returning. Only then is it safe to discard the signed copy.
            terminalStateSaved = true;
            return outcome == RecoveryOutcome.Recovered;
        }
        finally
        {
            if (terminalStateSaved)
            {
                try
                {
                    await storage.DeleteProcessingCopyAsync(processingCopyPath, CancellationToken.None);
                }
                catch (Exception ex)
                {
                    logger.LogWarning(
                        ex,
                        "Recovered job {JobId}, but its processing copy could not be deleted.",
                        job.Id);
                }

                try
                {
                    File.Delete(processingCopyPath + ".vsto.tmp");
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }

                DeleteNupkgWorkspace(job);
            }
        }
    }

    private async Task<RecoveryOutcome> RecoverJobWithCopyAsync(
        SigningJob job,
        string processingPath,
        string recoveryOwner,
        CancellationToken cancellationToken)
    {
        var authorization = await permissions.AuthorizeJobAsync(job, cancellationToken);
        if (!authorization.IsAuthorized)
        {
            await FailAsync(
                job,
                "The signing permission is no longer valid; resubmit the job.",
                authorization.Error,
                cancellationToken);
            return RecoveryOutcome.Failed;
        }

        var verificationResult = await verification.VerifyAsync(
            processingPath,
            job.ArtifactType,
            job.CertificateFingerprint!,
            cancellationToken);
        if (!verificationResult.IsSigned)
        {
            await FailAsync(
                job,
                RecoveryFailedReason,
                verificationResult.Detail ?? verificationResult.Message,
                cancellationToken);
            return RecoveryOutcome.Failed;
        }

        var fileHash = await ComputeSha256HashAsync(processingPath, cancellationToken);

        // Lock the job row first so another recovery attempt cannot publish or
        // delete this job's output while this one is finalizing. The ownership
        // read after the lock is stable for the whole transaction.
        await using var publishTransaction = db.Database.IsRelational()
            ? await db.Database.BeginTransactionAsync(cancellationToken)
            : null;
        string? outputReference = null;
        if (publishTransaction is not null)
        {
            await db.Database.ExecuteSqlInterpolatedAsync(
                $@"SELECT 1 FROM signing_jobs WHERE ""Id"" = {job.Id} FOR UPDATE",
                cancellationToken);
            var dbLease = await db.SigningJobs
                .AsNoTracking()
                .Where(candidate => candidate.Id == job.Id)
                .Select(candidate => new { candidate.Status, candidate.LeasedBy })
                .SingleOrDefaultAsync(cancellationToken);
            if (dbLease is not { Status: SigningJobStatus.Processing } ||
                !string.Equals(dbLease.LeasedBy, recoveryOwner, StringComparison.Ordinal))
            {
                logger.LogInformation(
                    "Skipped recovered job {JobId}; its recovery claim was taken over.",
                    job.Id);
                await publishTransaction.RollbackAsync(cancellationToken);
                return RecoveryOutcome.LostClaim;
            }

            await SigningAuthorizationLock.AcquireAsync(
                db,
                job.SigningAssignmentId,
                job.TokenCertificateId,
                job.RegisteredTokenId,
                cancellationToken);
        }

        outputReference = await storage.StoreForJobAsync(
            processingPath,
            "output",
            job.Id.ToString("N") + Guid.NewGuid().ToString("N"),
            cancellationToken);

        var publishPermission = await ReadPermissionAsync(job, cancellationToken);
        if (!publishPermission.IsAuthorized ||
            (job.SigningAssignmentId.HasValue && !publishPermission.MatchesJob(job)))
        {
            // Commit the denial (and its audit) while the job row is still
            // locked, then remove only this attempt's private output.
            await FailAsync(
                job,
                "The signing permission was revoked, changed or is unavailable.",
                publishPermission.Error,
                cancellationToken);
            if (publishTransaction is not null)
                await publishTransaction.CommitAsync(cancellationToken);
            try
            {
                if (outputReference is not null)
                    await storage.DeleteAsync(outputReference, CancellationToken.None);
            }
            catch
            {
                // Best-effort cleanup; the job already failed closed.
            }

            return RecoveryOutcome.Failed;
        }

        job.RecoverVerifiedOutput(outputReference!, fileHash, expectedRecoveryOwner: recoveryOwner);
        var evidenceMetadata = new Dictionary<string, object?>
        {
            ["recoveredAfterLeaseExpiry"] = true,
            ["certificateFingerprint"] = job.CertificateFingerprint,
            ["fileHash"] = fileHash
        };
        db.AuditEvents.Add(AuditEventFactory.Create(new AuditRecord(
            "SigningLifecycle",
            AuditEventTypes.VerificationSucceeded,
            AuditOutcomes.Success,
            AuditActorTypes.Worker,
            JobId: job.Id,
            ClientCorrelationId: job.ClientCorrelationId,
            Metadata: evidenceMetadata)));
        db.AuditEvents.Add(AuditEventFactory.Create(new AuditRecord(
            "SigningLifecycle",
            AuditEventTypes.SigningRecovered,
            AuditOutcomes.Success,
            AuditActorTypes.Worker,
            JobId: job.Id,
            ClientCorrelationId: job.ClientCorrelationId,
            Metadata: evidenceMetadata)));
        await db.SaveChangesAsync(cancellationToken);
        if (publishTransaction is not null)
            await publishTransaction.CommitAsync(cancellationToken);

        try
        {
            await storage.DeleteAsync(job.InputArtifactReference!, CancellationToken.None);
        }
        catch (Exception ex)
        {
            logger.LogWarning(
                ex,
                "Recovered job {JobId}, but its input artifact could not be deleted.",
                job.Id);
        }

        logger.LogInformation(
            "Recovered stale job {JobId} as ReadyForDownload after lease expiry.",
            job.Id);
        return RecoveryOutcome.Recovered;
    }

    private async Task DeleteJobProcessingDataAsync(SigningJob job)
    {
        if (!string.IsNullOrWhiteSpace(job.InputArtifactReference))
        {
            try
            {
                await storage.DeleteProcessingCopyForJobAsync(
                    job.InputArtifactReference,
                    job.Id.ToString("N"),
                    CancellationToken.None);
            }
            catch (Exception ex)
            {
                logger.LogWarning(
                    ex,
                    "Failed stale job {JobId}, but its processing copy could not be deleted.",
                    job.Id);
            }
        }

        DeleteNupkgWorkspace(job);
    }

    private void DeleteNupkgWorkspace(SigningJob job)
    {
        if (_nupkgWorkspaceRoot.Length == 0)
            return;

        try
        {
            var path = Path.Combine(_nupkgWorkspaceRoot, job.Id.ToString("N"));
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch (Exception ex)
        {
            logger.LogWarning(
                ex,
                "Job {JobId} finished, but its NuGet workspace could not be deleted.",
                job.Id);
        }
    }

    private async Task<SigningPermissionDecision> ReadPermissionAsync(
        SigningJob job,
        CancellationToken cancellationToken)
    {
        try
        {
            return await permissions.AuthorizeJobAsync(job, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return SigningPermissionDecision.Denied();
        }
    }

    private async Task FailAsync(
        SigningJob job,
        string reason,
        string? detail,
        CancellationToken cancellationToken)
    {
        job.RecordSignFailure(reason, detail, RecoveryErrorCode);
        job.ReleaseLease();
        db.AuditEvents.Add(AuditEventFactory.Create(new AuditRecord(
            "SigningLifecycle",
            AuditEventTypes.SigningRecoveryFailed,
            AuditOutcomes.Failure,
            AuditActorTypes.Worker,
            JobId: job.Id,
            ClientCorrelationId: job.ClientCorrelationId,
            Metadata: new Dictionary<string, object?>
            {
                ["recoveredAfterLeaseExpiry"] = false,
                ["errorCode"] = RecoveryErrorCode
            })));
        await db.SaveChangesAsync(cancellationToken);

        logger.LogWarning(
            "Failed stale job {JobId} closed after lease expiry; no signing operation was replayed.",
            job.Id);
    }

    private static async Task<string> ComputeSha256HashAsync(
        string filePath,
        CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(filePath);
        var hash = await SHA256.HashDataAsync(stream, cancellationToken);
        return Convert.ToHexStringLower(hash);
    }
}
