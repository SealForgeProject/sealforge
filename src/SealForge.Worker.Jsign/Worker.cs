using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Services;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Processes one leased job at a time through <see cref="SigningJobProcessor"/>.
/// Reauthorizes the immutable permission target before obtaining that token's PIN failure state.
/// A key-access failure zeroizes the PIN and requires explicit administrator recovery; failed jobs are not retried.
/// </summary>
public class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly IServiceProvider _serviceProvider;
    private readonly string _workerId;

    /// <summary>
    /// Interval between queue polls when no job is available.
    /// </summary>
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Duration for each job lease.
    /// </summary>
    private static readonly TimeSpan LeaseDuration = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Lease renewal cadence. Two missed renewals still leave a full lease
    /// window, but a failed renewal stops work immediately.
    /// </summary>
    private static readonly TimeSpan LeaseRenewInterval = TimeSpan.FromMinutes(1);

    public Worker(ILogger<Worker> logger, IServiceProvider serviceProvider)
    {
        _logger = logger;
        _serviceProvider = serviceProvider;
        _workerId = $"worker-{Environment.MachineName}-{Guid.NewGuid():N}";
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "SealForge Worker starting. WorkerId: {WorkerId}", _workerId);

        await RecoverBlockedJobsAsync(stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await ProcessNextJobAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unhandled error in worker loop for {WorkerId}", _workerId);
                // Brief delay before restarting the loop (not job replay)
                await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken);
            }
        }

        _logger.LogInformation(
            "SealForge Worker stopping. WorkerId: {WorkerId}", _workerId);
    }

    private async Task RecoverBlockedJobsAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var scope = _serviceProvider.CreateScope();
            var queueService = scope.ServiceProvider.GetRequiredService<SigningJobQueueService>();
            var requeued = await queueService.RequeueBlockedJobsWithUnlockedKeyAsync(stoppingToken);
            if (requeued > 0)
            {
                _logger.LogInformation(
                    "Requeued {Count} token-blocked job(s) after startup key-state recovery.",
                    requeued);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Startup token-blocked job recovery failed.");
        }
    }

    /// <summary>
    /// Process the next available job. If no job is available, wait and return.
    /// Single concurrency: acquires at most one job per call.
    /// No repeated failed-job processing on failure.
    /// </summary>
    private async Task ProcessNextJobAsync(CancellationToken stoppingToken)
    {
        using var scope = _serviceProvider.CreateScope();
        var services = scope.ServiceProvider;

        var queueService = services.GetRequiredService<SigningJobQueueService>();
        var dbContext = services.GetRequiredService<SealForgeDbContext>();
        var processor = services.GetRequiredService<SigningJobProcessor>();
        var pinProvider = services.GetService<ISecretFileLeaseProvider>();

        // A previous worker may have been OOM-killed mid-pipeline. Recover
        // expired Processing jobs before leasing new work: finalize a verified
        // artifact or close it failed; never replay an in-place signing step.
        await services.GetRequiredService<StaleProcessingJobRecoveryService>()
            .RecoverAsync(stoppingToken);

        // A usable PIN resumes PIN-held jobs, never jobs awaiting a human decision.
        if (pinProvider is not null)
        {
            try
            {
                var pinStatus = await pinProvider.GetStatusAsync("token_pin", stoppingToken);
                if (pinStatus.Available)
                    await queueService.RequeueAwaitingPinJobsAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "PIN preflight failed; PIN-held jobs remain held.");
                // Discard any staged requeues before attempting to lease a job.
                dbContext.ChangeTracker.Clear();
            }
        }

        // 1. Try to acquire the next queued job (single lease per call)
        var job = await queueService.TryAcquireNextQueuedJobAsync(
            _workerId, LeaseDuration, stoppingToken);

        if (job == null)
        {
            // No work available — wait before polling again
            await Task.Delay(PollInterval, stoppingToken);
            return;
        }

        _logger.LogInformation(
            "Acquired job {JobId} ({FileName}) for processing. WorkerId: {WorkerId}",
            job.Id, job.FileName, _workerId);

        // Wrap job processing in a structured logging scope so every log
        // emitted during this job carries top-level jobId (+ correlationId)
        // in the JSON output, enabling jq 'select(.jobId==\"...\")' filtering.
        var scopeState = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["jobId"] = job.Id
        };
        if (!string.IsNullOrWhiteSpace(job.ClientCorrelationId))
            scopeState["correlationId"] = job.ClientCorrelationId;

        using var _ = _logger.BeginScope(scopeState);

        using var jobCancellation = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var heartbeat = Task.FromResult(false);
        var releaseAllowed = false;
        try
        {
            var jobToken = jobCancellation.Token;
            job.StartProcessing();
            // Persist Processing before the signing pipeline starts. The lease
            // row must never stay Queued while a signing operation is running:
            // a crash would otherwise let the job be leased and signed again.
            if (!await AlignLeaseConcurrencyValuesAsync(
                    dbContext, job, _workerId, SigningJobStatus.Queued, stoppingToken))
                return;
            await dbContext.SaveChangesAsync(stoppingToken);
            heartbeat = RunLeaseHeartbeatAsync(job.Id, jobCancellation);

            var authorization = services.GetRequiredService<ISigningPermissionAuthorizationService>();
            var decision = await authorization.AuthorizeJobAsync(job, jobToken);
            if (!decision.IsAuthorized)
            {
                job.RecordSignFailure("The signing permission was revoked, changed or is unavailable.", errorCode: "SIGNING_PERMISSION_DENIED");
                await services.GetRequiredService<IAuditService>().RecordAuditAsync(new AuditRecord("SigningLifecycle",
                    AuditEventTypes.SigningFailed, AuditOutcomes.Denied, AuditActorTypes.Worker, JobId: job.Id,
                    Metadata: new Dictionary<string, object?> { ["assignmentId"] = job.SigningAssignmentId }), jobToken);
                jobCancellation.Cancel();
                if (await heartbeat)
                    return;
                if (!await StillOwnsLeaseAsync(dbContext, job, _workerId, CancellationToken.None))
                    return;
                if (!await AlignLeaseConcurrencyValuesAsync(
                        dbContext, job, _workerId, SigningJobStatus.Processing, CancellationToken.None))
                    return;
                await dbContext.SaveChangesAsync(CancellationToken.None);
                releaseAllowed = true;
                return;
            }
            var keyAccessState = await GetOrCreateTokenKeyAccessStateAsync(dbContext, decision.Target!.RegisteredTokenId, jobToken);

            // 4. Run the signing pipeline
            var finalStatus = await processor.ProcessAsync(job, keyAccessState, jobToken);

            // Stop renewing before the final write so the heartbeat cannot
            // change the lease between the alignment and the release.
            jobCancellation.Cancel();
            if (await heartbeat)
                return;

            // 5. Re-authorize the immutable target one last time, immediately
            // before the ReadyForDownload write. The permission row is locked
            // for the duration of the authorization and the status write, so a
            // concurrent revoke either lands before the check or after the
            // commit, never inside the window.
            await using var finalTransaction = dbContext.Database.IsRelational()
                ? await dbContext.Database.BeginTransactionAsync(CancellationToken.None)
                : null;
            if (finalTransaction is not null)
            {
                // Lock the job row first: stale recovery claims and final writes
                // serialize on it, and the ownership read below is then stable
                // for the whole transaction.
                await dbContext.Database.ExecuteSqlInterpolatedAsync(
                    $@"SELECT 1 FROM signing_jobs WHERE ""Id"" = {job.Id} FOR UPDATE",
                    CancellationToken.None);
                var dbLease = await dbContext.SigningJobs
                    .AsNoTracking()
                    .Where(candidate => candidate.Id == job.Id)
                    .Select(candidate => new { candidate.Status, candidate.LeasedBy })
                    .SingleOrDefaultAsync(CancellationToken.None);
                if (dbLease is not { Status: SigningJobStatus.Processing } ||
                    !string.Equals(dbLease.LeasedBy, _workerId, StringComparison.Ordinal))
                {
                    _logger.LogWarning(
                        "Job {JobId} lost its lease before the final write; abandoning it. WorkerId: {WorkerId}",
                        job.Id, _workerId);
                    return;
                }

                // Lock the authorization rows through the SECURITY DEFINER
                // function. The worker role has no table UPDATE privilege, so a
                // direct FOR SHARE would fail. Locks are held until commit.
                await SigningAuthorizationLock.AcquireAsync(
                    dbContext,
                    job.SigningAssignmentId,
                    job.TokenCertificateId,
                    job.RegisteredTokenId,
                    CancellationToken.None);

            }

            if (finalStatus == SigningJobStatus.ReadyForDownload)
            {
                var finalAuthorization = await services
                    .GetRequiredService<ISigningPermissionAuthorizationService>()
                    .AuthorizeJobAsync(job, CancellationToken.None);
                if (!finalAuthorization.IsAuthorized ||
                    (job.SigningAssignmentId.HasValue && !finalAuthorization.MatchesJob(job)))
                {
                    if (job.OutputArtifactReference is { } revokedOutput)
                    {
                        try
                        {
                            await services.GetRequiredService<IArtifactStorage>()
                                .DeleteAsync(revokedOutput, CancellationToken.None);
                        }
                        catch (Exception ex)
                        {
                            _logger.LogWarning(
                                ex,
                                "Could not delete the output of job {JobId} after a late revocation.",
                                job.Id);
                        }
                    }

                    job.FailAfterPublishDenial(
                        "The signing permission was revoked, changed or is unavailable.",
                        errorCode: "PERMISSION_REVOKED");
                    dbContext.AuditEvents.Add(AuditEventFactory.Create(new AuditRecord(
                        "SigningLifecycle",
                        AuditEventTypes.SigningFailed,
                        AuditOutcomes.Denied,
                        AuditActorTypes.Worker,
                        JobId: job.Id,
                        ClientCorrelationId: job.ClientCorrelationId,
                        Metadata: new Dictionary<string, object?>
                        {
                            ["stage"] = "PublishAuthorization",
                            ["errorCode"] = "PERMISSION_REVOKED"
                        })));
                    finalStatus = job.Status;
                }
            }

            // 6. Save the job state, completion audit and key-access changes in
            // one transaction. The audit must not become durable before the
            // ReadyForDownload state it records.
            if (finalStatus == SigningJobStatus.ReadyForDownload &&
                job.CompletionMetadata is { } completionMetadata)
            {
                dbContext.AuditEvents.Add(AuditEventFactory.Create(new AuditRecord(
                    "SigningLifecycle",
                    AuditEventTypes.SigningPipelineCompleted,
                    AuditOutcomes.Success,
                    AuditActorTypes.Worker,
                    JobId: job.Id,
                    ClientCorrelationId: job.ClientCorrelationId,
                    Metadata: completionMetadata)));
            }

            if (!await StillOwnsLeaseAsync(dbContext, job, _workerId, CancellationToken.None))
            {
                _logger.LogWarning(
                    "Job {JobId} is no longer leased by this worker; skipping the final write. WorkerId: {WorkerId}",
                    job.Id, _workerId);
                return;
            }

            // A retryable soft-lock can be requeued as soon as this status
            // commits. Remove the attempt copy under the job lock first, or the
            // retry would reuse a copy that may already contain signed inner
            // files. Failure aborts the transaction (job stays recoverable).
            if (finalStatus == SigningJobStatus.BlockedByTokenState &&
                !string.IsNullOrWhiteSpace(job.InputArtifactReference))
            {
                await services.GetRequiredService<IArtifactStorage>()
                    .DeleteProcessingCopyForJobAsync(
                        job.InputArtifactReference,
                        job.Id.ToString("N"),
                        CancellationToken.None);
            }

            if (!await AlignLeaseConcurrencyValuesAsync(
                    dbContext, job, _workerId, SigningJobStatus.Processing, CancellationToken.None))
                return;
            await dbContext.SaveChangesAsync(CancellationToken.None);
            if (finalTransaction is not null)
                await finalTransaction.CommitAsync(CancellationToken.None);
            releaseAllowed = true;

            // Delete the uploaded input and the job-keyed processing copy only
            // after the terminal DB state is durable. A crash between signing
            // and this point must leave both recoverable.
            await TryDeleteInputAfterFinalizationAsync(job, finalStatus);
            await TryDeleteProcessingCopyAfterFinalizationAsync(job, finalStatus);

            if (pinProvider is not null)
            {
                var singleUse = await services
                    .GetRequiredService<WorkerTokenConfigurationResolver>()
                    .ReadPinSingleUsePolicyAsync(CancellationToken.None);
                if (singleUse)
                {
                    try
                    {
                        await pinProvider.ZeroizeAsync("token_pin", CancellationToken.None);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(
                            ex,
                            "Single-use PIN zeroization failed after job {JobId}. WorkerId: {WorkerId}",
                            job.Id, _workerId);
                    }
                }
            }

            _logger.LogInformation(
                "Job {JobId} finished with status {Status}. WorkerId: {WorkerId}",
                job.Id, finalStatus, _workerId);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Leave the job Processing for stale recovery. It still holds a
            // lease (or will expire) and must not be recorded as failed by a
            // clean worker shutdown.
            _logger.LogInformation(
                "Job {JobId} interrupted by worker shutdown; leaving it Processing for recovery. WorkerId: {WorkerId}",
                job.Id, _workerId);
        }
        catch (OperationCanceledException) when (jobCancellation.IsCancellationRequested)
        {
            _logger.LogError(
                "Job {JobId} stopped because its lease could not be renewed. WorkerId: {WorkerId}",
                job.Id, _workerId);
        }
        catch (Exception ex) when (stoppingToken.IsCancellationRequested)
        {
            _logger.LogInformation(
                ex,
                "Job {JobId} interrupted by worker shutdown; leaving it Processing for recovery. WorkerId: {WorkerId}",
                job.Id, _workerId);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Error processing job {JobId}. WorkerId: {WorkerId}",
                job.Id, _workerId);

            jobCancellation.Cancel();
            if (await heartbeat)
                return;

            // Discard anything staged by the failed write (including a success
            // audit) and reload the durable row, so the failure transition
            // cannot persist the success event it is supposed to replace.
            try
            {
                dbContext.ChangeTracker.Clear();
                var durableJob = await dbContext.SigningJobs
                    .SingleOrDefaultAsync(candidate => candidate.Id == job.Id, CancellationToken.None);
                if (durableJob is null)
                    return;
                job = durableJob;

                if (job.Status == SigningJobStatus.ReadyForDownload)
                {
                    job.FailAfterPublishDenial($"Unexpected processing error: {ex.Message}");
                }
                else if (job.Status == SigningJobStatus.Processing)
                {
                    job.RecordSignFailure($"Unexpected processing error: {ex.Message}");
                }
                else
                {
                    // Already terminal; nothing to persist.
                    return;
                }

                dbContext.AuditEvents.Add(AuditEventFactory.Create(new AuditRecord(
                    "SigningLifecycle",
                    AuditEventTypes.SigningFailed,
                    AuditOutcomes.Failure,
                    AuditActorTypes.Worker,
                    JobId: job.Id,
                    ClientCorrelationId: job.ClientCorrelationId,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["stage"] = "FinalWriteRecovery",
                        ["reason"] = "The final processing write failed."
                    })));

                if (!await AlignLeaseConcurrencyValuesAsync(
                        dbContext, job, _workerId, SigningJobStatus.Processing, CancellationToken.None))
                    return;
                await dbContext.SaveChangesAsync(CancellationToken.None);
                releaseAllowed = true;
            }
            catch
            {
                // Best-effort failure recording
            }
        }
        finally
        {
            // Stop the heartbeat before deciding whether the lease is safe to
            // release. A lease-lost job keeps its lease (or expires) so stale
            // recovery can find it; a normal terminal write may release it.
            jobCancellation.Cancel();
            var leaseLost = await heartbeat;
            if (releaseAllowed && !leaseLost)
            {
                await queueService.TryReleaseLeaseAsync(job.Id, _workerId, CancellationToken.None);
                _logger.LogInformation(
                    "Released lease for job {JobId}. WorkerId: {WorkerId}",
                    job.Id, _workerId);
            }
            else
            {
                _logger.LogWarning(
                    "Left lease for job {JobId} for stale recovery. LeaseLost: {LeaseLost}, ReleaseAllowed: {ReleaseAllowed}. WorkerId: {WorkerId}",
                    job.Id, leaseLost, releaseAllowed, _workerId);
            }
        }
    }

    private async Task TryDeleteProcessingCopyAfterFinalizationAsync(
        SigningJob job,
        SigningJobStatus finalStatus)
    {
        if (finalStatus == SigningJobStatus.Processing ||
            string.IsNullOrWhiteSpace(job.InputArtifactReference))
            return;

        try
        {
            var storage = _serviceProvider.GetRequiredService<IArtifactStorage>();
            // A terminal status never resumes this attempt. Requeued jobs start
            // from the retained upload, which avoids reusing a copy that may
            // already contain signed inner files. AwaitingPin and Processing
            // keep the copy for the same attempt.
            if (finalStatus != SigningJobStatus.AwaitingPin)
            {
                await storage.DeleteProcessingCopyForJobAsync(
                    job.InputArtifactReference,
                    job.Id.ToString("N"),
                    CancellationToken.None);
            }

            if (finalStatus != SigningJobStatus.ReadyForDownload &&
                job.OutputArtifactReference is { } attemptOutput)
            {
                // Remove only this attempt's private output. Another worker may
                // have requeued the job and published its own bytes.
                await storage.DeleteAsync(attemptOutput, CancellationToken.None);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Could not delete the finalized processing copy for job {JobId}; the worker-private volume retains it.",
                job.Id);
        }
    }

    private async Task TryDeleteInputAfterFinalizationAsync(
        SigningJob job,
        SigningJobStatus finalStatus)
    {
        if (finalStatus != SigningJobStatus.ReadyForDownload ||
            string.IsNullOrWhiteSpace(job.InputArtifactReference))
            return;

        try
        {
            var storage = _serviceProvider.GetRequiredService<IArtifactStorage>();
            await storage.DeleteAsync(job.InputArtifactReference, CancellationToken.None);
        }
        catch (Exception ex)
        {
            // The signed output and ReadyForDownload state are already durable.
            // A leftover input is harmless and retention can remove it.
            _logger.LogWarning(
                ex,
                "Could not delete finalized input for job {JobId}; retention will clean it up.",
                job.Id);
        }
    }

    /// <summary>
    /// Copies the heartbeat-owned lease values into the job's original values
    /// so a successful renewal is not mistaken for a competing worker update.
    /// </summary>
    private static async Task<bool> StillOwnsLeaseAsync(
        SealForgeDbContext dbContext,
        SigningJob job,
        string workerId,
        CancellationToken cancellationToken)
    {
        var lease = await dbContext.SigningJobs
            .AsNoTracking()
            .Where(candidate => candidate.Id == job.Id)
            .Select(candidate => new { candidate.Status, candidate.LeasedBy })
            .SingleOrDefaultAsync(cancellationToken);
        return lease is { Status: SigningJobStatus.Processing } &&
               string.Equals(lease.LeasedBy, workerId, StringComparison.Ordinal);
    }

    private static async Task<bool> AlignLeaseConcurrencyValuesAsync(
        SealForgeDbContext dbContext,
        SigningJob job,
        string workerId,
        SigningJobStatus expectedStatus,
        CancellationToken cancellationToken)
    {
        var lease = await dbContext.SigningJobs
            .AsNoTracking()
            .Where(candidate => candidate.Id == job.Id)
            .Select(candidate => new { candidate.Status, candidate.LeasedBy, candidate.LeaseExpiresAt })
            .SingleAsync(cancellationToken);
        // Never adopt a different owner's concurrency values.
        if (lease.Status != expectedStatus ||
            !string.Equals(lease.LeasedBy, workerId, StringComparison.Ordinal))
            return false;

        var entry = dbContext.Entry(job);
        entry.Property(nameof(SigningJob.LeasedBy)).OriginalValue = lease.LeasedBy;
        entry.Property(nameof(SigningJob.LeaseExpiresAt)).OriginalValue = lease.LeaseExpiresAt;
        return true;
    }

    /// <summary>
    /// Renews the lease in a separate DbContext scope so the job's tracked
    /// entities cannot interfere with the lease row. A failed renewal cancels
    /// the job immediately; a live but slow job is never treated as stale.
    /// </summary>
    private async Task<bool> RunLeaseHeartbeatAsync(Guid jobId, CancellationTokenSource jobCancellation)
    {
        using var timer = new PeriodicTimer(LeaseRenewInterval);
        try
        {
            while (await timer.WaitForNextTickAsync(jobCancellation.Token))
            {
                try
                {
                    using var scope = _serviceProvider.CreateScope();
                    var queue = scope.ServiceProvider.GetRequiredService<SigningJobQueueService>();
                    var renewed = await queue.TryRenewLeaseAsync(
                        jobId, _workerId, LeaseDuration, jobCancellation.Token);
                    if (!renewed)
                    {
                        _logger.LogError(
                            "Lease renewal was rejected for job {JobId}; stopping work. WorkerId: {WorkerId}",
                            jobId, _workerId);
                        jobCancellation.Cancel();
                        return true;
                    }

                    _logger.LogDebug(
                        "Renewed lease for job {JobId}. WorkerId: {WorkerId}",
                        jobId, _workerId);
                }
                catch (OperationCanceledException) when (jobCancellation.IsCancellationRequested)
                {
                    return false;
                }
                catch (Exception ex)
                {
                    _logger.LogError(
                        ex,
                        "Lease renewal failed for job {JobId}; stopping work to avoid stale takeover. WorkerId: {WorkerId}",
                        jobId, _workerId);
                    jobCancellation.Cancel();
                    return true;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown or job completion.
        }

        return false;
    }

    /// <summary>
    /// Get or create the enrolled token's PIN failure state.
    /// A PIN failure protects all certificates on that physical registration.
    /// </summary>
    private static async Task<KeyAccessState> GetOrCreateTokenKeyAccessStateAsync(
        SealForgeDbContext dbContext, Guid registeredTokenId, CancellationToken cancellationToken)
    {
        var tokenInstanceId = $"token:{registeredTokenId:N}";

        var state = await dbContext.KeyAccessStates
            .FirstOrDefaultAsync(s => s.KeyInstanceId == tokenInstanceId, cancellationToken);

        if (state != null)
            return state;

        var tokenLabel = await dbContext.RegisteredTokens
            .AsNoTracking()
            .Where(t => t.Id == registeredTokenId)
            .Select(t => t.Label)
            .FirstOrDefaultAsync(cancellationToken);

        var tokenDisplayName = string.IsNullOrWhiteSpace(tokenLabel)
            ? "Registered PKCS#11 Token"
            : tokenLabel;

        return await KeyAccessStateUpsert.GetOrCreateAsync(
            dbContext, tokenInstanceId, tokenDisplayName, cancellationToken);
    }
}
