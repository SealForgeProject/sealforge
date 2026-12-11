using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Services;

/// <summary>
/// Background service that periodically enforces artifact retention policy.
/// Default behavior (debug retention disabled):
///   - Failed / Cancelled / Rejected / BlockedByTokenState: output artifacts deleted immediately.
///   - Failed / Cancelled / Rejected: input artifacts deleted after 24h TTL.
///   - Expired: output artifacts deleted.
///   - ReadyForDownload past ArtifactExpiresAt: marked Expired, artifacts deleted.
/// When debug retention is enabled (RuntimeConfiguration key "artifacts.debug_retention"
/// set to "true"), the sweep does nothing — artifacts are preserved.
/// 
/// IAuditService is resolved from a scope because this service is registered as singleton.
/// </summary>
public class ArtifactRetentionService : BackgroundService, IArtifactRetentionService
{
    private readonly IServiceProvider _serviceProvider;
    private readonly ILogger<ArtifactRetentionService> _logger;


    public ArtifactRetentionService(
        IServiceProvider serviceProvider,
        ILogger<ArtifactRetentionService> logger)
    {
        _serviceProvider = serviceProvider;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("ArtifactRetentionService starting.");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunRetentionSweepAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during retention sweep.");
                try
                {
                    using var scope = _serviceProvider.CreateScope();
                    var auditService = scope.ServiceProvider.GetRequiredService<IAuditService>();
                    await auditService.RecordAuditAsync(new AuditRecord(
                        "ArtifactRetention",
                        AuditEventTypes.RetentionSweepFailed,
                        AuditOutcomes.Failure,
                        "System",
                        Metadata: new Dictionary<string, object?>
                        {
                            ["ErrorMessage"] = ex.Message.Length > 200 ? ex.Message[..200] : ex.Message
                        }),
                        CancellationToken.None);
                }
                catch
                {
                    // Audit failure must not block the sweep loop
                }
            }

            var runtime = await ReadRuntimeConfigurationAsync(stoppingToken);
            await Task.Delay(runtime.SweepInterval, stoppingToken);
        }

        _logger.LogInformation("ArtifactRetentionService stopping.");
    }

    /// <inheritdoc />
    public async Task RunRetentionSweepAsync(CancellationToken cancellationToken = default)
    {
        using var scope = _serviceProvider.CreateScope();
        var dbContext = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var storage = scope.ServiceProvider.GetRequiredService<IArtifactStorage>();
        var auditService = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var runtimeConfiguration = scope.ServiceProvider.GetService<IRuntimeConfigurationService>();
        var runtime = runtimeConfiguration is null
            ? await ReadRuntimeConfigurationFallbackAsync(dbContext, cancellationToken)
            : await runtimeConfiguration.RefreshAsync(cancellationToken);

        if (runtime.DebugRetention)
        {
            _logger.LogDebug("Debug retention enabled — retention sweep skipped.");
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var deletedCount = 0;
        var expiredCount = 0;
        var staleCount = 0;
        var inputCleanedCount = 0;
        var abandonedInputCleanedCount = 0;
        var createdExpiredCount = 0;

        await auditService.RecordAuditAsync(new AuditRecord(
            "ArtifactRetention",
            AuditEventTypes.RetentionSweepStarted,
            AuditOutcomes.Started,
            "System"),
            cancellationToken);

        // 1. Failed / Cancelled / Rejected / BlockedByTokenState — delete output artifacts
        var terminalStatuses = new[]
        {
            SigningJobStatus.Failed,
            SigningJobStatus.Cancelled,
            SigningJobStatus.Rejected,
            SigningJobStatus.BlockedByTokenState,
            SigningJobStatus.Expired
        };

        foreach (var status in terminalStatuses)
        {
            var jobs = await dbContext.SigningJobs
                .Where(j => j.Status == status && j.OutputArtifactReference != null)
                .ToListAsync(cancellationToken);

            foreach (var job in jobs)
            {
                await DeleteOutputAsync(storage, job, cancellationToken);
                deletedCount++;
            }
        }

        if (dbContext.ChangeTracker.HasChanges())
            await dbContext.SaveChangesAsync(cancellationToken);

        // 1a. Attempt-unique outputs from a crash before the terminal write are
        // not referenced by any job. Sweep them after a grace period.
        var activeOutputs = await dbContext.SigningJobs
            .AsNoTracking()
            .Where(job => job.OutputArtifactReference != null)
            .Select(job => job.OutputArtifactReference!)
            .ToListAsync(cancellationToken);
        var orphaned = await storage.CleanupAbandonedOutputsAsync(
            activeOutputs.ToHashSet(StringComparer.Ordinal),
            TimeSpan.FromHours(24),
            cancellationToken);
        if (orphaned > 0)
        {
            _logger.LogInformation(
                "Deleted {Count} abandoned output attempt(s).", orphaned);
        }

        // 1a2. Prepared wizard uploads have no job row yet. Delete
        // unreferenced inputs after the same 24-hour grace period.
        var activeInputs = await dbContext.SigningJobs
            .AsNoTracking()
            .Where(job => job.InputArtifactReference != null)
            .Select(job => job.InputArtifactReference!)
            .ToListAsync(cancellationToken);
        abandonedInputCleanedCount = await storage.CleanupAbandonedInputsAsync(
            activeInputs.ToHashSet(StringComparer.Ordinal),
            TimeSpan.FromHours(24),
            cancellationToken,
            async (reference, token) => await dbContext.SigningJobs
                .AsNoTracking()
                .AnyAsync(job => job.InputArtifactReference == reference, token));
        if (abandonedInputCleanedCount > 0)
        {
            _logger.LogInformation(
                "Deleted {Count} abandoned prepared input(s).", abandonedInputCleanedCount);
        }

        // 1b. Failed / Cancelled / Rejected input cleanup — delete input artifacts after TTL
        await auditService.RecordAuditAsync(new AuditRecord(
            "ArtifactRetention",
            AuditEventTypes.InputCleanupStarted,
            AuditOutcomes.Started,
            "System"),
            cancellationToken);

        var failedInputStatuses = new[]
        {
            SigningJobStatus.Failed,
            SigningJobStatus.Cancelled,
            SigningJobStatus.Rejected,
            SigningJobStatus.BlockedByTokenState,
            // Successful and expired jobs keep no input after completion.
            SigningJobStatus.ReadyForDownload,
            SigningJobStatus.Expired
        };

        foreach (var status in failedInputStatuses)
        {
            var jobsWithInput = await dbContext.SigningJobs
                .Where(j => j.Status == status
                            && j.InputArtifactReference != null
                            && j.CompletedAt != null
                            && j.CompletedAt <= now.Add(-runtime.FailedInputTtl))
                .ToListAsync(cancellationToken);

            foreach (var job in jobsWithInput)
            {
                await DeleteInputAsync(storage, job, cancellationToken);
                inputCleanedCount++;
            }
        }

        // 1c. Orphan-input sweep: a worker killed mid-pipeline leaves the input
        // behind. Recovery normally finalizes or fails the job first; after the
        // failed-input TTL the artifact is no longer recoverable, so delete it.
        var interruptedCutoff = now.Add(-runtime.FailedInputTtl);
        var interruptedJobsWithInput = await dbContext.SigningJobs
            .Where(j => j.Status == SigningJobStatus.Processing
                        && j.InputArtifactReference != null
                        && ((j.LeaseExpiresAt != null && j.LeaseExpiresAt <= interruptedCutoff)
                            || (j.LeaseExpiresAt == null &&
                                (j.LeasedAt ?? j.CreatedAt) <= interruptedCutoff)))
            .ToListAsync(cancellationToken);

        foreach (var job in interruptedJobsWithInput)
        {
            // Keep the reference until stale recovery records a terminal state;
            // the worker may still need it to find the job-keyed signed copy.
            await DeleteInputAsync(storage, job, cancellationToken, clearReference: false);
            inputCleanedCount++;
        }

        if (dbContext.ChangeTracker.HasChanges())
            await dbContext.SaveChangesAsync(cancellationToken);

        await auditService.RecordAuditAsync(new AuditRecord(
            "ArtifactRetention",
            AuditEventTypes.InputCleanupCompleted,
            AuditOutcomes.Success,
            "System",
            Metadata: new Dictionary<string, object?>
            {
                ["InputCleanedCount"] = inputCleanedCount
            }),
            cancellationToken);

        // 1d. Abandoned Created jobs never reached enqueue. Expire them after
        // the same never-downloaded TTL so they cannot sit in progress forever.
        var staleCreatedJobs = await dbContext.SigningJobs
            .Include(j => j.Events)
            .Where(j => j.Status == SigningJobStatus.Created &&
                        j.CreatedAt <= now.Add(-runtime.NeverDownloadedTtl))
            .ToListAsync(cancellationToken);

        foreach (var job in staleCreatedJobs)
        {
            job.ExpireUnsubmitted();
            dbContext.Add(job.Events.Last());
            if (job.InputArtifactReference is not null)
                await DeleteInputAsync(storage, job, cancellationToken);
            if (job.OutputArtifactReference is not null)
                await DeleteOutputAsync(storage, job, cancellationToken);
            createdExpiredCount++;
        }

        if (dbContext.ChangeTracker.HasChanges())
            await dbContext.SaveChangesAsync(cancellationToken);

        // 2. ReadyForDownload jobs past their ArtifactExpiresAt
        var expiredDownloadableJobs = await dbContext.SigningJobs
            .Include(e => e.Events)
            .Where(j => j.Status == SigningJobStatus.ReadyForDownload
                        && j.ArtifactExpiresAt != null
                        && j.ArtifactExpiresAt <= now)
            .ToListAsync(cancellationToken);

        foreach (var job in expiredDownloadableJobs)
        {
            job.Expire();
            // Explicitly track the new JobEvent for EF InMemory compatibility
            dbContext.Add(job.Events.Last());
            await DeleteOutputAsync(storage, job, cancellationToken);
            expiredCount++;
        }

        if (dbContext.ChangeTracker.HasChanges())
            await dbContext.SaveChangesAsync(cancellationToken);

        // 3. Backfill the post-download policy for legacy rows that were downloaded
        // before ArtifactExpiresAt was introduced or could not be persisted.
        var missingPostDownloadExpiryJobs = await dbContext.SigningJobs
            .Include(e => e.Events)
            .Where(j => j.Status == SigningJobStatus.ReadyForDownload
                        && j.ArtifactExpiresAt == null
                        && j.DownloadedAt != null)
            .ToListAsync(cancellationToken);

        foreach (var job in missingPostDownloadExpiryJobs)
        {
            job.SetArtifactExpiry(job.DownloadedAt!.Value.Add(runtime.PostDownloadTtl));
            if (job.ArtifactExpiresAt <= now)
            {
                job.Expire();
                dbContext.Add(job.Events.Last());
                await DeleteOutputAsync(storage, job, cancellationToken);
                expiredCount++;
            }
        }

        if (dbContext.ChangeTracker.HasChanges())
            await dbContext.SaveChangesAsync(cancellationToken);

        // 4. ReadyForDownload jobs WITHOUT ArtifactExpiresAt that have exceeded
        //    the never-downloaded TTL.
        var staleDownloadableJobs = await dbContext.SigningJobs
            .Include(e => e.Events)
            .Where(j => j.Status == SigningJobStatus.ReadyForDownload
                        && j.ArtifactExpiresAt == null
                        && j.CompletedAt != null
                        && j.CompletedAt <= now.Add(-runtime.NeverDownloadedTtl))
            .ToListAsync(cancellationToken);

        foreach (var job in staleDownloadableJobs)
        {
            job.SetArtifactExpiry(now);
            job.Expire();
            dbContext.Add(job.Events.Last());
            await DeleteOutputAsync(storage, job, cancellationToken);
            staleCount++;
        }

        if (dbContext.ChangeTracker.HasChanges())
            await dbContext.SaveChangesAsync(cancellationToken);

        await auditService.RecordAuditAsync(new AuditRecord(
            "ArtifactRetention",
            AuditEventTypes.RetentionSweepCompleted,
            AuditOutcomes.Success,
            "System",
            Metadata: new Dictionary<string, object?>
            {
                ["DeletedCount"] = deletedCount,
                ["ExpiredCount"] = expiredCount,
                ["StaleNeverDownloadedCount"] = staleCount,
                ["InputCleanedCount"] = inputCleanedCount,
                ["AbandonedInputCleanedCount"] = abandonedInputCleanedCount,
                ["CreatedExpiredCount"] = createdExpiredCount
            }),
            cancellationToken);
    }

    private static async Task DeleteOutputAsync(
        IArtifactStorage storage,
        SigningJob job,
        CancellationToken cancellationToken)
    {
        if (job.OutputArtifactReference == null)
            return;

        try
        {
            await storage.DeleteAsync(job.OutputArtifactReference, cancellationToken);
            job.ClearOutputArtifactReference();
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    private static async Task DeleteInputAsync(
        IArtifactStorage storage,
        SigningJob job,
        CancellationToken cancellationToken,
        bool clearReference = true)
    {
        if (job.InputArtifactReference == null)
            return;

        try
        {
            await storage.DeleteAsync(job.InputArtifactReference, cancellationToken);
            if (clearReference)
                job.ClearInputArtifactReference();
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    private static async Task<RuntimeConfigurationSnapshot> ReadRuntimeConfigurationFallbackAsync(
        SealForgeDbContext dbContext,
        CancellationToken cancellationToken)
    {
        try
        {
            var rows = await dbContext.RuntimeConfigurations
                .AsNoTracking()
                .ToListAsync(cancellationToken);
            var defaults = RuntimeConfigurationDefaults.DefaultSnapshot;

            string? Read(string key) => rows.FirstOrDefault(row =>
                string.Equals(row.Key, key, StringComparison.Ordinal))?.Value;

            return new RuntimeConfigurationSnapshot(
                ParseBoolean(Read(RuntimeConfigurationDefaults.DebugRetentionKey), defaults.DebugRetention),
                ParseMinutes(Read(RuntimeConfigurationDefaults.NeverDownloadedTtlKey),
                    RuntimeConfigurationDefaults.NeverDownloadedTtlMinimumMinutes,
                    RuntimeConfigurationDefaults.NeverDownloadedTtlMaximumMinutes,
                    defaults.NeverDownloadedTtl),
                ParseMinutes(Read(RuntimeConfigurationDefaults.PostDownloadTtlKey),
                    RuntimeConfigurationDefaults.PostDownloadTtlMinimumMinutes,
                    RuntimeConfigurationDefaults.PostDownloadTtlMaximumMinutes,
                    defaults.PostDownloadTtl),
                ParseMinutes(Read(RuntimeConfigurationDefaults.FailedInputTtlKey),
                    RuntimeConfigurationDefaults.FailedInputTtlMinimumMinutes,
                    RuntimeConfigurationDefaults.FailedInputTtlMaximumMinutes,
                    defaults.FailedInputTtl),
                ParseMinutes(Read(RuntimeConfigurationDefaults.PerJobPostDownloadExpiryKey),
                    RuntimeConfigurationDefaults.PerJobPostDownloadExpiryMinimumMinutes,
                    RuntimeConfigurationDefaults.PerJobPostDownloadExpiryMaximumMinutes,
                    defaults.PerJobPostDownloadExpiry),
                ParseMinutes(Read(RuntimeConfigurationDefaults.SweepIntervalKey),
                    RuntimeConfigurationDefaults.SweepIntervalMinimumMinutes,
                    RuntimeConfigurationDefaults.SweepIntervalMaximumMinutes,
                    defaults.SweepInterval),
                ParseMinutes(Read(RuntimeConfigurationDefaults.SessionIdleTimeoutKey),
                    RuntimeConfigurationDefaults.SessionIdleTimeoutMinimumMinutes,
                    RuntimeConfigurationDefaults.SessionIdleTimeoutMaximumMinutes,
                    defaults.SessionIdleTimeout),
                ParseMinutes(Read(RuntimeConfigurationDefaults.SessionAbsoluteLifetimeKey),
                    RuntimeConfigurationDefaults.SessionAbsoluteLifetimeMinimumMinutes,
                    RuntimeConfigurationDefaults.SessionAbsoluteLifetimeMaximumMinutes,
                    defaults.SessionAbsoluteLifetime),
                ParseMinutes(Read(RuntimeConfigurationDefaults.MfaFreshnessWindowKey),
                    RuntimeConfigurationDefaults.MfaFreshnessWindowMinimumMinutes,
                    RuntimeConfigurationDefaults.MfaFreshnessWindowMaximumMinutes,
                    defaults.MfaFreshnessWindow),
                Read(RuntimeConfigurationDefaults.Pkcs11ModulesKey) ?? defaults.Pkcs11Modules,
                ParseBoolean(Read(RuntimeConfigurationDefaults.IncludeOpenScKey), defaults.IncludeOpenSc),
                TimeZoneConversion.TryFind(
                    Read(RuntimeConfigurationDefaults.DisplayTimeZoneKey),
                    out var displayTimeZone)
                        ? displayTimeZone.Id
                        : defaults.DisplayTimeZone);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return RuntimeConfigurationDefaults.DefaultSnapshot;
        }
    }

    private static bool ParseBoolean(string? value, bool fallback)
        => bool.TryParse(value, out var parsed) ? parsed : fallback;

    private static TimeSpan ParseMinutes(
        string? value,
        int minimum,
        int maximum,
        TimeSpan fallback)
        => int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var minutes)
            && minutes >= minimum
            && minutes <= maximum
            ? TimeSpan.FromMinutes(minutes)
            : fallback;

    private async Task<RuntimeConfigurationSnapshot> ReadRuntimeConfigurationAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            using var scope = _serviceProvider.CreateScope();
            var runtimeConfiguration = scope.ServiceProvider.GetService<IRuntimeConfigurationService>();
            return runtimeConfiguration is null
                ? RuntimeConfigurationDefaults.DefaultSnapshot
                : await runtimeConfiguration.RefreshAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception)
        {
            _logger.LogWarning(exception, "Runtime configuration read failed; using retention defaults.");
            return RuntimeConfigurationDefaults.DefaultSnapshot;
        }
    }
}
