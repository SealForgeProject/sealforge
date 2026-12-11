using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SealForge.Application.Interfaces;
using SealForge.Domain.ValueObjects;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Persists incremental progress as job events through a short-lived context.
/// This never touches the job aggregate or its lease/concurrency tokens, so a
/// progress write cannot race the final job save.
/// </summary>
public sealed class JobProgressSink : IJobProgressSink
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<JobProgressSink> _logger;

    public JobProgressSink(
        IServiceScopeFactory scopeFactory,
        ILogger<JobProgressSink> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    public async Task RecordAsync(
        Guid jobId,
        string eventType,
        string? details = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.JobEvents.Add(new JobEvent(jobId, eventType, details));
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The job is ending; progress is best effort.
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex,
                "Could not persist progress event {EventType} for job {JobId}.",
                eventType,
                jobId);
        }
    }
}
