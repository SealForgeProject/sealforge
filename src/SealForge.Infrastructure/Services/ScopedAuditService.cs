using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Services;

/// <summary>
/// Audit writer for the worker. Each audit record is saved in its own DI scope
/// so an audit write cannot flush the signing job's tracked changes while the
/// lease heartbeat updates the same row from another scope.
/// </summary>
public sealed class ScopedAuditService(IServiceScopeFactory scopeFactory) : IAuditService
{
    public async Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        db.AuditEvents.Add(AuditEventFactory.Create(record));
        await db.SaveChangesAsync(cancellationToken);
    }

    public async Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        db.AccessEvents.Add(AuditEventFactory.Create(record));
        await db.SaveChangesAsync(cancellationToken);
    }
}
