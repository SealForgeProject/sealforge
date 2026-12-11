using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Services;

/// <summary>
/// Default EF-backed audit/access writer.
/// All metadata is key-filtered and value-sanitized before persistence.
/// </summary>
public sealed class DefaultAuditService : IAuditService
{
    private readonly SealForgeDbContext _db;

    public DefaultAuditService(SealForgeDbContext db)
    {
        _db = db;
    }

    public async Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
    {
        _db.AuditEvents.Add(AuditEventFactory.Create(record));
        await _db.SaveChangesAsync(cancellationToken);
    }

    public async Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
    {
        _db.AccessEvents.Add(AuditEventFactory.Create(record));
        await _db.SaveChangesAsync(cancellationToken);
    }
}
