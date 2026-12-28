using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Tests;

/// <summary>
/// Audit events written during a request must carry the client IP even when the
/// writer never supplied one (most call sites only pass category/event type).
/// </summary>
public sealed class AuditSourceIpTests
{
    [Fact]
    public async Task SaveChanges_StampsMissingSourceIpFromRequestAccessor()
    {
        await using var db = CreateDbContext(new StubClientIpAccessor("203.0.113.9"));

        db.AuditEvents.Add(new AuditEvent("MfaReset", AuditEventTypes.MfaResetSucceeded));

        await db.SaveChangesAsync();

        Assert.Equal("203.0.113.9", (await db.AuditEvents.SingleAsync()).SourceIp);
    }

    [Fact]
    public async Task SaveChanges_KeepsExplicitSourceIp()
    {
        await using var db = CreateDbContext(new StubClientIpAccessor("203.0.113.9"));

        db.AuditEvents.Add(new AuditEvent(
            "InteractiveLogin",
            AuditEventTypes.InteractiveLoginFailure,
            sourceIp: "198.51.100.7"));

        await db.SaveChangesAsync();

        Assert.Equal("198.51.100.7", (await db.AuditEvents.SingleAsync()).SourceIp);
    }

    [Fact]
    public async Task SaveChanges_WithoutRequestContextLeavesSourceIpEmpty()
    {
        await using var db = CreateDbContext(accessor: null);

        db.AuditEvents.Add(new AuditEvent("Setup", AuditEventTypes.MfaResetSucceeded));

        await db.SaveChangesAsync();

        Assert.Null((await db.AuditEvents.SingleAsync()).SourceIp);
    }

    private static SealForgeDbContext CreateDbContext(IClientIpAccessor? accessor)
    {
        var services = new ServiceCollection();
        if (accessor is not null)
            services.AddSingleton(accessor);
        var provider = services.BuildServiceProvider();

        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase(Guid.NewGuid().ToString())
            .UseApplicationServiceProvider(provider)
            .Options;

        return new SealForgeDbContext(options);
    }

    private sealed class StubClientIpAccessor : IClientIpAccessor
    {
        public StubClientIpAccessor(string? clientIp) => ClientIp = clientIp;

        public string? ClientIp { get; }
    }
}
