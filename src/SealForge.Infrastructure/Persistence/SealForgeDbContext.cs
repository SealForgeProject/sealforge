using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.ValueObjects;
using SealForge.Infrastructure.Persistence.Configurations;
using SealForge.Infrastructure.Security;

namespace SealForge.Infrastructure.Persistence;

/// <summary>
/// EF Core DbContext for SealForge V1.0.0.
/// Does not contain any property named "Pin" in the persisted model.
/// </summary>
public class SealForgeDbContext : DbContext
{
    public DbSet<SigningJob> SigningJobs => Set<SigningJob>();
    public DbSet<JobEvent> JobEvents => Set<JobEvent>();
    public DbSet<KeyAccessState> KeyAccessStates => Set<KeyAccessState>();
    public DbSet<AuthRealm> AuthRealms => Set<AuthRealm>();
    public DbSet<User> Users => Set<User>();
    public DbSet<UserIdentity> UserIdentities => Set<UserIdentity>();
    public DbSet<ApiClient> ApiClients => Set<ApiClient>();
    public DbSet<SigningAssignment> SigningAssignments => Set<SigningAssignment>();
    public DbSet<RegisteredToken> RegisteredTokens => Set<RegisteredToken>();
    public DbSet<TokenCertificate> TokenCertificates => Set<TokenCertificate>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<AccessEvent> AccessEvents => Set<AccessEvent>();
    public DbSet<MfaState> MfaStates => Set<MfaState>();
    public DbSet<RuntimeConfiguration> RuntimeConfigurations => Set<RuntimeConfiguration>();
    public DbSet<RecoveryCode> RecoveryCodes => Set<RecoveryCode>();
    public DbSet<PasswordResetCode> PasswordResetCodes => Set<PasswordResetCode>();
    public DbSet<ActiveRateLimitBlock> ActiveRateLimitBlocks => Set<ActiveRateLimitBlock>();
    public DbSet<ApiClientRateLimitEntry> ApiClientRateLimitEntries => Set<ApiClientRateLimitEntry>();
    public DbSet<NotificationEntry> Notifications => Set<NotificationEntry>();
    public DbSet<RevokedSession> RevokedSessions => Set<RevokedSession>();

    public SealForgeDbContext(DbContextOptions<SealForgeDbContext> options) : base(options)
    {
    }

    public override int SaveChanges()
    {
        StampAuditSourceIp();
        return base.SaveChanges();
    }

    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        StampAuditSourceIp();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        StampAuditSourceIp();
        return base.SaveChangesAsync(cancellationToken);
    }

    public override Task<int> SaveChangesAsync(
        bool acceptAllChangesOnSuccess,
        CancellationToken cancellationToken = default)
    {
        StampAuditSourceIp();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    /// <summary>
    /// Audit writers may omit the client IP. Stamp it here once so every
    /// audit event stored during a web request records the real client
    /// address, including writers that only use the short AuditEvent ctor.
    /// Hosts without IClientIpAccessor (worker, CLI) leave it empty.
    /// </summary>
    private void StampAuditSourceIp()
    {
        var accessor = ResolveApplicationService<IClientIpAccessor>();
        if (accessor?.ClientIp is not { Length: > 0 } clientIp)
            return;

        foreach (var entry in ChangeTracker.Entries<AuditEvent>())
        {
            if (entry.State == EntityState.Added)
                entry.Entity.AssignSourceIpIfMissing(clientIp);
        }
    }

    private TService? ResolveApplicationService<TService>() where TService : class
    {
        try
        {
            var efServices = ((IInfrastructure<IServiceProvider>)this).Instance;
            var contextOptions = efServices.GetService(typeof(IDbContextOptions)) as IDbContextOptions;
            var applicationServices = contextOptions
                ?.FindExtension<CoreOptionsExtension>()?.ApplicationServiceProvider;
            return (applicationServices ?? efServices).GetService(typeof(TService)) as TService;
        }
        catch
        {
            return null;
        }
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(EntityConfigurationsMarker).Assembly);

        // Apply protected-at-rest value converter for LdapBindSecret.
        // The application service provider carries ISecretProtector when the
        // context is activated through DI; direct construction without one falls
        // back to a no-op conversion (development mode).
        var protector = ResolveApplicationService<ISecretProtector>();

        if (protector != null)
        {
            var converter = SecretProtectorConverters.CreateProtectedStringConverter(protector);
            modelBuilder.Entity<AuthRealm>()
                .Property(e => e.LdapBindSecret)
                .HasConversion(converter);
        }
    }
}

/// <summary>
/// Marker class for assembly-scanning entity configurations.
/// </summary>
internal class EntityConfigurationsMarker { }
