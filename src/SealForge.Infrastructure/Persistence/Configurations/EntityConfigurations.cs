using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Infrastructure.Persistence.Configurations;

public class SigningJobConfiguration : IEntityTypeConfiguration<SigningJob>
{
    private static readonly ValueComparer<IReadOnlyList<string>> InnerEntriesComparer = new(
        (left, right) => left == null ? right == null : right != null && left.SequenceEqual(right),
        entries => entries.Aggregate(0, (hash, entry) => HashCode.Combine(hash, entry.GetHashCode())),
        entries => entries.ToList());

    public void Configure(EntityTypeBuilder<SigningJob> builder)
    {
        builder.ToTable("signing_jobs");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.FileName).HasMaxLength(1024).IsRequired();
        builder.Property(e => e.ArtifactType).HasConversion<string>().HasMaxLength(50);
        // A lease and a competing cancellation or approval must not both commit.
        builder.Property(e => e.Status).HasConversion<string>().HasMaxLength(50).IsRequired().IsConcurrencyToken();
        builder.Property(e => e.FailureReason).HasMaxLength(2000);
        builder.Property(e => e.ErrorCode).HasMaxLength(100);
        builder.Property(e => e.NupkgInnerArtifactTypes).HasConversion<int>().HasDefaultValue((ArtifactType)0);
        var innerEntries = builder.Property(e => e.NupkgInnerEntries);
        innerEntries.HasConversion(
            entries => JsonSerializer.Serialize(entries, (JsonSerializerOptions?)null),
            json => JsonSerializer.Deserialize<List<string>>(json, (JsonSerializerOptions?)null)
                    ?? new List<string>());
        innerEntries.Metadata.SetValueComparer(InnerEntriesComparer);
        innerEntries.HasDefaultValueSql("'[]'::text");
        builder.Ignore(e => e.HasNupkgInnerSelection);
        builder.Property(e => e.NupkgInnerLimitOverride).HasDefaultValue(false);
        builder.Property(e => e.FailureDetail).HasMaxLength(4000);
        builder.Property(e => e.InputArtifactReference).HasMaxLength(2048);
        builder.Property(e => e.OutputArtifactReference).HasMaxLength(2048);
        builder.Property(e => e.ClientCorrelationId).HasMaxLength(255);
        builder.Property(e => e.UserId);
        builder.Property(e => e.CertificateThumbprint).HasMaxLength(40);
        builder.Property(e => e.CertificateFingerprint).HasMaxLength(64);
        builder.HasIndex(e => e.ApiClientId);
        builder.HasIndex(e => e.SigningAssignmentId);
        builder.Property(e => e.LeasedBy).HasMaxLength(255).IsConcurrencyToken();
        builder.Property(e => e.LeaseExpiresAt).IsConcurrencyToken();
        builder.Property(e => e.RequiresAdminApproval).HasDefaultValue(false);
        builder.Property(e => e.AttemptCount).HasDefaultValue(0);
        builder.Property(e => e.DownloadedAt);
        builder.Property(e => e.ArtifactExpiresAt);
        builder.Property(e => e.NupkgInnerMaxEntries);
        builder.Property(e => e.NupkgInnerMaxTargets);
        builder.Property(e => e.NupkgInnerMaxEntryMiB);
        builder.Property(e => e.NupkgInnerMaxTotalMiB);
        builder.Property(e => e.OutputSha256).HasMaxLength(64);
        builder.Property(e => e.IdempotencyKey);
        builder.Property(e => e.IdempotencyRequestDigest).HasMaxLength(64);
        builder.ToTable("signing_jobs", table =>
        {
            table.HasCheckConstraint(
                "CK_signing_jobs_output_sha256",
                "\"OutputSha256\" IS NULL OR \"OutputSha256\" ~ '^[0-9a-f]{64}$'");
            table.HasCheckConstraint(
                "CK_signing_jobs_idempotency_pair",
                "(\"IdempotencyKey\" IS NULL) = (\"IdempotencyRequestDigest\" IS NULL)");
            table.HasCheckConstraint(
                "CK_signing_jobs_nupkg_inner_limits",
                "(\"NupkgInnerMaxEntries\" IS NULL OR (\"NupkgInnerMaxEntries\" BETWEEN 100 AND 65534)) AND " +
                "(\"NupkgInnerMaxTargets\" IS NULL OR (\"NupkgInnerMaxTargets\" BETWEEN 1 AND 256)) AND " +
                "(\"NupkgInnerMaxEntryMiB\" IS NULL OR (\"NupkgInnerMaxEntryMiB\" BETWEEN 1 AND 2048)) AND " +
                "(\"NupkgInnerMaxTotalMiB\" IS NULL OR (\"NupkgInnerMaxTotalMiB\" BETWEEN 1 AND 4096))");
        });
        builder.HasIndex(e => new { e.ApiClientId, e.IdempotencyKey })
            .IsUnique()
            .HasFilter("\"ApiClientId\" IS NOT NULL AND \"IdempotencyKey\" IS NOT NULL");

        builder.Ignore(e => e.IsDownloadable);
        builder.Ignore(e => e.IsLeaseExpired);
        builder.Ignore(e => e.CanCancel);

        builder.HasMany(e => e.Events)
            .WithOne()
            .HasForeignKey("SigningJobId")
            .OnDelete(DeleteBehavior.Cascade);

        builder.Navigation(e => e.Events).HasField("_events");

        builder.HasIndex(e => e.UserId);
    }
}

public class JobEventConfiguration : IEntityTypeConfiguration<Domain.ValueObjects.JobEvent>
{
    public void Configure(EntityTypeBuilder<Domain.ValueObjects.JobEvent> builder)
    {
        builder.ToTable("job_events");
        builder.HasKey(e => e.Id);
        // EF generates event IDs when a new event is discovered through the
        // aggregate navigation; this prevents it being classified as Modified.
        builder.Property(e => e.Id).ValueGeneratedOnAdd();
        builder.Property(e => e.EventType).HasMaxLength(100).IsRequired();
        builder.Property(e => e.Details).HasMaxLength(4000);
    }
}

public class NotificationEntryConfiguration : IEntityTypeConfiguration<NotificationEntry>
{
    public void Configure(EntityTypeBuilder<NotificationEntry> builder)
    {
        builder.ToTable("notifications", table => table.HasCheckConstraint("CK_notifications_source",
            """
            ("JobId" IS NOT NULL AND "JobStatus" IS NOT NULL AND "HealthCode" IS NULL)
            OR ("JobId" IS NULL AND "JobStatus" IS NULL AND "HealthCode" IS NOT NULL)
            """));
        builder.HasKey(e => e.Id);
        builder.Property(e => e.JobStatus).HasConversion<string>().HasMaxLength(50);
        builder.Property(e => e.HealthCode).HasMaxLength(200);
        builder.Property(e => e.Message).IsRequired();
        builder.HasOne<User>()
            .WithMany()
            .HasForeignKey(e => e.UserId)
            .OnDelete(DeleteBehavior.Cascade);
        builder.HasIndex(e => new { e.UserId, e.Timestamp, e.Id });
        builder.HasIndex(e => new { e.UserId, e.JobId, e.JobStatus }).IsUnique()
            .HasFilter("\"JobId\" IS NOT NULL");
        builder.HasIndex(e => new { e.UserId, e.HealthCode }).IsUnique()
            .HasFilter("\"HealthCode\" IS NOT NULL AND \"ResolvedAt\" IS NULL");
    }
}

public class KeyAccessStateConfiguration : IEntityTypeConfiguration<KeyAccessState>
{
    public void Configure(EntityTypeBuilder<KeyAccessState> builder)
    {
        builder.ToTable("key_access_states");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.KeyInstanceId).HasMaxLength(255).IsRequired();
        builder.Property(e => e.DisplayName).HasMaxLength(255).IsRequired();
        builder.Property(e => e.SanitizedSummary).HasMaxLength(1000);
        builder.Property(e => e.LastAdminAction).HasMaxLength(1000);
        // A concurrent soft-lock and admin re-enable must not overwrite each other.
        builder.Property(e => e.ConcurrencyToken).IsConcurrencyToken();
        builder.HasIndex(e => e.KeyInstanceId).IsUnique();
        builder.Ignore(e => e.CanSign);
        builder.Ignore(e => e.RawDetails);
    }
}

public class AuthRealmConfiguration : IEntityTypeConfiguration<AuthRealm>
{
    public void Configure(EntityTypeBuilder<AuthRealm> builder)
    {
        builder.ToTable("auth_realms");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Name).HasMaxLength(255).IsRequired();
        builder.Property<string>("NormalizedName")
            .HasMaxLength(255)
            .HasComputedColumnSql("lower(\"Name\")", stored: true);
        builder.HasIndex("NormalizedName")
            .IsUnique()
            .HasFilter("\"DeletedAt\" IS NULL");
        builder.Property(e => e.ProviderType).HasConversion<string>().HasMaxLength(20);
        builder.HasIndex(e => e.ProviderType)
            .IsUnique()
            .HasFilter("\"ProviderType\" = 'Local'");
        builder.Property(e => e.Enabled);
        builder.Property(e => e.DeletedAt);
        builder.Ignore(e => e.IsLocal);
        builder.Ignore(e => e.IsLdap);
        builder.Property(e => e.LdapServer).HasMaxLength(255);
        builder.Property(e => e.LdapTransportMode)
            .HasConversion<string>()
            .HasMaxLength(20)
            .HasDefaultValue(LdapTransportMode.Ldaps);
        builder.Property(e => e.LdapBindIdentity).HasMaxLength(500);
        builder.Property(e => e.LdapBindSecret).HasMaxLength(2000);
        builder.Property(e => e.LdapBaseDn).HasMaxLength(500);
        builder.Property(e => e.LdapFilter).HasMaxLength(500);
    }
}

public class UserConfiguration : IEntityTypeConfiguration<User>
{
    public void Configure(EntityTypeBuilder<User> builder)
    {
        builder.ToTable("users");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.DisplayName).HasMaxLength(255).IsRequired();
        builder.Property(e => e.IsAdmin).HasDefaultValue(false);
        builder.HasIndex(e => e.DeletedAt);
        builder.Property(e => e.SecurityStamp)
            .HasColumnName("security_stamp")
            .HasMaxLength(128)
            .IsRequired();

        builder.HasMany(e => e.Identities)
            .WithOne()
            .HasForeignKey(e => e.UserId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}

public class UserIdentityConfiguration : IEntityTypeConfiguration<UserIdentity>
{
    public void Configure(EntityTypeBuilder<UserIdentity> builder)
    {
        builder.ToTable("user_identities");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Username).HasMaxLength(255).IsRequired();
        builder.Property(e => e.PasswordHash).HasMaxLength(500);
        builder.Property(e => e.DistinguishedName).HasMaxLength(1000);
        builder.Property(e => e.DirectoryObjectId).HasMaxLength(255);
        builder.HasIndex(e => e.AuthRealmId);
        builder.Property<string>("NormalizedUsername")
            .HasMaxLength(255)
            .HasComputedColumnSql("lower(\"Username\")", stored: true);
        builder.HasIndex("AuthRealmId", "NormalizedUsername")
            .IsUnique()
            .HasFilter("\"DeletedAt\" IS NULL");
        builder.HasIndex("AuthRealmId", "DirectoryObjectId")
            .IsUnique()
            .HasFilter("\"DirectoryObjectId\" IS NOT NULL AND \"DeletedAt\" IS NULL");

        builder.HasOne(e => e.AuthRealm)
            .WithMany()
            .HasForeignKey(e => e.AuthRealmId)
            .OnDelete(DeleteBehavior.Restrict);
    }
}

public class ApiClientConfiguration : IEntityTypeConfiguration<ApiClient>
{
    public void Configure(EntityTypeBuilder<ApiClient> builder)
    {
        builder.ToTable("api_clients", table => table.HasCheckConstraint(
            "CK_api_clients_requests_per_minute_override",
            "\"RequestsPerMinuteOverride\" IS NULL OR (\"RequestsPerMinuteOverride\" >= 1 AND \"RequestsPerMinuteOverride\" <= 10000)"));
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Name).HasMaxLength(255).IsRequired();
        builder.Property(e => e.KeyPrefix).HasMaxLength(20).IsRequired();
        builder.Property(e => e.KeyHash).HasMaxLength(500).IsRequired();
        builder.Property(e => e.IpAllowlist).HasMaxLength(2000);
        builder.Property(e => e.Scopes).HasMaxLength(500);
        builder.Property(e => e.RequestsPerMinuteOverride);
        builder.HasOne(e => e.OwnerUser)
            .WithMany()
            .HasForeignKey(e => e.OwnerUserId)
            .OnDelete(DeleteBehavior.Restrict);
        builder.HasIndex(e => e.OwnerUserId);
        builder.HasIndex(e => e.DeletedAt);
    }
}

public class SigningAssignmentConfiguration : IEntityTypeConfiguration<SigningAssignment>
{
    public void Configure(EntityTypeBuilder<SigningAssignment> builder)
    {
        builder.ToTable("signing_permissions", table =>
        {
            table.HasCheckConstraint(
                "CK_signing_permissions_principal",
                "(\"UserId\" IS NOT NULL) <> (\"ApiClientId\" IS NOT NULL)");
            table.HasCheckConstraint(
                "CK_signing_permissions_nupkg_inner_limits",
                "(\"NupkgInnerMaxEntries\" IS NULL OR (\"NupkgInnerMaxEntries\" BETWEEN 100 AND 65534)) AND " +
                "(\"NupkgInnerMaxTargets\" IS NULL OR (\"NupkgInnerMaxTargets\" BETWEEN 1 AND 256)) AND " +
                "(\"NupkgInnerMaxEntryMiB\" IS NULL OR (\"NupkgInnerMaxEntryMiB\" BETWEEN 1 AND 2048)) AND " +
                "(\"NupkgInnerMaxTotalMiB\" IS NULL OR (\"NupkgInnerMaxTotalMiB\" BETWEEN 1 AND 4096))");
        });
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Name).HasMaxLength(255).IsRequired();
        builder.Property(e => e.Revision).IsConcurrencyToken();
        builder.Property(e => e.ConfigurationVersion)
            .HasDefaultValue(0)
            .ValueGeneratedNever()
            .IsConcurrencyToken();
        builder.Property(e => e.RequiresAdminApproval).HasDefaultValue(false);
        builder.Property(e => e.NupkgInnerLimitPolicy).HasConversion<int>().HasDefaultValue(NupkgInnerLimitPolicy.Reject);
        builder.Property(e => e.NupkgInnerMaxEntries);
        builder.Property(e => e.NupkgInnerMaxTargets);
        builder.Property(e => e.NupkgInnerMaxEntryMiB);
        builder.Property(e => e.NupkgInnerMaxTotalMiB);
        builder.HasOne(e => e.TokenCertificate).WithMany().HasForeignKey(e => e.TokenCertificateId)
            .OnDelete(DeleteBehavior.Restrict);
        builder.HasOne<User>().WithMany().HasForeignKey(e => e.UserId).OnDelete(DeleteBehavior.Restrict);
        builder.HasOne(e => e.ApiClient).WithMany().HasForeignKey(e => e.ApiClientId).OnDelete(DeleteBehavior.Restrict);
        builder.HasIndex(e => new { e.UserId, e.TokenCertificateId }).IsUnique().HasFilter("\"UserId\" IS NOT NULL");
        builder.HasIndex(e => new { e.ApiClientId, e.TokenCertificateId }).IsUnique().HasFilter("\"ApiClientId\" IS NOT NULL");
    }
}

public class AuditEventConfiguration : IEntityTypeConfiguration<AuditEvent>
{
    public void Configure(EntityTypeBuilder<AuditEvent> builder)
    {
        builder.ToTable("audit_events");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Category).HasMaxLength(100).IsRequired();
        builder.Property(e => e.EventType).HasMaxLength(100);
        builder.Property(e => e.Outcome).HasMaxLength(50);
        builder.Property(e => e.ActorType).HasMaxLength(50);
        builder.Property(e => e.SourceIp).HasMaxLength(100);
        builder.Property(e => e.ClientCorrelationId).HasMaxLength(255);
        builder.Property(e => e.RequestId).HasMaxLength(255);
        builder.Property(e => e.SanitizedData).HasColumnType("text").IsRequired();
        builder.HasIndex(e => e.OccurredAt);
        builder.HasIndex(e => e.EventType);
        builder.HasIndex(e => e.ActorApiClientId);
        builder.HasIndex(e => e.ActorUserId);
        builder.HasIndex(e => e.JobId);
    }
}

public class AccessEventConfiguration : IEntityTypeConfiguration<AccessEvent>
{
    public void Configure(EntityTypeBuilder<AccessEvent> builder)
    {
        builder.ToTable("access_events");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.EventType).HasMaxLength(100).IsRequired();
        builder.Property(e => e.Outcome).HasMaxLength(50).IsRequired();
        builder.Property(e => e.ActorType).HasMaxLength(50).IsRequired();
        builder.Property(e => e.SourceIp).HasMaxLength(100);
        builder.Property(e => e.Endpoint).HasMaxLength(500);
        builder.Property(e => e.HttpMethod).HasMaxLength(20);
        builder.Property(e => e.ClientCorrelationId).HasMaxLength(255);
        builder.Property(e => e.RequestId).HasMaxLength(255);
        builder.Property(e => e.SanitizedData).HasColumnType("text").IsRequired();
        builder.HasIndex(e => e.OccurredAt);
        builder.HasIndex(e => e.EventType);
        builder.HasIndex(e => e.ActorApiClientId);
        builder.HasIndex(e => e.ActorUserId);
        builder.HasIndex(e => e.JobId);
    }
}

public class MfaStateConfiguration : IEntityTypeConfiguration<MfaState>
{
    public void Configure(EntityTypeBuilder<MfaState> builder)
    {
        builder.ToTable("mfa_states");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.UserId).IsRequired();
        builder.HasIndex(e => e.UserId).IsUnique();
        builder.Property(e => e.MfaProtectedData).HasMaxLength(2000);
        builder.Property(e => e.ReplayStateVersion).IsRequired().IsConcurrencyToken();
        builder.Property(e => e.LastAcceptedReplayStateVersion);
        builder.Property(e => e.LastAcceptedTimeStep).IsConcurrencyToken();
    }
}

public class RecoveryCodeConfiguration : IEntityTypeConfiguration<RecoveryCode>
{
    public void Configure(EntityTypeBuilder<RecoveryCode> builder)
    {
        builder.ToTable("recovery_codes");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.UserId).IsRequired();
        builder.HasIndex(e => e.UserId);
        builder.Property(e => e.CodeHash).HasMaxLength(500).IsRequired();
        builder.Property(e => e.UsedAt).IsConcurrencyToken();
    }
}

public class PasswordResetCodeConfiguration : IEntityTypeConfiguration<PasswordResetCode>
{
    public void Configure(EntityTypeBuilder<PasswordResetCode> builder)
    {
        builder.ToTable("password_reset_codes");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.UserId).IsRequired();
        builder.Property(e => e.CodeHash).HasMaxLength(500).IsRequired();
        builder.Property(e => e.CodeLookupHash).HasMaxLength(64);
        builder.Property(e => e.ConcurrencyToken).IsConcurrencyToken();
        builder.Property(e => e.CreatedByAdminUserId).IsRequired();
        builder.Property(e => e.Purpose).HasMaxLength(100);
        builder.HasIndex(e => e.UserId);
        builder.HasIndex(e => e.CodeLookupHash)
            .IsUnique()
            .HasFilter("\"CodeLookupHash\" IS NOT NULL");
    }
}

public class RateLimitEntryConfiguration : IEntityTypeConfiguration<RateLimitEntry>
{
    public void Configure(EntityTypeBuilder<RateLimitEntry> builder)
    {
        builder.ToTable("rate_limit_entries", table => table.HasCheckConstraint(
            "CK_rate_limit_entries_kind_shape",
            "(\"Kind\" = 'ApiClientTraffic' AND \"ApiClientId\" IS NOT NULL AND \"RecordedAt\" IS NOT NULL AND \"BlockedUntil\" IS NULL) OR " +
            "(\"Kind\" <> 'ApiClientTraffic' AND \"ApiClientId\" IS NULL AND \"RecordedAt\" IS NULL AND \"BlockedUntil\" IS NOT NULL)"));
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Kind).HasMaxLength(40).IsRequired();
        builder.Property(e => e.KeyNormalized).HasMaxLength(320).IsRequired();
        builder.Property(e => e.Key).HasMaxLength(320).IsRequired();
        builder.Property(e => e.FailureCount).IsRequired();
        builder.Property(e => e.BlockedUntil);
        builder.Property(e => e.RecordedAt);
        builder.Property(e => e.ApiClientId);
        builder.HasOne<ApiClient>()
            .WithMany()
            .HasForeignKey(e => e.ApiClientId)
            .OnDelete(DeleteBehavior.Cascade);
        builder.HasIndex(e => new { e.Kind, e.KeyNormalized })
            .IsUnique()
            .HasFilter("\"ApiClientId\" IS NULL")
            .HasDatabaseName("IX_rate_limit_entries_block_key");
        builder.HasIndex(e => e.BlockedUntil);
        builder.HasIndex(e => new { e.ApiClientId, e.RecordedAt });
        builder.HasIndex(e => e.RecordedAt);
    }
}

public class RuntimeConfigurationConfiguration : IEntityTypeConfiguration<RuntimeConfiguration>
{
    public void Configure(EntityTypeBuilder<RuntimeConfiguration> builder)
    {
        builder.ToTable("runtime_configuration");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Key).HasMaxLength(255).IsRequired();
        builder.HasIndex(e => e.Key).IsUnique();
        builder.Property(e => e.Value).HasMaxLength(4000).IsRequired();
        builder.Property(e => e.Description).HasMaxLength(1000);
        builder.Property(e => e.IsRuntimeModifiable).IsRequired();
    }
}

public class RevokedSessionConfiguration : IEntityTypeConfiguration<RevokedSession>
{
    public void Configure(EntityTypeBuilder<RevokedSession> builder)
    {
        builder.ToTable("revoked_sessions");
        builder.HasKey(e => e.SessionId);
        builder.Property(e => e.SessionId).HasMaxLength(128);
        builder.Property(e => e.Reason).HasMaxLength(200).IsRequired();
        builder.HasIndex(e => e.ExpiresAt);
        builder.HasIndex(e => e.UserId);
    }
}
