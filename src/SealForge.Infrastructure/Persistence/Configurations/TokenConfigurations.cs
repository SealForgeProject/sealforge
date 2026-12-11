using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SealForge.Domain.Entities;

namespace SealForge.Infrastructure.Persistence.Configurations;

public sealed class RegisteredTokenConfiguration : IEntityTypeConfiguration<RegisteredToken>
{
    public void Configure(EntityTypeBuilder<RegisteredToken> builder)
    {
        builder.ToTable("registered_tokens");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.SlotId).HasConversion<decimal>().HasPrecision(20, 0);
        builder.Property(e => e.ModulePath).HasMaxLength(2048).IsRequired();
        builder.Property(e => e.Label).HasMaxLength(255).IsRequired();
        builder.Property(e => e.Serial).HasMaxLength(255).IsRequired();
        builder.Property(e => e.Manufacturer).HasMaxLength(255).IsRequired();
        builder.Property(e => e.TimestampUrl).HasMaxLength(2048).IsRequired();
        // V1 limits physical registrations, not certificates or permissions.
        builder.HasIndex(e => e.Enabled).IsUnique().HasFilter("\"Enabled\" = true");
        builder.HasMany(e => e.Certificates).WithOne(e => e.RegisteredToken)
            .HasForeignKey(e => e.RegisteredTokenId).OnDelete(DeleteBehavior.Restrict);
    }
}

public sealed class TokenCertificateConfiguration : IEntityTypeConfiguration<TokenCertificate>
{
    public void Configure(EntityTypeBuilder<TokenCertificate> builder)
    {
        builder.ToTable("token_certificates");
        builder.HasKey(e => e.Id);
        builder.Property(e => e.Label).HasMaxLength(255).IsRequired();
        builder.Property(e => e.Thumbprint).HasMaxLength(40).IsRequired();
        builder.Property(e => e.Fingerprint).HasMaxLength(64).IsRequired();
        builder.Property(e => e.KeyId).HasMaxLength(2048).IsRequired();
        builder.Property(e => e.Der).IsRequired();
        builder.Property(e => e.RetiredAt);
        builder.Ignore(e => e.IsRetired);
        builder.HasIndex(e => new { e.RegisteredTokenId, e.Fingerprint }).IsUnique();
    }
}
