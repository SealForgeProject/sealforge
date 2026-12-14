using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SealForge.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class CleanupIncompleteAuditEvents : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // The audit table is append-only through a trigger; this one-time
            // cleanup removes only legacy rows written without actor/outcome by
            // the removed short AuditEvent constructors.
            migrationBuilder.Sql(
                """
                ALTER TABLE audit_events DISABLE TRIGGER trg_audit_events_append_only;
                DELETE FROM audit_events
                WHERE ("Category" = 'MfaReenroll' AND "Outcome" IS NULL AND "ActorType" IS NULL)
                   OR ("Category" = 'AdminRecovery' AND "Outcome" IS NULL AND "ActorType" IS NULL);
                ALTER TABLE audit_events ENABLE TRIGGER trg_audit_events_append_only;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            throw new NotSupportedException(
                "The incomplete audit cleanup is not reversible. Restore a verified backup if the deleted legacy rows are needed.");
        }
    }
}
