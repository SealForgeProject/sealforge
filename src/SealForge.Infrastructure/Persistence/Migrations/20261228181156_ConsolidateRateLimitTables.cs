using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SealForge.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class ConsolidateRateLimitTables : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "rate_limit_entries",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Kind = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: false),
                    KeyNormalized = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false),
                    Key = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false),
                    FailureCount = table.Column<int>(type: "integer", nullable: false),
                    BlockedUntil = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    RecordedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ApiClientId = table.Column<Guid>(type: "uuid", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_rate_limit_entries", x => x.Id);
                    table.CheckConstraint("CK_rate_limit_entries_kind_shape", "(\"Kind\" = 'ApiClientTraffic' AND \"ApiClientId\" IS NOT NULL AND \"RecordedAt\" IS NOT NULL AND \"BlockedUntil\" IS NULL) OR (\"Kind\" <> 'ApiClientTraffic' AND \"ApiClientId\" IS NULL AND \"RecordedAt\" IS NULL AND \"BlockedUntil\" IS NOT NULL)");
                    table.ForeignKey(
                        name: "FK_rate_limit_entries_api_clients_ApiClientId",
                        column: x => x.ApiClientId,
                        principalTable: "api_clients",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_rate_limit_entries_ApiClientId_RecordedAt",
                table: "rate_limit_entries",
                columns: new[] { "ApiClientId", "RecordedAt" });

            migrationBuilder.CreateIndex(
                name: "IX_rate_limit_entries_block_key",
                table: "rate_limit_entries",
                columns: new[] { "Kind", "KeyNormalized" },
                unique: true,
                filter: "\"ApiClientId\" IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_rate_limit_entries_BlockedUntil",
                table: "rate_limit_entries",
                column: "BlockedUntil");

            migrationBuilder.CreateIndex(
                name: "IX_rate_limit_entries_RecordedAt",
                table: "rate_limit_entries",
                column: "RecordedAt");

            // Preserve every active login/password-reset block.
            migrationBuilder.Sql("""
                INSERT INTO rate_limit_entries ("Id", "Kind", "KeyNormalized", "Key", "FailureCount", "BlockedUntil", "RecordedAt", "ApiClientId")
                SELECT gen_random_uuid(), "Kind", "KeyNormalized", "Key", "FailureCount", "BlockedUntil", NULL, NULL
                FROM active_rate_limit_blocks;
                """);

            // Preserve accepted API-client request timestamps for existing
            // clients. Rows belonging to a hard-deleted client are obsolete.
            migrationBuilder.Sql("""
                INSERT INTO rate_limit_entries ("Id", "Kind", "KeyNormalized", "Key", "FailureCount", "BlockedUntil", "RecordedAt", "ApiClientId")
                SELECT gen_random_uuid(), 'ApiClientTraffic', UPPER(e."ApiClientId"::text), e."ApiClientId"::text,
                       0, NULL, e."RequestedAt", e."ApiClientId"
                FROM api_client_rate_limit_entries e
                INNER JOIN api_clients c ON c."Id" = e."ApiClientId";
                """);

            migrationBuilder.DropTable(name: "api_client_rate_limit_entries");
            migrationBuilder.DropTable(name: "active_rate_limit_blocks");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "active_rate_limit_blocks",
                columns: table => new
                {
                    Kind = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: false),
                    KeyNormalized = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false),
                    BlockedUntil = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    FailureCount = table.Column<int>(type: "integer", nullable: false),
                    Key = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_active_rate_limit_blocks", x => new { x.Kind, x.KeyNormalized });
                });

            migrationBuilder.CreateTable(
                name: "api_client_rate_limit_entries",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ApiClientId = table.Column<Guid>(type: "uuid", nullable: false),
                    RequestedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_api_client_rate_limit_entries", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_active_rate_limit_blocks_BlockedUntil",
                table: "active_rate_limit_blocks",
                column: "BlockedUntil");

            migrationBuilder.CreateIndex(
                name: "IX_api_client_rate_limit_entries_ApiClientId_RequestedAt",
                table: "api_client_rate_limit_entries",
                columns: new[] { "ApiClientId", "RequestedAt" });

            migrationBuilder.CreateIndex(
                name: "IX_api_client_rate_limit_entries_RequestedAt",
                table: "api_client_rate_limit_entries",
                column: "RequestedAt");

            migrationBuilder.Sql("""
                INSERT INTO active_rate_limit_blocks ("Kind", "KeyNormalized", "Key", "BlockedUntil", "FailureCount")
                SELECT "Kind", "KeyNormalized", "Key", "BlockedUntil", "FailureCount"
                FROM rate_limit_entries
                WHERE "ApiClientId" IS NULL;
                """);

            migrationBuilder.Sql("""
                INSERT INTO api_client_rate_limit_entries ("Id", "ApiClientId", "RequestedAt")
                SELECT "Id", "ApiClientId", "RecordedAt"
                FROM rate_limit_entries
                WHERE "ApiClientId" IS NOT NULL;
                """);

            migrationBuilder.DropTable(name: "rate_limit_entries");
        }
    }
}
