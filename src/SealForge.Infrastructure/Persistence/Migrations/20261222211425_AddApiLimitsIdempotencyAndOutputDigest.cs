using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SealForge.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddApiLimitsIdempotencyAndOutputDigest : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "ConfigurationVersion",
                table: "signing_permissions",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<int>(
                name: "NupkgInnerMaxEntries",
                table: "signing_permissions",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "NupkgInnerMaxEntryMiB",
                table: "signing_permissions",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "NupkgInnerMaxTargets",
                table: "signing_permissions",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "NupkgInnerMaxTotalMiB",
                table: "signing_permissions",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<Guid>(
                name: "IdempotencyKey",
                table: "signing_jobs",
                type: "uuid",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "IdempotencyRequestDigest",
                table: "signing_jobs",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "NupkgInnerMaxEntries",
                table: "signing_jobs",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "NupkgInnerMaxEntryMiB",
                table: "signing_jobs",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "NupkgInnerMaxTargets",
                table: "signing_jobs",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "NupkgInnerMaxTotalMiB",
                table: "signing_jobs",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "OutputSha256",
                table: "signing_jobs",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "RequestsPerMinuteOverride",
                table: "api_clients",
                type: "integer",
                nullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "CK_signing_permissions_nupkg_inner_limits",
                table: "signing_permissions",
                sql: "(\"NupkgInnerMaxEntries\" IS NULL OR (\"NupkgInnerMaxEntries\" BETWEEN 100 AND 65534)) AND (\"NupkgInnerMaxTargets\" IS NULL OR (\"NupkgInnerMaxTargets\" BETWEEN 1 AND 256)) AND (\"NupkgInnerMaxEntryMiB\" IS NULL OR (\"NupkgInnerMaxEntryMiB\" BETWEEN 1 AND 2048)) AND (\"NupkgInnerMaxTotalMiB\" IS NULL OR (\"NupkgInnerMaxTotalMiB\" BETWEEN 1 AND 4096))");

            migrationBuilder.CreateIndex(
                name: "IX_signing_jobs_ApiClientId_IdempotencyKey",
                table: "signing_jobs",
                columns: new[] { "ApiClientId", "IdempotencyKey" },
                unique: true,
                filter: "\"ApiClientId\" IS NOT NULL AND \"IdempotencyKey\" IS NOT NULL");

            migrationBuilder.AddCheckConstraint(
                name: "CK_signing_jobs_idempotency_pair",
                table: "signing_jobs",
                sql: "(\"IdempotencyKey\" IS NULL) = (\"IdempotencyRequestDigest\" IS NULL)");

            migrationBuilder.AddCheckConstraint(
                name: "CK_signing_jobs_nupkg_inner_limits",
                table: "signing_jobs",
                sql: "(\"NupkgInnerMaxEntries\" IS NULL OR (\"NupkgInnerMaxEntries\" BETWEEN 100 AND 65534)) AND (\"NupkgInnerMaxTargets\" IS NULL OR (\"NupkgInnerMaxTargets\" BETWEEN 1 AND 256)) AND (\"NupkgInnerMaxEntryMiB\" IS NULL OR (\"NupkgInnerMaxEntryMiB\" BETWEEN 1 AND 2048)) AND (\"NupkgInnerMaxTotalMiB\" IS NULL OR (\"NupkgInnerMaxTotalMiB\" BETWEEN 1 AND 4096))");

            migrationBuilder.AddCheckConstraint(
                name: "CK_signing_jobs_output_sha256",
                table: "signing_jobs",
                sql: "\"OutputSha256\" IS NULL OR \"OutputSha256\" ~ '^[0-9a-f]{64}$'");

            migrationBuilder.AddCheckConstraint(
                name: "CK_api_clients_requests_per_minute_override",
                table: "api_clients",
                sql: "\"RequestsPerMinuteOverride\" IS NULL OR (\"RequestsPerMinuteOverride\" >= 1 AND \"RequestsPerMinuteOverride\" <= 10000)");

            migrationBuilder.Sql(
                """
                INSERT INTO runtime_configuration
                    ("Id", "Key", "Value", "Description", "IsRuntimeModifiable", "CreatedAt", "UpdatedAt")
                VALUES
                    (gen_random_uuid(), 'api.rate_limit.requests_per_minute', '100', 'Maximum API requests per API client inside a 60-second sliding window. Clients may override this value in Admin Clients; zero is not unlimited.', TRUE, now(), now())
                ON CONFLICT ("Key") DO NOTHING;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "CK_signing_permissions_nupkg_inner_limits",
                table: "signing_permissions");

            migrationBuilder.DropIndex(
                name: "IX_signing_jobs_ApiClientId_IdempotencyKey",
                table: "signing_jobs");

            migrationBuilder.DropCheckConstraint(
                name: "CK_signing_jobs_idempotency_pair",
                table: "signing_jobs");

            migrationBuilder.DropCheckConstraint(
                name: "CK_signing_jobs_nupkg_inner_limits",
                table: "signing_jobs");

            migrationBuilder.DropCheckConstraint(
                name: "CK_signing_jobs_output_sha256",
                table: "signing_jobs");

            migrationBuilder.DropCheckConstraint(
                name: "CK_api_clients_requests_per_minute_override",
                table: "api_clients");

            migrationBuilder.DropColumn(
                name: "ConfigurationVersion",
                table: "signing_permissions");

            migrationBuilder.DropColumn(
                name: "NupkgInnerMaxEntries",
                table: "signing_permissions");

            migrationBuilder.DropColumn(
                name: "NupkgInnerMaxEntryMiB",
                table: "signing_permissions");

            migrationBuilder.DropColumn(
                name: "NupkgInnerMaxTargets",
                table: "signing_permissions");

            migrationBuilder.DropColumn(
                name: "NupkgInnerMaxTotalMiB",
                table: "signing_permissions");

            migrationBuilder.DropColumn(
                name: "IdempotencyKey",
                table: "signing_jobs");

            migrationBuilder.DropColumn(
                name: "IdempotencyRequestDigest",
                table: "signing_jobs");

            migrationBuilder.DropColumn(
                name: "NupkgInnerMaxEntries",
                table: "signing_jobs");

            migrationBuilder.DropColumn(
                name: "NupkgInnerMaxEntryMiB",
                table: "signing_jobs");

            migrationBuilder.DropColumn(
                name: "NupkgInnerMaxTargets",
                table: "signing_jobs");

            migrationBuilder.DropColumn(
                name: "NupkgInnerMaxTotalMiB",
                table: "signing_jobs");

            migrationBuilder.DropColumn(
                name: "OutputSha256",
                table: "signing_jobs");

            migrationBuilder.DropColumn(
                name: "RequestsPerMinuteOverride",
                table: "api_clients");

            migrationBuilder.Sql(
                "DELETE FROM runtime_configuration WHERE \"Key\" = 'api.rate_limit.requests_per_minute';");
        }
    }
}
