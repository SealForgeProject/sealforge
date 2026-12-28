using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SealForge.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddApiClientRateLimitEntries : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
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
                name: "IX_api_client_rate_limit_entries_ApiClientId_RequestedAt",
                table: "api_client_rate_limit_entries",
                columns: new[] { "ApiClientId", "RequestedAt" });

            migrationBuilder.CreateIndex(
                name: "IX_api_client_rate_limit_entries_RequestedAt",
                table: "api_client_rate_limit_entries",
                column: "RequestedAt");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "api_client_rate_limit_entries");
        }
    }
}
