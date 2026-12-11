using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace SealForge.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class Initial : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Runtime helpers used by the API and audit paths. This is the
            // only extension the application requires.
            migrationBuilder.Sql("CREATE EXTENSION IF NOT EXISTS pgcrypto;");

            migrationBuilder.CreateTable(
                name: "access_events",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    OccurredAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    EventType = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Outcome = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    ActorType = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    ActorUserId = table.Column<Guid>(type: "uuid", nullable: true),
                    ActorApiClientId = table.Column<Guid>(type: "uuid", nullable: true),
                    SourceIp = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    Endpoint = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    HttpMethod = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: true),
                    HttpStatus = table.Column<int>(type: "integer", nullable: true),
                    JobId = table.Column<Guid>(type: "uuid", nullable: true),
                    ClientCorrelationId = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    RequestId = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    SanitizedData = table.Column<string>(type: "text", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_access_events", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "active_rate_limit_blocks",
                columns: table => new
                {
                    Kind = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: false),
                    KeyNormalized = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false),
                    Key = table.Column<string>(type: "character varying(320)", maxLength: 320, nullable: false),
                    FailureCount = table.Column<int>(type: "integer", nullable: false),
                    BlockedUntil = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_active_rate_limit_blocks", x => new { x.Kind, x.KeyNormalized });
                });

            migrationBuilder.CreateTable(
                name: "audit_events",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Category = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    EventType = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    Outcome = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    ActorType = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    ActorUserId = table.Column<Guid>(type: "uuid", nullable: true),
                    ActorApiClientId = table.Column<Guid>(type: "uuid", nullable: true),
                    SourceIp = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    JobId = table.Column<Guid>(type: "uuid", nullable: true),
                    ClientCorrelationId = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    RequestId = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    SanitizedData = table.Column<string>(type: "text", nullable: false),
                    OccurredAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_audit_events", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "auth_realms",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Name = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    ProviderType = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    LdapServer = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    LdapPort = table.Column<int>(type: "integer", nullable: true),
                    LdapTransportMode = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false, defaultValue: "Ldaps"),
                    LdapBindIdentity = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    LdapBindSecret = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    LdapBaseDn = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    LdapFilter = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    DeletedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    NormalizedName = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true, computedColumnSql: "lower(\"Name\")", stored: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_auth_realms", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "key_access_states",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    KeyInstanceId = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    DisplayName = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    IsLocked = table.Column<bool>(type: "boolean", nullable: false),
                    SanitizedSummary = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                    LastAdminAction = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                    ReEnabledBy = table.Column<string>(type: "text", nullable: true),
                    LockedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ReEnabledAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ConcurrencyToken = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_key_access_states", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "mfa_states",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    Enrolled = table.Column<bool>(type: "boolean", nullable: false),
                    ResetRequired = table.Column<bool>(type: "boolean", nullable: false),
                    RecoveryCodeReenrollRequired = table.Column<bool>(type: "boolean", nullable: false),
                    MfaProtectedData = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    ReplayStateVersion = table.Column<Guid>(type: "uuid", nullable: false),
                    LastAcceptedReplayStateVersion = table.Column<Guid>(type: "uuid", nullable: true),
                    LastAcceptedTimeStep = table.Column<long>(type: "bigint", nullable: true),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_mfa_states", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "password_reset_codes",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    CodeHash = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                    CodeLookupHash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    ConcurrencyToken = table.Column<Guid>(type: "uuid", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    CreatedByAdminUserId = table.Column<Guid>(type: "uuid", nullable: false),
                    UsedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    Purpose = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_password_reset_codes", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "recovery_codes",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    CodeHash = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UsedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_recovery_codes", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "registered_tokens",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    SlotId = table.Column<decimal>(type: "numeric(20,0)", precision: 20, scale: 0, nullable: false),
                    ModulePath = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                    Label = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    Serial = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    Manufacturer = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    TimestampUrl = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                    PinPersist = table.Column<bool>(type: "boolean", nullable: false),
                    PinSingleUse = table.Column<bool>(type: "boolean", nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_registered_tokens", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "revoked_sessions",
                columns: table => new
                {
                    SessionId = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    Reason = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    RevokedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_revoked_sessions", x => x.SessionId);
                });

            migrationBuilder.CreateTable(
                name: "runtime_configuration",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Key = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    Value = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: false),
                    Description = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                    IsRuntimeModifiable = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_runtime_configuration", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "signing_jobs",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    FileName = table.Column<string>(type: "character varying(1024)", maxLength: 1024, nullable: false),
                    ArtifactType = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    Status = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    FailureReason = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    ErrorCode = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    FailureDetail = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: true),
                    InputArtifactReference = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    OutputArtifactReference = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: true),
                    ClientCorrelationId = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    UserId = table.Column<Guid>(type: "uuid", nullable: true),
                    ApiClientId = table.Column<Guid>(type: "uuid", nullable: true),
                    SigningAssignmentId = table.Column<Guid>(type: "uuid", nullable: true),
                    PermissionRevision = table.Column<Guid>(type: "uuid", nullable: true),
                    RequiresAdminApproval = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    ApprovedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    RegisteredTokenId = table.Column<Guid>(type: "uuid", nullable: true),
                    TokenCertificateId = table.Column<Guid>(type: "uuid", nullable: true),
                    NupkgInnerArtifactTypes = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    NupkgInnerLimitOverride = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    CertificateThumbprint = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: true),
                    CertificateFingerprint = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    CompletedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    LeasedBy = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    LeasedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    LeaseExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    AttemptCount = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    DownloadedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ArtifactExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_signing_jobs", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "users",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    DisplayName = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    IsAdmin = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    MfaEnrolled = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    DeletedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    security_stamp = table.Column<string>(type: "character varying(128)", maxLength: 128, nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_users", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "token_certificates",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    RegisteredTokenId = table.Column<Guid>(type: "uuid", nullable: false),
                    Label = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    Thumbprint = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: false),
                    Fingerprint = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    KeyId = table.Column<string>(type: "character varying(2048)", maxLength: 2048, nullable: false),
                    Der = table.Column<byte[]>(type: "bytea", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    RetiredAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_token_certificates", x => x.Id);
                    table.ForeignKey(
                        name: "FK_token_certificates_registered_tokens_RegisteredTokenId",
                        column: x => x.RegisteredTokenId,
                        principalTable: "registered_tokens",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "job_events",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    SigningJobId = table.Column<Guid>(type: "uuid", nullable: false),
                    EventType = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Details = table.Column<string>(type: "character varying(4000)", maxLength: 4000, nullable: true),
                    OccurredAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_job_events", x => x.Id);
                    table.ForeignKey(
                        name: "FK_job_events_signing_jobs_SigningJobId",
                        column: x => x.SigningJobId,
                        principalTable: "signing_jobs",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "api_clients",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Name = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    KeyPrefix = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    KeyHash = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    IpAllowlist = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    Scopes = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    OwnerUserId = table.Column<Guid>(type: "uuid", nullable: true),
                    DeletedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_api_clients", x => x.Id);
                    table.ForeignKey(
                        name: "FK_api_clients_users_OwnerUserId",
                        column: x => x.OwnerUserId,
                        principalTable: "users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "notifications",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    JobId = table.Column<Guid>(type: "uuid", nullable: true),
                    JobStatus = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: true),
                    HealthCode = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    Message = table.Column<string>(type: "text", nullable: false),
                    Timestamp = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ReadAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    ResolvedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    DismissedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_notifications", x => x.Id);
                    table.CheckConstraint("CK_notifications_source", "(\"JobId\" IS NOT NULL AND \"JobStatus\" IS NOT NULL AND \"HealthCode\" IS NULL)\nOR (\"JobId\" IS NULL AND \"JobStatus\" IS NULL AND \"HealthCode\" IS NOT NULL)");
                    table.ForeignKey(
                        name: "FK_notifications_users_UserId",
                        column: x => x.UserId,
                        principalTable: "users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "user_identities",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    AuthRealmId = table.Column<Guid>(type: "uuid", nullable: false),
                    Username = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    PasswordHash = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    DistinguishedName = table.Column<string>(type: "character varying(1000)", maxLength: 1000, nullable: true),
                    DirectoryObjectId = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    DeletedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    NormalizedUsername = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: true, computedColumnSql: "lower(\"Username\")", stored: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_user_identities", x => x.Id);
                    table.ForeignKey(
                        name: "FK_user_identities_auth_realms_AuthRealmId",
                        column: x => x.AuthRealmId,
                        principalTable: "auth_realms",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_user_identities_users_UserId",
                        column: x => x.UserId,
                        principalTable: "users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateTable(
                name: "signing_permissions",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    Name = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    ApiClientId = table.Column<Guid>(type: "uuid", nullable: true),
                    UserId = table.Column<Guid>(type: "uuid", nullable: true),
                    TokenCertificateId = table.Column<Guid>(type: "uuid", nullable: false),
                    Revision = table.Column<Guid>(type: "uuid", nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    RequiresAdminApproval = table.Column<bool>(type: "boolean", nullable: false, defaultValue: false),
                    NupkgInnerLimitPolicy = table.Column<int>(type: "integer", nullable: false, defaultValue: 0),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_signing_permissions", x => x.Id);
                    table.CheckConstraint("CK_signing_permissions_principal", "(\"UserId\" IS NOT NULL) <> (\"ApiClientId\" IS NOT NULL)");
                    table.ForeignKey(
                        name: "FK_signing_permissions_api_clients_ApiClientId",
                        column: x => x.ApiClientId,
                        principalTable: "api_clients",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_signing_permissions_token_certificates_TokenCertificateId",
                        column: x => x.TokenCertificateId,
                        principalTable: "token_certificates",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                    table.ForeignKey(
                        name: "FK_signing_permissions_users_UserId",
                        column: x => x.UserId,
                        principalTable: "users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "IX_access_events_ActorApiClientId",
                table: "access_events",
                column: "ActorApiClientId");

            migrationBuilder.CreateIndex(
                name: "IX_access_events_ActorUserId",
                table: "access_events",
                column: "ActorUserId");

            migrationBuilder.CreateIndex(
                name: "IX_access_events_EventType",
                table: "access_events",
                column: "EventType");

            migrationBuilder.CreateIndex(
                name: "IX_access_events_JobId",
                table: "access_events",
                column: "JobId");

            migrationBuilder.CreateIndex(
                name: "IX_access_events_OccurredAt",
                table: "access_events",
                column: "OccurredAt");

            migrationBuilder.CreateIndex(
                name: "IX_active_rate_limit_blocks_BlockedUntil",
                table: "active_rate_limit_blocks",
                column: "BlockedUntil");

            migrationBuilder.CreateIndex(
                name: "IX_api_clients_DeletedAt",
                table: "api_clients",
                column: "DeletedAt");

            migrationBuilder.CreateIndex(
                name: "IX_api_clients_OwnerUserId",
                table: "api_clients",
                column: "OwnerUserId");

            migrationBuilder.CreateIndex(
                name: "IX_audit_events_ActorApiClientId",
                table: "audit_events",
                column: "ActorApiClientId");

            migrationBuilder.CreateIndex(
                name: "IX_audit_events_ActorUserId",
                table: "audit_events",
                column: "ActorUserId");

            migrationBuilder.CreateIndex(
                name: "IX_audit_events_EventType",
                table: "audit_events",
                column: "EventType");

            migrationBuilder.CreateIndex(
                name: "IX_audit_events_JobId",
                table: "audit_events",
                column: "JobId");

            migrationBuilder.CreateIndex(
                name: "IX_audit_events_OccurredAt",
                table: "audit_events",
                column: "OccurredAt");

            migrationBuilder.CreateIndex(
                name: "IX_auth_realms_NormalizedName",
                table: "auth_realms",
                column: "NormalizedName",
                unique: true,
                filter: "\"DeletedAt\" IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_auth_realms_ProviderType",
                table: "auth_realms",
                column: "ProviderType",
                unique: true,
                filter: "\"ProviderType\" = 'Local'");

            migrationBuilder.CreateIndex(
                name: "IX_job_events_SigningJobId",
                table: "job_events",
                column: "SigningJobId");

            migrationBuilder.CreateIndex(
                name: "IX_key_access_states_KeyInstanceId",
                table: "key_access_states",
                column: "KeyInstanceId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_mfa_states_UserId",
                table: "mfa_states",
                column: "UserId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_notifications_UserId_HealthCode",
                table: "notifications",
                columns: new[] { "UserId", "HealthCode" },
                unique: true,
                filter: "\"HealthCode\" IS NOT NULL AND \"ResolvedAt\" IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_notifications_UserId_JobId_JobStatus",
                table: "notifications",
                columns: new[] { "UserId", "JobId", "JobStatus" },
                unique: true,
                filter: "\"JobId\" IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_notifications_UserId_Timestamp_Id",
                table: "notifications",
                columns: new[] { "UserId", "Timestamp", "Id" });

            migrationBuilder.CreateIndex(
                name: "IX_password_reset_codes_CodeLookupHash",
                table: "password_reset_codes",
                column: "CodeLookupHash",
                unique: true,
                filter: "\"CodeLookupHash\" IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_password_reset_codes_UserId",
                table: "password_reset_codes",
                column: "UserId");

            migrationBuilder.CreateIndex(
                name: "IX_recovery_codes_UserId",
                table: "recovery_codes",
                column: "UserId");

            migrationBuilder.CreateIndex(
                name: "IX_registered_tokens_Enabled",
                table: "registered_tokens",
                column: "Enabled",
                unique: true,
                filter: "\"Enabled\" = true");

            migrationBuilder.CreateIndex(
                name: "IX_revoked_sessions_ExpiresAt",
                table: "revoked_sessions",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_revoked_sessions_UserId",
                table: "revoked_sessions",
                column: "UserId");

            migrationBuilder.CreateIndex(
                name: "IX_runtime_configuration_Key",
                table: "runtime_configuration",
                column: "Key",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_signing_jobs_ApiClientId",
                table: "signing_jobs",
                column: "ApiClientId");

            migrationBuilder.CreateIndex(
                name: "IX_signing_jobs_SigningAssignmentId",
                table: "signing_jobs",
                column: "SigningAssignmentId");

            migrationBuilder.CreateIndex(
                name: "IX_signing_jobs_UserId",
                table: "signing_jobs",
                column: "UserId");

            migrationBuilder.CreateIndex(
                name: "IX_signing_permissions_ApiClientId_TokenCertificateId",
                table: "signing_permissions",
                columns: new[] { "ApiClientId", "TokenCertificateId" },
                unique: true,
                filter: "\"ApiClientId\" IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_signing_permissions_TokenCertificateId",
                table: "signing_permissions",
                column: "TokenCertificateId");

            migrationBuilder.CreateIndex(
                name: "IX_signing_permissions_UserId_TokenCertificateId",
                table: "signing_permissions",
                columns: new[] { "UserId", "TokenCertificateId" },
                unique: true,
                filter: "\"UserId\" IS NOT NULL");

            migrationBuilder.CreateIndex(
                name: "IX_token_certificates_RegisteredTokenId_Fingerprint",
                table: "token_certificates",
                columns: new[] { "RegisteredTokenId", "Fingerprint" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_user_identities_AuthRealmId",
                table: "user_identities",
                column: "AuthRealmId");

            migrationBuilder.CreateIndex(
                name: "IX_user_identities_AuthRealmId_DirectoryObjectId",
                table: "user_identities",
                columns: new[] { "AuthRealmId", "DirectoryObjectId" },
                unique: true,
                filter: "\"DirectoryObjectId\" IS NOT NULL AND \"DeletedAt\" IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_user_identities_AuthRealmId_NormalizedUsername",
                table: "user_identities",
                columns: new[] { "AuthRealmId", "NormalizedUsername" },
                unique: true,
                filter: "\"DeletedAt\" IS NULL");

            migrationBuilder.CreateIndex(
                name: "IX_user_identities_UserId",
                table: "user_identities",
                column: "UserId");

            migrationBuilder.CreateIndex(
                name: "IX_users_DeletedAt",
                table: "users",
                column: "DeletedAt");

            // Audit and access telemetry are append-only at the database layer.
            migrationBuilder.Sql(
                """
                CREATE OR REPLACE FUNCTION sealforge_audit_append_only()
                RETURNS TRIGGER AS $$
                BEGIN
                    IF TG_OP = 'DELETE' THEN
                        RAISE EXCEPTION 'audit_events is append-only: DELETE is not permitted';
                    ELSIF TG_OP = 'UPDATE' THEN
                        RAISE EXCEPTION 'audit_events is append-only: UPDATE is not permitted';
                    ELSIF TG_OP = 'TRUNCATE' THEN
                        RAISE EXCEPTION 'audit_events is append-only: TRUNCATE is not permitted';
                    END IF;
                    RETURN NEW;
                END;
                $$ LANGUAGE plpgsql;

                DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events;
                CREATE TRIGGER trg_audit_events_append_only
                    BEFORE UPDATE OR DELETE ON audit_events
                    FOR EACH ROW EXECUTE FUNCTION sealforge_audit_append_only();

                DROP TRIGGER IF EXISTS trg_audit_events_no_truncate ON audit_events;
                CREATE TRIGGER trg_audit_events_no_truncate
                    BEFORE TRUNCATE ON audit_events
                    FOR EACH STATEMENT EXECUTE FUNCTION sealforge_audit_append_only();

                CREATE OR REPLACE FUNCTION sealforge_access_append_only()
                RETURNS TRIGGER AS $$
                BEGIN
                    IF TG_OP = 'DELETE' THEN
                        RAISE EXCEPTION 'access_events is append-only: DELETE is not permitted';
                    ELSIF TG_OP = 'UPDATE' THEN
                        RAISE EXCEPTION 'access_events is append-only: UPDATE is not permitted';
                    ELSIF TG_OP = 'TRUNCATE' THEN
                        RAISE EXCEPTION 'access_events is append-only: TRUNCATE is not permitted';
                    END IF;
                    RETURN NEW;
                END;
                $$ LANGUAGE plpgsql;

                DROP TRIGGER IF EXISTS trg_access_events_append_only ON access_events;
                CREATE TRIGGER trg_access_events_append_only
                    BEFORE UPDATE OR DELETE ON access_events
                    FOR EACH ROW EXECUTE FUNCTION sealforge_access_append_only();

                DROP TRIGGER IF EXISTS trg_access_events_no_truncate ON access_events;
                CREATE TRIGGER trg_access_events_no_truncate
                    BEFORE TRUNCATE ON access_events
                    FOR EACH STATEMENT EXECUTE FUNCTION sealforge_access_append_only();
                """);

            // Operator-visible defaults. Values live in code as the fallback,
            // but seeding the rows keeps the Admin UI complete on first start.
            migrationBuilder.Sql(
                """
                INSERT INTO runtime_configuration
                    ("Id", "Key", "Value", "Description", "IsRuntimeModifiable", "CreatedAt", "UpdatedAt")
                VALUES
                    (gen_random_uuid(), 'artifacts.debug_retention', 'false', 'Keep artifacts for debugging; disables automatic artifact deletion.', TRUE, now(), now()),
                    (gen_random_uuid(), 'artifacts.retention.never_downloaded_ttl', '1440', 'How long an artifact may remain pending before it is deleted.', TRUE, now(), now()),
                    (gen_random_uuid(), 'artifacts.retention.post_download_ttl', '60', 'Fallback retention for artifacts after a successful download.', TRUE, now(), now()),
                    (gen_random_uuid(), 'artifacts.retention.failed_input_ttl', '1440', 'How long failed input artifacts are retained for diagnostics.', TRUE, now(), now()),
                    (gen_random_uuid(), 'artifacts.retention.per_job_post_download_expiry', '30', 'Retention applied when a job is marked as downloaded.', TRUE, now(), now()),
                    (gen_random_uuid(), 'artifacts.retention.sweep_interval', '15', 'How often the worker checks for expired artifacts.', TRUE, now(), now()),
                    (gen_random_uuid(), 'auth.session_idle_timeout', '15', 'Maximum time without a server-validated activity signal.', TRUE, now(), now()),
                    (gen_random_uuid(), 'auth.session_absolute_lifetime', '60', 'Hard maximum lifetime of an interactive session; activity cannot extend it.', TRUE, now(), now()),
                    (gen_random_uuid(), 'auth.mfa_freshness_window', '5', 'How long a successful MFA verification authorizes high-risk actions.', TRUE, now(), now()),
                    (gen_random_uuid(), 'pkcs11.modules', '', 'Additional PKCS#11 module paths, one per line.', TRUE, now(), now()),
                    (gen_random_uuid(), 'pkcs11.include_opensc', 'true', 'Scan the OpenSC PKCS#11 module bundled in the worker image in addition to the selected modules.', TRUE, now(), now()),
                    (gen_random_uuid(), 'display.time_zone', 'UTC', 'Time zone used for user-visible timestamps and zone-less time input.', TRUE, now(), now())
                ON CONFLICT ("Key") DO NOTHING;
                """);

            migrationBuilder.AddColumn<string>(
                name: "NupkgInnerEntries",
                table: "signing_jobs",
                type: "text",
                nullable: false,
                defaultValueSql: "'[]'::text");


            migrationBuilder.Sql("""
            CREATE OR REPLACE FUNCTION public.sealforge_lock_signing_authorization(
                p_assignment_id pg_catalog.uuid,
                p_certificate_id pg_catalog.uuid,
                p_token_id pg_catalog.uuid)
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, pg_temp
            AS $$
            DECLARE
                v_user_id pg_catalog.uuid;
                v_api_client_id pg_catalog.uuid;
            BEGIN
                -- Fixed lock order: permission, its principal, certificate, token.
                IF p_assignment_id IS NOT NULL THEN
                    SELECT "UserId", "ApiClientId"
                        INTO v_user_id, v_api_client_id
                        FROM public.signing_permissions
                        WHERE "Id" = p_assignment_id FOR SHARE;
                    IF v_user_id IS NOT NULL THEN
                        PERFORM 1 FROM public.users WHERE "Id" = v_user_id FOR SHARE;
                    END IF;
                    IF v_api_client_id IS NOT NULL THEN
                        PERFORM 1 FROM public.api_clients WHERE "Id" = v_api_client_id FOR SHARE;
                    END IF;
                END IF;
                IF p_certificate_id IS NOT NULL THEN
                    PERFORM 1 FROM public.token_certificates
                        WHERE "Id" = p_certificate_id FOR SHARE;
                END IF;
                IF p_token_id IS NOT NULL THEN
                    PERFORM 1 FROM public.registered_tokens
                        WHERE "Id" = p_token_id FOR SHARE;
                END IF;
            END;
            $$;
            
            CREATE OR REPLACE FUNCTION public.sealforge_lock_signing_authorization_for_update(
                p_assignment_id pg_catalog.uuid,
                p_certificate_id pg_catalog.uuid,
                p_token_id pg_catalog.uuid)
            RETURNS void
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, pg_temp
            AS $$
            DECLARE
                v_user_id pg_catalog.uuid;
                v_api_client_id pg_catalog.uuid;
            BEGIN
                -- Same order as the shared variant. The assignment lock is exclusive so
                -- a migration that retires certificates cannot race a final publication.
                IF p_assignment_id IS NOT NULL THEN
                    SELECT "UserId", "ApiClientId"
                        INTO v_user_id, v_api_client_id
                        FROM public.signing_permissions
                        WHERE "Id" = p_assignment_id FOR UPDATE;
                    IF v_user_id IS NOT NULL THEN
                        PERFORM 1 FROM public.users WHERE "Id" = v_user_id FOR SHARE;
                    END IF;
                    IF v_api_client_id IS NOT NULL THEN
                        PERFORM 1 FROM public.api_clients WHERE "Id" = v_api_client_id FOR SHARE;
                    END IF;
                END IF;
                IF p_certificate_id IS NOT NULL THEN
                    PERFORM 1 FROM public.token_certificates
                        WHERE "Id" = p_certificate_id FOR SHARE;
                END IF;
                IF p_token_id IS NOT NULL THEN
                    PERFORM 1 FROM public.registered_tokens
                        WHERE "Id" = p_token_id FOR SHARE;
                END IF;
            END;
            $$;
            
            REVOKE ALL ON FUNCTION public.sealforge_lock_signing_authorization(pg_catalog.uuid, pg_catalog.uuid, pg_catalog.uuid) FROM PUBLIC;
            REVOKE ALL ON FUNCTION public.sealforge_lock_signing_authorization_for_update(pg_catalog.uuid, pg_catalog.uuid, pg_catalog.uuid) FROM PUBLIC;
            """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            throw new NotSupportedException(
                "The SealForge Initial baseline is not reversible. Restore a verified backup instead of running a destructive migration rollback.");
        }
    }
}
