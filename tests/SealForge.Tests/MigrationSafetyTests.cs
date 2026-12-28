using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using Npgsql;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

/// <summary>
/// Migration safety tests for the single SealForge initial migration.
/// Asserts that the baseline creates the current schema, installs the
/// append-only audit/access triggers, seeds runtime defaults, and does not
/// persist prohibited secret fields.
/// </summary>
public sealed class MigrationSafetyTests
{
    private const string MigrationDirectory = "src/SealForge.Infrastructure/Persistence/Migrations";

    // V1 tables that must exist in the initial migration
    private static readonly string[] RequiredV1Tables =
    [
        "access_events",
        "active_rate_limit_blocks",
        "api_clients",
        "audit_events",
        "auth_realms",
        "job_events",
        "key_access_states",
        "mfa_states",
        "notifications",
        "password_reset_codes",
        "recovery_codes",
        "registered_tokens",
        "revoked_sessions",
        "runtime_configuration",
        "signing_jobs",
        "signing_permissions",
        "token_certificates",
        "user_identities",
        "users",
    ];

    private static readonly string[] RequiredV1BetaTables =
    [
        "password_reset_codes",
        "access_events",
    ];

    // Tables the current model snapshot must expose.
    private static readonly string[] CurrentSchemaTables =
    [
        "access_events",
        "api_clients",
        "audit_events",
        "auth_realms",
        "job_events",
        "key_access_states",
        "mfa_states",
        "notifications",
        "password_reset_codes",
        "rate_limit_entries",
        "recovery_codes",
        "registered_tokens",
        "revoked_sessions",
        "runtime_configuration",
        "signing_jobs",
        "signing_permissions",
        "token_certificates",
        "user_identities",
        "users",
    ];

    // Prohibited column/field name patterns that must NOT appear in the migration schema.
    // These match whole words in column definitions (e.g. `Pin`, `PrivateKey`, `RawDetails`).
    private static readonly (string Label, string Pattern)[] ProhibitedColumns =
    [
        ("Pin",      @"\bPin\b"),
        ("pin",      @"\bpin\b"),
        ("PrivateKey", @"\bPrivateKey\b"),
        ("RawDetails", @"\bRawDetails\b"),
        ("TokenSecret", @"\bTokenSecret\b"),
        ("TOTPSecret",  @"\bTOTPSecret\b"),
    ];

    // The current persisted job status set.
    private static readonly string[] V1JobStatusValues =
    [
        "Created",
        "Queued",
        "Processing",
        "ReadyForDownload",
        "Failed",
        "Cancelled",
        "Expired",
        "BlockedByTokenState",
        "AwaitingPin",
        "PendingApproval",
        "Rejected",
    ];

    // All entity and value-object types that must be tracked in the model snapshot
    private static readonly string[] RequiredEntityTypes =
    [
        "SealForge.Domain.Entities.AccessEvent",
        "SealForge.Domain.Entities.ApiClient",
        "SealForge.Domain.Entities.AuditEvent",
        "SealForge.Domain.Entities.AuthRealm",
        "SealForge.Domain.Entities.KeyAccessState",
        "SealForge.Domain.Entities.MfaState",
        "SealForge.Domain.Entities.RateLimitEntry",
        "SealForge.Domain.Entities.RegisteredToken",
        "SealForge.Domain.Entities.SigningAssignment",
        "SealForge.Domain.Entities.SigningJob",
        "SealForge.Domain.Entities.TokenCertificate",
        "SealForge.Domain.Entities.User",
        "SealForge.Domain.Entities.UserIdentity",
        "SealForge.Domain.ValueObjects.JobEvent",
    ];

    // ───────────────────────────────────────────────────────────────────
    // Migration file existence
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void InitialMigration_FilesExist()
    {
        var repoRoot = FindRepositoryRoot();
        var migrationsDir = Path.Combine(repoRoot, MigrationDirectory);

        Assert.True(Directory.Exists(migrationsDir),
            $"Migration directory not found: {migrationsDir}");

        var csFiles = Directory.GetFiles(migrationsDir, "*.cs");
        Assert.Contains(csFiles, f => f.EndsWith("ModelSnapshot.cs"));
        Assert.Contains(csFiles, f => f.Contains("Initial") && !f.Contains("Designer"));
    }

    // ───────────────────────────────────────────────────────────────────
    // Up method creates all V1 tables
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void InitialMigration_CreatesAllV1Tables()
    {
        var migrationText = GetMigrationFileContent();

        foreach (var table in RequiredV1Tables)
        {
            // The migration builder format:
            //   migrationBuilder.CreateTable(
            //       name: "table_name",
            AssertTableCreated(migrationText, table);
        }
    }

    // ───────────────────────────────────────────────────────────────────
    // Down method drops all V1 tables
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void InitialMigration_Down_FailsClosed()
    {
        var migrationText = GetMigrationFileContent();

        Assert.Contains("NotSupportedException", migrationText);
        Assert.Contains("not reversible", migrationText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DropTable", migrationText);
    }

    // ───────────────────────────────────────────────────────────────────
    // No prohibited fields (PIN, private key, token secret, raw details)
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void InitialMigration_NoProhibitedFields()
    {
        var migrationText = GetMigrationFileContent();

        foreach (var (label, pattern) in ProhibitedColumns)
        {
            var matches = Regex.Matches(migrationText, pattern);
            if (matches.Count > 0)
            {
                // Report which specific lines contain the prohibited word
                var lines = migrationText.Split('\n');
                var offending = matches
                    .Select(m => FindLineBySubstring(lines, migrationText, m.Index))
                    .Distinct()
                    .Where(l => l.Contains("Column") || l.Contains("Table") || l.Contains("Property"))
                    .ToList();

                Assert.True(offending.Count == 0,
                    $"Prohibited pattern '{label}' ({pattern}) found in {offending.Count} column/table contexts:\n  " +
                    string.Join("\n  ", offending.Take(5)));
            }
        }
    }

    [Fact]
    public void Migration_DoesNotContainPinColumns()
    {
        var migrationText = GetMigrationFileContent();
        var pinPattern = new Regex(@"\bPin\b|\bpin\b");
        var matches = pinPattern.Matches(migrationText);

        var suspicious = matches
            .Select(m => FindLineBySubstring(migrationText.Split('\n'), migrationText, m.Index))
            .Where(line => line.Contains("Column") || line.Contains("Property") || line.Contains("HasColumnType"))
            .ToList();

        Assert.True(suspicious.Count == 0,
            $"Found Pin/pin references in column/property contexts: {string.Join("; ", suspicious.Take(5))}");
    }

    // ───────────────────────────────────────────────────────────────────
    // Status column is stored as string (varchar) not integer
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void Migration_StatusColumn_IsString()
    {
        var migrationText = GetMigrationFileContent();

        // Find the Status property declaration inside signing_jobs CreateTable
        var statusPropertyLine = FindPropertyInCreateTable(migrationText, "signing_jobs", "Status");
        Assert.NotNull(statusPropertyLine);

        Assert.Contains("character varying", statusPropertyLine);
        Assert.DoesNotContain("HasColumnType(\"integer\")", statusPropertyLine);
    }

    // ───────────────────────────────────────────────────────────────────
    // Model snapshot is in sync and generated by EF Core 10.x
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void DbContext_ModelSnapshot_IsInSync()
    {
        var snapshotContent = GetSnapshotFileContent();
        Assert.Contains("SealForgeDbContextModelSnapshot", snapshotContent);
        Assert.Contains("BuildModel", snapshotContent);

        // Spot check: snapshot should reference all current tables
        foreach (var table in CurrentSchemaTables)
        {
            Assert.Contains($"ToTable(\"{table}\"", snapshotContent);
        }

        // The pre-permissions schema is historic only; the snapshot must not
        // still map the obsolete signing_assignments table.
        Assert.DoesNotContain("ToTable(\"signing_assignments\"", snapshotContent);

        // Rate-limit state is consolidated in rate_limit_entries; the old split
        // tables live only in historical migrations.
        Assert.DoesNotContain("ToTable(\"active_rate_limit_blocks\"", snapshotContent);
        Assert.DoesNotContain("ToTable(\"api_client_rate_limit_entries\"", snapshotContent);
    }

    /// <summary>
    /// Checks that the model snapshot contains all beta.x entity types.
    /// </summary>
    [Fact]
    public void ModelSnapshot_ContainsAllV1BetaEntities()
    {
        var snapshotContent = GetSnapshotFileContent();

        // PasswordResetCode must appear in the model snapshot
        Assert.Contains("SealForge.Domain.Entities.PasswordResetCode", snapshotContent);

        // The beta table must be in the snapshot's ToTable calls
        foreach (var table in RequiredV1BetaTables)
        {
            Assert.Contains($"ToTable(\"{table}\"", snapshotContent);
        }
    }

    [Fact]
    public void AddApiLimitsIdempotencyAndOutputDigestMigration_ContainsRequiredSchemaChanges()
    {
        var repoRoot = FindRepositoryRoot();
        var migrationsDir = Path.Combine(repoRoot, MigrationDirectory);
        var migrationFile = Directory.GetFiles(migrationsDir, "*AddApiLimitsIdempotencyAndOutputDigest.cs")
            .SingleOrDefault(file => !file.EndsWith(".Designer.cs", StringComparison.Ordinal));
        Assert.NotNull(migrationFile);
        var text = File.ReadAllText(migrationFile);

        Assert.Contains("\"RequestsPerMinuteOverride\"", text);
        Assert.Contains("\"OutputSha256\"", text);
        Assert.Contains("\"IdempotencyKey\"", text);
        Assert.Contains("\"IdempotencyRequestDigest\"", text);
        Assert.Contains("CK_api_clients_requests_per_minute_override", text);
        Assert.Contains("CK_signing_jobs_output_sha256", text);
        Assert.Contains("CK_signing_jobs_idempotency_pair", text);
        Assert.Contains("CK_signing_permissions_nupkg_inner_limits", text);
        Assert.Contains("IX_signing_jobs_ApiClientId_IdempotencyKey", text);
        Assert.Contains("api.rate_limit.requests_per_minute", text);

        var snapshot = GetSnapshotFileContent();
        Assert.Contains("\"OutputSha256\"", snapshot);
        Assert.Contains("\"IdempotencyKey\"", snapshot);
        Assert.Contains("\"RequestsPerMinuteOverride\"", snapshot);
        Assert.Contains("\"ConfigurationVersion\"", snapshot);
    }

    [Fact]
    public void IncompleteAuditCleanupMigration_TargetsOnlyLegacyRowsAndHandlesAppendOnlyTrigger()
    {
        var repoRoot = FindRepositoryRoot();
        var migrationsDir = Path.Combine(repoRoot, MigrationDirectory);
        var migrationFile = Directory.GetFiles(migrationsDir, "*CleanupIncompleteAuditEvents.cs")
            .SingleOrDefault(f => !f.EndsWith(".Designer.cs"));
        Assert.NotNull(migrationFile);
        var migrationText = File.ReadAllText(migrationFile);

        Assert.Contains("DISABLE TRIGGER trg_audit_events_append_only", migrationText);
        Assert.Contains("ENABLE TRIGGER trg_audit_events_append_only", migrationText);
        Assert.Contains("\"Category\" = 'MfaReenroll'", migrationText);
        Assert.Contains("\"Category\" = 'AdminRecovery'", migrationText);
        Assert.Contains("\"Outcome\" IS NULL AND \"ActorType\" IS NULL", migrationText);
    }

    [Fact]
    public void InitialMigration_ContainsAppendOnlyTriggersAndRuntimeDefaults()
    {
        var migrationText = GetMigrationFileContent();

        Assert.Contains("trg_access_events_append_only", migrationText);
        Assert.Contains("trg_audit_events_append_only", migrationText);
        Assert.Contains("trg_access_events_no_truncate", migrationText);
        Assert.Contains("trg_audit_events_no_truncate", migrationText);
        Assert.Contains("BEFORE TRUNCATE ON audit_events", migrationText);
        Assert.Contains("BEFORE TRUNCATE ON access_events", migrationText);
        Assert.Contains("sealforge_access_append_only", migrationText);
        Assert.Contains("sealforge_audit_append_only", migrationText);
        Assert.Contains("'auth.session_idle_timeout'", migrationText);
        Assert.Contains("'auth.mfa_freshness_window'", migrationText);
        Assert.Contains("'pkcs11.include_opensc'", migrationText);
        Assert.Contains("'display.time_zone'", migrationText);
    }

    // ───────────────────────────────────────────────────────────────────
    // All V1 entity types are in the model snapshot
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void ModelSnapshot_ContainsAllV1Entities()
    {
        var snapshotContent = GetSnapshotFileContent();

        foreach (var entityType in RequiredEntityTypes)
        {
            Assert.Contains(entityType, snapshotContent);
        }
    }

    // ───────────────────────────────────────────────────────────────────
    // V1 SigningJobStatus enum matches the expected set
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void SigningJobStatus_Enum_ContainsAllV1Statuses()
    {
        var actualNames = Enum.GetNames<SigningJobStatus>();
        foreach (var expected in V1JobStatusValues)
        {
            Assert.Contains(expected, actualNames);
        }
        Assert.Equal(V1JobStatusValues.Length, actualNames.Length);
    }

    // ───────────────────────────────────────────────────────────────────
    // KeyAccessState.RawDetails is Ignored (not persisted)
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public void KeyAccessState_RawDetails_IsNotPersisted()
    {
        var migrationText = GetMigrationFileContent();
        // Only SanitizedSummary should appear, never RawDetails in column definitions
        Assert.DoesNotContain("RawDetails", migrationText);
    }

    // ───────────────────────────────────────────────────────────────────
    // Helpers
    // ───────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ConsolidateRateLimitTablesMigration_PreservesExistingData()
    {
        await using var container = PostgreSqlFixture.CreateContainer();
        await container.StartAsync();
        var options = PostgreSqlFixture.CreateOptions(container.GetConnectionString());
        await using var db = new SealForgeDbContext(options);
        var migrator = db.GetService<IMigrator>();
        await migrator.MigrateAsync("20261228172317_AddApiClientRateLimitEntries");

        var clientId = Guid.NewGuid();
        var until = TruncateToMicroseconds(DateTimeOffset.UtcNow.AddMinutes(5));
        var requestedAt = TruncateToMicroseconds(DateTimeOffset.UtcNow.AddSeconds(-10));
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO api_clients ("Id", "Name", "KeyPrefix", "KeyHash", "Enabled", "CreatedAt")
            VALUES ({clientId}, 'legacy-client', 'sf_test', 'hash-value', TRUE, now())
            """);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO active_rate_limit_blocks ("Kind", "KeyNormalized", "Key", "FailureCount", "BlockedUntil")
            VALUES ('LoginIp', '203.0.113.9', '203.0.113.9', 5, {until})
            """);
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO api_client_rate_limit_entries ("Id", "ApiClientId", "RequestedAt")
            VALUES ({Guid.NewGuid()}, {clientId}, {requestedAt})
            """);

        await migrator.MigrateAsync();

        var rows = await db.RateLimitEntries.AsNoTracking().ToListAsync();
        Assert.Equal(2, rows.Count);
        var block = Assert.Single(rows, row => row.ApiClientId == null);
        Assert.Equal("LoginIp", block.Kind);
        Assert.Equal("203.0.113.9", block.Key);
        Assert.Equal(5, block.FailureCount);
        Assert.Equal(until, block.BlockedUntil);
        Assert.Null(block.RecordedAt);

        var traffic = Assert.Single(rows, row => row.ApiClientId == clientId);
        Assert.Equal(RateLimitEntry.ApiClientTrafficKind, traffic.Kind);
        Assert.Equal(RateLimitEntry.NormalizeApiClientId(clientId), traffic.KeyNormalized);
        Assert.Equal(requestedAt, traffic.RecordedAt);
        Assert.Null(traffic.BlockedUntil);

        var legacyTables = await db.Database
            .SqlQuery<int>($"""
                SELECT COUNT(*)::int AS "Value"
                FROM information_schema.tables
                WHERE table_schema = 'public'
                  AND table_name IN ('active_rate_limit_blocks', 'api_client_rate_limit_entries')
                """)
            .SingleAsync();
        Assert.Equal(0, legacyTables);
    }

    private static DateTimeOffset TruncateToMicroseconds(DateTimeOffset value) =>
        value.AddTicks(-(value.Ticks % 10));

    private static string FindRepositoryRoot()
    {
        var dir = AppDomain.CurrentDomain.BaseDirectory;
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir, "SealForge.sln")))
                return dir;
            dir = Path.GetDirectoryName(dir);
        }
        return Directory.GetCurrentDirectory();
    }

    private static string GetMigrationFileContent()
    {
        var repoRoot = FindRepositoryRoot();
        var migrationsDir = Path.Combine(repoRoot, MigrationDirectory);
        var migrationFile = Directory.GetFiles(migrationsDir, "*Initial.cs")
            .FirstOrDefault(f => !f.EndsWith(".Designer.cs"));

        Assert.NotNull(migrationFile);
        return File.ReadAllText(migrationFile);
    }

    private static string GetSnapshotFileContent()
    {
        var repoRoot = FindRepositoryRoot();
        var migrationsDir = Path.Combine(repoRoot, MigrationDirectory);
        var snapshotFile = Directory.GetFiles(migrationsDir, "*ModelSnapshot.cs").FirstOrDefault();

        Assert.NotNull(snapshotFile);
        return File.ReadAllText(snapshotFile);
    }

    /// <summary>
    /// Asserts that the migration file contains a CreateTable call for <paramref name="tableName"/>.
    /// The pattern spans multiple lines:
    ///   migrationBuilder.CreateTable(
    ///       name: "tableName",
    /// </summary>
    private static void AssertTableCreated(string content, string tableName)
    {
        var pattern = $@"migrationBuilder\.CreateTable\(\s+name:\s*""{tableName}""";
        Assert.True(Regex.IsMatch(content, pattern),
            $"CreateTable for '{tableName}' not found.");
    }

    /// <summary>
    /// Asserts that the migration file contains a DropTable call for <paramref name="tableName"/>.
    /// Pattern:
    ///   migrationBuilder.DropTable(
    ///       name: "tableName");
    /// </summary>
    private static void AssertTableDropped(string content, string tableName)
    {
        var pattern = $@"migrationBuilder\.DropTable\(\s+name:\s*""{tableName}""";
        Assert.True(Regex.IsMatch(content, pattern),
            $"DropTable for '{tableName}' not found.");
    }

    /// <summary>
    /// Finds a property declaration line inside a CreateTable block for a specific table.
    /// </summary>
    private static string? FindPropertyInCreateTable(string content, string tableName, string propertyName)
    {
        var lines = content.Split('\n');
        var inCreateTable = false;
        var inTargetTable = false;
        var braceDepth = 0;

        foreach (var line in lines)
        {
            var trimmed = line.Trim();

            // Detect start of any CreateTable call
            if (trimmed.StartsWith("migrationBuilder.CreateTable("))
            {
                inCreateTable = true;
                braceDepth = 0;
                inTargetTable = false;
                continue;
            }

            // If we're inside a CreateTable's arguments, check if this is the target table name
            if (inCreateTable && !inTargetTable && trimmed.StartsWith("name:") && trimmed.Contains($"\"{tableName}\""))
            {
                inTargetTable = true;
                continue;
            }

            if (inCreateTable && inTargetTable)
            {
                // Track braces to know when this CreateTable block ends
                braceDepth += trimmed.Count(c => c == '{');
                braceDepth -= trimmed.Count(c => c == '}');

                // If block ended, reset
                if (braceDepth < 0 || trimmed == "});" || trimmed.StartsWith("});"))
                {
                    break;
                }

                if (trimmed.Contains(propertyName))
                {
                    return trimmed;
                }
            }
            else if (inCreateTable && trimmed.StartsWith("name:") && !trimmed.Contains($"\"{tableName}\""))
            {
                // Different table - skip
                inCreateTable = false;
            }
        }

        return null;
    }

    private static string FindLineBySubstring(string[] lines, string content, int charIndex)
    {
        var running = 0;
        for (var i = 0; i < lines.Length; i++)
        {
            running += lines[i].Length + 1; // +1 for newline
            if (running > charIndex)
                return lines[i].Trim();
        }
        return string.Empty;
    }
}
