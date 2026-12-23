using Microsoft.EntityFrameworkCore;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Infrastructure;

/// <summary>
/// Creates/updates the least-privilege database role used by the signing
/// worker (SEC-REVIEW P1-2). Runs at web startup, after migrations, so the
/// target tables already exist. Idempotent; safe to run on every boot.
///
/// The worker must not connect with the application superuser — it only needs
/// the signing pipeline tables, token lock state, and audit inserts.
/// </summary>
public static class DbRoleBootstrapper
{
    public const string WorkerRoleName = "sealforge_worker";

    private static readonly string[] WorkerTablePrivileges =
    [
        "SELECT ON signing_jobs",
        "UPDATE (\"Status\", \"FailureReason\", \"FailureDetail\", \"ErrorCode\", \"InputArtifactReference\", \"OutputArtifactReference\", \"OutputSha256\", \"LeasedBy\", \"LeasedAt\", \"LeaseExpiresAt\", \"AttemptCount\", \"DownloadedAt\", \"ArtifactExpiresAt\", \"CompletedAt\") ON signing_jobs",
        "SELECT, INSERT, UPDATE, DELETE ON job_events",
        "SELECT, INSERT, UPDATE ON key_access_states",
        "SELECT ON runtime_configuration",
        "SELECT ON registered_tokens",
        "SELECT ON token_certificates",
        "SELECT ON signing_permissions",
        "SELECT (\"Id\", \"Enabled\") ON users",
        "SELECT (\"Id\", \"Enabled\", \"ExpiresAt\", \"Scopes\", \"DeletedAt\") ON api_clients",
        "INSERT ON audit_events",
        "INSERT ON access_events",
        // Locks authorization rows under the function owner; the worker gets no
        // table UPDATE privilege.
        "EXECUTE ON FUNCTION public.sealforge_lock_signing_authorization(uuid, uuid, uuid)"
    ];

    public static async Task EnsureWorkerRoleAsync(
        SealForgeDbContext db,
        string password,
        CancellationToken cancellationToken = default)
    {
        // The password is embedded as a quoted literal; single quotes are the
        // only SQL metacharacter that matters inside a string literal.
        var escapedPassword = password.Replace("'", "''", StringComparison.Ordinal);

        var sql = $"""
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{WorkerRoleName}') THEN
                    CREATE ROLE {WorkerRoleName} LOGIN PASSWORD '{escapedPassword}';
                ELSE
                    ALTER ROLE {WorkerRoleName} WITH LOGIN PASSWORD '{escapedPassword}';
                END IF;
            END
            $$;
            GRANT CONNECT ON DATABASE sealforge TO {WorkerRoleName};
            GRANT USAGE ON SCHEMA public TO {WorkerRoleName};
            REVOKE ALL ON signing_jobs, users, api_clients FROM {WorkerRoleName};
            GRANT {string.Join(" TO " + WorkerRoleName + ";\n            GRANT ", WorkerTablePrivileges)} TO {WorkerRoleName};
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO {WorkerRoleName};
            """;

        await db.Database.ExecuteSqlRawAsync(sql, cancellationToken);
    }
}
