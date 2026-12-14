using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Auth;

/// <summary>
/// Command-mode handler for the "recover-admin" CLI argument.
/// Invoked as:
///   dotnet SealForge.Web.dll recover-admin --user admin
///
/// The identifier is the local realm username of an admin account.
///
/// Without --user, auto-selects a single local admin if exactly one exists;
/// if zero or multiple, prints an error with the list and exits.
///
/// Generates a one-time password reset code, marks MFA reset required,
/// deletes existing recovery codes, rotates the security stamp, and
/// prints the code to explicit operator stdout only. The plaintext code is
/// never written through ILogger, audit events, access events, or the database;
/// only a cryptographic hash is persisted.
/// </summary>
public static class AdminRecoveryCommand
{
    private const int ExitSuccess = 0;
    private const int ExitFailure = 1;

    /// <summary>
    /// Runs the admin recovery command. Returns 0 on success, 1 on failure.
    /// </summary>
    public static async Task<int> RunAsync(
        string[] args,
        IServiceProvider serviceProvider,
        ILogger logger)
    {
        try
        {
            using var scope = serviceProvider.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var passwordResetService = scope.ServiceProvider
                .GetRequiredService<AdminPasswordResetService>();

            // ── Parse --user identifier ────────────────────────────
            var targetIdentifier = ParseTargetIdentifier(args);

            // ── Resolve target admin ────────────────────────────────
            User? targetAdmin = null;

            if (targetIdentifier != null)
            {
                var localRealm = await db.AuthRealms
                    .FirstOrDefaultAsync(r => r.ProviderType == AuthRealmProviderType.Local);

                if (localRealm != null)
                {
                    targetAdmin = await db.Users
                        .FirstOrDefaultAsync(u =>
                            u.IsAdmin &&
                            u.Enabled &&
                            db.UserIdentities.Any(ui =>
                                ui.UserId == u.Id &&
                                ui.AuthRealmId == localRealm.Id &&
                                ui.Username == targetIdentifier));
                }

                if (targetAdmin == null)
                {
                    logger.LogError(
                        "No enabled admin found matching username '{Username}'.",
                        targetIdentifier);
                    Console.Error.WriteLine(
                        $"ERROR: No enabled admin found matching '{targetIdentifier}'.");
                    return ExitFailure;
                }
            }
            else
            {
                // No target specified — auto-select or error
                var localRealm = await db.AuthRealms
                    .FirstOrDefaultAsync(r => r.ProviderType == AuthRealmProviderType.Local);

                if (localRealm == null)
                {
                    logger.LogError("Local authentication realm not found.");
                    Console.Error.WriteLine(
                        "ERROR: Local authentication realm not found — has the database been initialized?");
                    return ExitFailure;
                }

                var admins = await db.Users
                    .Where(u => u.IsAdmin && u.Enabled &&
                        db.UserIdentities.Any(ui =>
                            ui.UserId == u.Id &&
                            ui.AuthRealmId == localRealm.Id))
                    .Select(u => new
                    {
                        u.Id,
                        u.DisplayName,
                        Username = db.UserIdentities
                            .Where(ui => ui.UserId == u.Id && ui.AuthRealmId == localRealm.Id)
                            .Select(ui => ui.Username)
                            .FirstOrDefault() ?? "—"
                    })
                    .ToListAsync();

                if (admins.Count == 0)
                {
                    logger.LogError(
                        "No enabled local admin users found. Use --user to specify a target.");
                    Console.Error.WriteLine(
                        "ERROR: No enabled local admin users found. Use --user <username> to specify a target.");
                    return ExitFailure;
                }

                if (admins.Count > 1)
                {
                    var adminList = string.Join(
                        ", ",
                        admins.Select(a => $"'{a.Username}' (id: {a.Id})"));
                    logger.LogError(
                        "Multiple enabled local admins found ({Count}). Use --user <username> to specify one. Found: {List}",
                        admins.Count,
                        adminList);
                    Console.Error.WriteLine(
                        $"ERROR: Multiple enabled local admins found ({admins.Count}). Specify one with --user <username>.");
                    foreach (var a in admins)
                    {
                        Console.Error.WriteLine(
                            $"  - {a.Username} (display name: {a.DisplayName})");
                    }
                    return ExitFailure;
                }

                targetAdmin = await db.Users
                    .FirstAsync(u => u.Id == admins[0].Id);
            }

            // ── Verify local identity exists ───────────────────────
            var locateLocalRealm = await db.AuthRealms
                .FirstOrDefaultAsync(r => r.ProviderType == AuthRealmProviderType.Local);

            if (locateLocalRealm == null)
            {
                logger.LogError("Local authentication realm not found.");
                Console.Error.WriteLine(
                    "ERROR: Local authentication realm not found.");
                return ExitFailure;
            }

            var localIdentity = await db.UserIdentities
                .FirstOrDefaultAsync(ui =>
                    ui.UserId == targetAdmin.Id &&
                    ui.AuthRealmId == locateLocalRealm.Id);

            if (localIdentity == null)
            {
                logger.LogError(
                    "Admin '{Admin}' has no local identity — cannot generate password reset code.",
                    targetAdmin.DisplayName);
                Console.Error.WriteLine(
                    $"ERROR: Admin '{targetAdmin.DisplayName}' has no local identity and cannot use password reset.");
                return ExitFailure;
            }

            // ── Generate password reset code (self-reset) ──────────
            var codeResult = await passwordResetService.GenerateOperatorResetCodeAsync(
                adminUserId: targetAdmin.Id,
                targetUserId: targetAdmin.Id,
                purpose: "admin-recovery");

            // ── Mark MFA reset required and clear recovery codes ──
            var mfaState = await db.MfaStates
                .FirstOrDefaultAsync(m => m.UserId == targetAdmin.Id);

            if (mfaState != null)
            {
                mfaState.MarkResetRequired();

                // Delete all unused recovery codes for this admin
                var recoveryCodes = await db.RecoveryCodes
                    .Where(rc => rc.UserId == targetAdmin.Id && rc.UsedAt == null)
                    .ToListAsync();
                db.RecoveryCodes.RemoveRange(recoveryCodes);

                logger.LogInformation(
                    "MFA reset required and {Count} unused recovery code(s) cleared for admin '{Username}'.",
                    recoveryCodes.Count,
                    localIdentity.Username);
            }
            else
            {
                logger.LogInformation(
                    "No MFA state found for admin '{Username}' — MFA reset skipped.",
                    localIdentity.Username);
            }

            // ── Rotate security stamp to invalidate existing sessions ──
            targetAdmin.RotateSecurityStamp();

            // ── Audit event (no plaintext code) ──────────────────────
            var auditEvent = new AuditEvent(
                "AdminRecovery",
                eventType: AuditEventTypes.AdminRecoveryInitiated,
                outcome: AuditOutcomes.Success,
                actorType: AuditActorTypes.System,
                data: $"Admin recovery initiated for user {targetAdmin.Id} ({localIdentity.Username})");
            db.AuditEvents.Add(auditEvent);

            await db.SaveChangesAsync();

            // ── Output the code to explicit operator stdout only ──────
            const int codeValidityMinutes = 30;

            logger.LogWarning(
                "Admin recovery code generated and printed to operator stdout only for '{Username}'.",
                localIdentity.Username);

            Console.WriteLine();
            Console.WriteLine(new string('=', 60));
            Console.WriteLine("  ADMIN RECOVERY CODE");
            Console.WriteLine(new string('=', 60));
            Console.WriteLine($"  Code:   {codeResult.PlaintextCode}");
            Console.WriteLine($"  User:   {localIdentity.Username}");
            Console.WriteLine($"  Valid:  {codeValidityMinutes} minutes");
            Console.WriteLine();
            Console.WriteLine(
                "  Use this code at the password reset page to set a new password.");
            Console.WriteLine(
                "  MFA enrollment has been reset — re-enrollment will be required");
            Console.WriteLine("  after password reset.");
            Console.WriteLine(new string('=', 60));
            Console.WriteLine();

            logger.LogInformation(
                "Admin recovery completed successfully for '{Username}' (user id: {UserId}).",
                localIdentity.Username,
                targetAdmin.Id);

            return ExitSuccess;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Admin recovery command failed: {Message}", ex.Message);
            Console.Error.WriteLine($"ERROR: Admin recovery failed — {ex.Message}");
            return ExitFailure;
        }
    }

    /// <summary>
    /// Parses the target username from --user or --username.
    /// Returns null if not provided.
    /// </summary>
    private static string? ParseTargetIdentifier(string[] args)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            var arg = args[i].Trim().ToLowerInvariant();
            if (arg is "--user" or "--username")
            {
                var value = args[i + 1].Trim();
                if (!string.IsNullOrWhiteSpace(value) && !value.StartsWith("--"))
                {
                    return value;
                }
            }
        }
        return null;
    }
}
