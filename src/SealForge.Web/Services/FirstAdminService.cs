using System.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

/// <summary>
/// Bootstrap rules for the very first Local administrator. Account creation is a
/// host operation; MFA enrollment stays in the browser.
/// </summary>
public static class FirstAdminService
{
    public const string SetupCompletedKey = "SetupCompleted";

    public static async Task<bool> IsSetupCompletedAsync(SealForgeDbContext db)
    {
        var config = await db.RuntimeConfigurations
            .FirstOrDefaultAsync(rc => rc.Key == SetupCompletedKey);
        return string.Equals(config?.Value?.Trim(), "true", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Any Local admin, including a disabled one. A restored or
    /// previously initialized database must never be bootstrapped again.</summary>
    public static async Task<bool> HasLocalAdminAsync(SealForgeDbContext db)
    {
        var localRealm = await db.AuthRealms
            .FirstOrDefaultAsync(r => r.ProviderType == AuthRealmProviderType.Local);
        if (localRealm == null)
            return false;

        return await db.Users
            .AnyAsync(u => u.IsAdmin && u.DeletedAt == null &&
                db.UserIdentities.Any(ui =>
                    ui.UserId == u.Id &&
                    ui.AuthRealmId == localRealm.Id &&
                    ui.DeletedAt == null));
    }

    /// <summary>Whether the browser must show the host-setup notice instead of a login form.</summary>
    public static async Task<bool> IsSetupRequiredAsync(SealForgeDbContext db)
    {
        var localRealm = await db.AuthRealms
            .FirstOrDefaultAsync(r => r.ProviderType == AuthRealmProviderType.Local);
        var hasEnabledAdmin = localRealm != null && await db.Users
            .AnyAsync(u => u.IsAdmin && u.Enabled && u.DeletedAt == null &&
                db.UserIdentities.Any(ui =>
                    ui.UserId == u.Id &&
                    ui.AuthRealmId == localRealm.Id &&
                    ui.DeletedAt == null));

        return !await IsSetupCompletedAsync(db) && !hasEnabledAdmin;
    }

    /// <summary>
    /// Creates the first administrator without MFA. The caller must have verified
    /// the password came from an interactive terminal, never from arguments.
    /// </summary>
    public static async Task<FirstAdminResult> CreateAsync(
        SealForgeDbContext db,
        string displayName,
        string username,
        string password,
        CancellationToken cancellationToken = default)
    {
        displayName = displayName?.Trim() ?? string.Empty;
        username = username?.Trim() ?? string.Empty;

        if (displayName.Length is 0 or > 255)
            return FirstAdminResult.Failure("Display name must contain 1-255 characters.");
        if (username.Length is 0 or > 255)
            return FirstAdminResult.Failure("Username must contain 1-255 characters.");
        var passwordError = PasswordPolicy.ValidateNewPassword(password);
        if (passwordError != null)
            return FirstAdminResult.Failure(passwordError);

        var localRealm = await db.AuthRealms
            .FirstOrDefaultAsync(r => r.ProviderType == AuthRealmProviderType.Local, cancellationToken);
        if (localRealm == null)
            return FirstAdminResult.Failure("The Local authentication realm is not initialized.");

        // Serializable closes the two-operator race; the unique SetupCompleted key
        // is the database backstop. Non-relational providers (tests only) cannot
        // open transactions and carry no concurrency guarantee.
        await using var transaction = db.Database.IsRelational()
            ? await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, cancellationToken)
            : null;
        try
        {
            if (await db.RuntimeConfigurations.AnyAsync(
                    rc => rc.Key == SetupCompletedKey &&
                        rc.Value != null && rc.Value.ToLower() == "true",
                    cancellationToken))
            {
                return FirstAdminResult.Failure("Setup has already been completed.");
            }

            var adminExists = await db.Users.AnyAsync(
                u => u.IsAdmin && u.DeletedAt == null &&
                    db.UserIdentities.Any(ui =>
                        ui.UserId == u.Id && ui.AuthRealmId == localRealm.Id && ui.DeletedAt == null),
                cancellationToken);
            if (adminExists)
            {
                return FirstAdminResult.Failure(
                    "A Local administrator already exists. Use the account recovery procedure instead.");
            }

            var user = new User(displayName, isAdmin: true);
            db.Users.Add(user);

            var passwordHash = new PasswordHasher<User>().HashPassword(user, password);
            var identity = new UserIdentity(username, localRealm, passwordHash);
            user.AddIdentity(identity);
            db.UserIdentities.Add(identity);

            // Unenrolled: the first browser login can only start MFA enrollment.
            db.MfaStates.Add(new MfaState(user.Id));

            var existing = await db.RuntimeConfigurations
                .FirstOrDefaultAsync(rc => rc.Key == SetupCompletedKey, cancellationToken);
            if (existing == null)
            {
                db.RuntimeConfigurations.Add(new RuntimeConfiguration(
                    SetupCompletedKey, "true",
                    "Indicates whether the initial setup flow has been completed."));
            }
            else
            {
                existing.SetValue("true");
            }

            db.AuditEvents.Add(new AuditEvent(
                "InitialSetup",
                eventType: AuditEventTypes.FirstAdminCreated,
                outcome: AuditOutcomes.Success,
                actorType: AuditActorTypes.System,
                actorUserId: user.Id,
                data: $"First Local administrator '{username}' created; MFA enrollment pending."));

            await db.SaveChangesAsync(cancellationToken);
            if (transaction != null)
                await transaction.CommitAsync(cancellationToken);
            return FirstAdminResult.Created(user.Id, identity.Username);
        }
        catch (Exception ex) when (IsBootstrapRace(ex))
        {
            if (transaction != null)
                await transaction.RollbackAsync(CancellationToken.None);
            return FirstAdminResult.Failure("Setup has already been completed.");
        }
        catch
        {
            if (transaction != null)
                await transaction.RollbackAsync(CancellationToken.None);
            throw;
        }
    }

    private static bool IsBootstrapRace(Exception exception)
    {
        for (var current = exception; current != null; current = current.InnerException)
        {
            if (current is Npgsql.PostgresException postgres &&
                (postgres.SqlState == Npgsql.PostgresErrorCodes.SerializationFailure ||
                 (postgres.SqlState == Npgsql.PostgresErrorCodes.UniqueViolation &&
                  string.Equals(postgres.ConstraintName, "IX_runtime_configuration_Key", StringComparison.Ordinal))))
            {
                return true;
            }
        }

        return false;
    }
}

public sealed record FirstAdminResult(bool Succeeded, Guid? UserId, string? Username, string? ErrorMessage)
{
    public static FirstAdminResult Created(Guid userId, string username) =>
        new(true, userId, username, null);

    public static FirstAdminResult Failure(string message) =>
        new(false, null, null, message);
}
