using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

public sealed class AdminTokenConfigurationService(
    SealForgeDbContext db,
    IAdminActionAuthorizationService authorizationService,
    ISessionAuthorizationGuard sessionGuard,
    WorkerTokenSlotsService workerInventory,
    WorkerPinSecretService pinSecretService,
    IServiceScopeFactory scopeFactory) : ITokenConfigurationService
{
    private static readonly SemaphoreSlim MutationGate = new(1, 1);

    public async Task<TokenRegistration?> GetRegistrationAsync(CancellationToken cancellationToken = default)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var commandDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var token = await commandDb.RegisteredTokens.AsNoTracking().Include(t => t.Certificates)
            .SingleOrDefaultAsync(t => t.Enabled, cancellationToken);
        return token is null ? null : new(token.Id, token.SlotId, token.Label, token.ModulePath, token.Serial,
            token.Manufacturer, token.TimestampUrl, token.PinPersist,
            token.Certificates.Where(c => !c.IsRetired)
                .Select(c => new TokenCertificateInfo(c.Thumbprint, c.Label, c.Der, c.KeyId, Id: c.Id)).ToArray(),
            token.PinSingleUse);
    }

    public async Task<TokenConfigurationResult> RegisterAsync(TokenSlotInfo requested,
        TokenOperationalSettings settings, EncryptedPinBlob encryptedPin, CancellationToken cancellationToken = default)
    {
        await MutationGate.WaitAsync(cancellationToken);
        try
        {
            var adminId = await AuthorizeAsync(cancellationToken);
            if (!adminId.HasValue)
                return TokenConfigurationResult.Failure("A fresh MFA-authenticated administrator session is required.");
            if (!TimestampAuthorityUrl.TryNormalize(settings.TimestampUrl, out var timestampUrl, out _))
                return TokenConfigurationResult.Failure("The timestamp authority URL is invalid.");

            await using var scope = scopeFactory.CreateAsyncScope();
            var commandDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var commandAudit = scope.ServiceProvider.GetRequiredService<IAuditService>();
            if (await commandDb.RegisteredTokens.AsNoTracking().AnyAsync(t => t.Enabled, cancellationToken))
                return TokenConfigurationResult.Failure("V1 supports one registered signing token. Remove it before enrolling another.");

            var pinResult = await pinSecretService.StoreEncryptedBlobAsync(encryptedPin, cancellationToken);
            if (!pinResult.Success)
                return TokenConfigurationResult.Failure(pinResult.Message ?? "The encrypted PIN could not be delivered to the worker.");

            var commitAttempted = false;
            TokenConfigurationResult? result = null;
            try
            {
                // Authenticated enrollment checks identity and inventories every certificate with a fresh PIN session.
                var inventory = await workerInventory.GetEnrollmentInventoryAsync(requested, cancellationToken);
                if (!inventory.Succeeded)
                    result = TokenConfigurationResult.Failure(inventory.Error ?? "Authenticated token inventory failed.");
                else if (await AuthorizeAsync(cancellationToken) != adminId)
                    result = TokenConfigurationResult.Failure("A fresh MFA-authenticated administrator session is required.");
                else if (inventory.Token!.Certificates is not { Count: > 0 })
                    result = TokenConfigurationResult.Failure("The token has no complete readable X.509 inventory.");
                else
                {
                    try
                    {
                        var token = inventory.Token;
                        var registration = new RegisteredToken(token.SlotId, token.SourceLib,
                            token.Label ?? string.Empty, token.Serial!, token.Manufacturer!);
                        registration.SetOperationalSettings(timestampUrl, settings.PinPersist, settings.PinSingleUse);
                        foreach (var item in token.Certificates!)
                        {
                            if (item.Error is not null || item.Der is not { Length: > 0 })
                            {
                                result = TokenConfigurationResult.Failure(
                                    "A certificate is missing its public DER data. Enrollment was not changed.");
                                break;
                            }

                            var certificate = new TokenCertificate(registration.Id, item.Label, item.Der, item.KeyId);
                            if (certificate.Thumbprint != item.Thumbprint)
                            {
                                result = TokenConfigurationResult.Failure("Certificate inventory fingerprint validation failed.");
                                break;
                            }

                            var duplicate = registration.Certificates.SingleOrDefault(c => c.Fingerprint == certificate.Fingerprint);
                            if (duplicate is not null)
                            {
                                if (duplicate.Label != certificate.Label || duplicate.KeyId != certificate.KeyId)
                                    result = TokenConfigurationResult.Failure(
                                        "The token exposes ambiguous duplicate certificate objects.");
                                if (result is not null)
                                    break;
                                continue;
                            }

                            registration.Certificates.Add(certificate);
                        }

                        if (result is null)
                        {
                            commandDb.RegisteredTokens.Add(registration);
                            await SaveAuditedAsync(commandDb, commandAudit, "TokenConfigurationRegistered", adminId.Value,
                                registration, cancellationToken, () => commitAttempted = true);
                            result = TokenConfigurationResult.Success();
                        }
                    }
                    catch (Exception error) when (error is ArgumentException or CryptographicException)
                    {
                        result = TokenConfigurationResult.Failure(
                            "The token identity or certificate inventory is invalid. Enrollment was not changed.");
                    }
                    catch (DbUpdateException)
                    {
                        result = TokenConfigurationResult.Failure(
                            "Token registration conflicted with another operation. Reload and retry.");
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                result = TokenConfigurationResult.Failure("The token configuration could not be saved.");
            }
            finally
            {
                if (result?.Succeeded != true && !commitAttempted)
                    await CleanupKnownFailedEnrollmentAsync(commandDb);
            }

            return result ?? TokenConfigurationResult.Failure("The token configuration could not be saved.");
        }
        finally { MutationGate.Release(); }
    }

    private static TokenRegistration ToRegistration(RegisteredToken token) =>
        new(token.Id, token.SlotId, token.Label, token.ModulePath, token.Serial,
            token.Manufacturer, token.TimestampUrl, token.PinPersist,
            token.Certificates.Where(certificate => !certificate.IsRetired)
                .Select(certificate => new TokenCertificateInfo(
                    certificate.Thumbprint, certificate.Label, certificate.Der, certificate.KeyId,
                    Id: certificate.Id)).ToArray(),
            token.PinSingleUse);

    public async Task<TokenConfigurationResult> UpdateSettingsAsync(Guid expectedRegistrationId,
        TokenOperationalSettings originalSettings, TokenOperationalSettings settings, CancellationToken cancellationToken = default)
    {
        await MutationGate.WaitAsync(cancellationToken);
        try
        {
            var adminId = await AuthorizeAsync(cancellationToken);
            if (!adminId.HasValue) return TokenConfigurationResult.Failure("A fresh MFA-authenticated administrator session is required.");
            if (!TimestampAuthorityUrl.TryNormalize(settings.TimestampUrl, out var normalized, out _))
                return TokenConfigurationResult.Failure("The timestamp authority URL is invalid.");
            if (!string.IsNullOrWhiteSpace(originalSettings.TimestampUrl) && string.IsNullOrWhiteSpace(settings.TimestampUrl))
                return TokenConfigurationResult.Failure(
                    "The timestamp authority URL cannot be cleared once configured.");
            await using var scope = scopeFactory.CreateAsyncScope();
            var commandDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var commandAudit = scope.ServiceProvider.GetRequiredService<IAuditService>();
            var token = await commandDb.RegisteredTokens.SingleOrDefaultAsync(t => t.Enabled, cancellationToken);
            if (token is null || token.Id != expectedRegistrationId ||
                token.TimestampUrl != originalSettings.TimestampUrl ||
                token.PinPersist != originalSettings.PinPersist ||
                token.PinSingleUse != originalSettings.PinSingleUse)
                return TokenConfigurationResult.Failure("Token settings changed or registration is stale. Reload and retry.");
            token.SetOperationalSettings(normalized, settings.PinPersist, settings.PinSingleUse);
            commandDb.Entry(token).Property(item => item.TimestampUrl).IsModified = true;
            commandDb.Entry(token).Property(item => item.PinPersist).IsModified = true;
            commandDb.Entry(token).Property(item => item.PinSingleUse).IsModified = true;
            await SaveAuditedAsync(commandDb, commandAudit, "TokenConfigurationSettingsChanged", adminId.Value, token, cancellationToken);
            return TokenConfigurationResult.Success();
        }
        finally { MutationGate.Release(); }
    }

    public async Task<TokenConfigurationResult> ReplacePinAsync(Guid expectedRegistrationId, EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default)
    {
        await MutationGate.WaitAsync(cancellationToken);
        try
        {
            var adminId = await AuthorizeAsync(cancellationToken);
            if (!adminId.HasValue) return TokenConfigurationResult.Failure("A fresh MFA-authenticated administrator session is required.");
            await using var scope = scopeFactory.CreateAsyncScope();
            var commandDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var commandAudit = scope.ServiceProvider.GetRequiredService<IAuditService>();
            var registration = await commandDb.RegisteredTokens.AsNoTracking()
                .SingleOrDefaultAsync(t => t.Enabled && t.Id == expectedRegistrationId, cancellationToken);
            if (registration is null)
                return TokenConfigurationResult.Failure("Token registration is stale. Reload and retry.");
            var result = await pinSecretService.StoreEncryptedBlobAsync(
                encryptedPin with { RegisteredTokenId = registration.Id },
                cancellationToken);
            if (!result.Success)
                return TokenConfigurationResult.Failure(result.Message ?? "The encrypted PIN could not be delivered to the worker.");

            // The PIN itself is never recorded; the event only names the token.
            await AuditAsync(commandAudit, AuditEventTypes.PinProvisioned, adminId.Value, registration, cancellationToken);
            return TokenConfigurationResult.Success();
        }
        finally { MutationGate.Release(); }
    }

    public async Task<TokenConfigurationResult> RemoveAsync(Guid expectedRegistrationId, CancellationToken cancellationToken = default)
    {
        await MutationGate.WaitAsync(cancellationToken);
        try
        {
            var adminId = await AuthorizeAsync(cancellationToken);
            if (!adminId.HasValue)
                return TokenConfigurationResult.Failure("A fresh MFA-authenticated administrator session is required.");

            await using var scope = scopeFactory.CreateAsyncScope();
            var commandDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var commandAudit = scope.ServiceProvider.GetRequiredService<IAuditService>();
            var registration = await commandDb.RegisteredTokens.SingleOrDefaultAsync(t => t.Enabled, cancellationToken);
            if (registration is null || registration.Id != expectedRegistrationId)
                return TokenConfigurationResult.Failure("Token registration is stale. Reload and retry.");

            registration.Retire();
            await SaveAuditedAsync(commandDb, commandAudit, "TokenConfigurationRemoved", adminId.Value,
                registration, cancellationToken);
            var zeroizeResult = await ZeroizeAfterCommitAsync();
            return zeroizeResult.Success ? TokenConfigurationResult.Success() :
                new TokenConfigurationResult(true, Warning: SanitizeCleanupWarning(zeroizeResult.Message));
        }
        finally { MutationGate.Release(); }
    }

    public async Task<TokenConfigurationResult> ReEnableKeyAccessAsync(Guid keyAccessStateId,
        string confirmationPhrase, CancellationToken cancellationToken = default)
    {
        await MutationGate.WaitAsync(cancellationToken);
        try
        {
            var adminId = await AuthorizeAsync(cancellationToken);
            if (!adminId.HasValue)
                return TokenConfigurationResult.Failure("A fresh MFA-authenticated administrator session is required.");
            if (!string.Equals(confirmationPhrase, KeyAccessState.ReEnableConfirmationPhrase, StringComparison.Ordinal))
                return TokenConfigurationResult.Failure(
                    $"The exact confirmation phrase is required: \"{KeyAccessState.ReEnableConfirmationPhrase}\".");

            await using var scope = scopeFactory.CreateAsyncScope();
            var commandDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var commandAudit = scope.ServiceProvider.GetRequiredService<IAuditService>();
            var registration = await commandDb.RegisteredTokens.AsNoTracking()
                .SingleOrDefaultAsync(t => t.Enabled, cancellationToken);
            if (registration is null)
                return TokenConfigurationResult.Failure("No enabled token registration is available.");

            await using var transaction = commandDb.Database.IsRelational()
                ? await commandDb.Database.BeginTransactionAsync(cancellationToken)
                : null;
            try
            {
                var keyInstanceId = $"token:{registration.Id:N}";
                var state = await commandDb.KeyAccessStates
                    .SingleOrDefaultAsync(candidate =>
                        candidate.Id == keyAccessStateId &&
                        candidate.KeyInstanceId == keyInstanceId,
                        cancellationToken);
                if (state is null)
                    return TokenConfigurationResult.Failure(
                        "The token lock state is stale or belongs to another registration. Reload and retry.");
                if (!state.IsLocked)
                    return TokenConfigurationResult.Success();

                state.AdminReEnable(
                    adminMfaAuthenticated: true,
                    confirmationPhrase: confirmationPhrase,
                    adminUserId: adminId.Value.ToString());

                var blockedJobs = await commandDb.SigningJobs
                    .Where(job => job.Status == SigningJobStatus.BlockedByTokenState &&
                        job.RegisteredTokenId == registration.Id)
                    .ToListAsync(cancellationToken);
                foreach (var job in blockedJobs)
                    job.RequeueAfterTokenReEnable();

                await commandDb.SaveChangesAsync(cancellationToken);
                await commandAudit.RecordAuditAsync(new AuditRecord(
                    "TokenReEnable",
                    EventType: "TokenReEnabled",
                    Outcome: AuditOutcomes.Success,
                    ActorType: AuditActorTypes.AdminUser,
                    ActorUserId: adminId.Value,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["keyInstanceId"] = state.KeyInstanceId,
                        ["displayName"] = state.DisplayName,
                        ["mfaAuthenticated"] = true,
                        ["mfaFresh"] = true,
                        ["requeuedJobCount"] = blockedJobs.Count
                    }), cancellationToken);
                if (transaction is not null)
                    await transaction.CommitAsync(cancellationToken);

                return new TokenConfigurationResult(
                    true,
                    Warning: blockedJobs.Count > 0
                        ? $"{blockedJobs.Count} token-blocked job(s) requeued."
                        : null);
            }
            catch (DbUpdateConcurrencyException)
            {
                if (transaction is not null)
                    await transaction.RollbackAsync(CancellationToken.None);
                commandDb.ChangeTracker.Clear();
                return TokenConfigurationResult.Failure(
                    "The token lock state changed concurrently. Reload and retry.");
            }
            catch
            {
                if (transaction is not null)
                    await transaction.RollbackAsync(CancellationToken.None);
                commandDb.ChangeTracker.Clear();
                throw;
            }
        }
        finally { MutationGate.Release(); }
    }

    private async Task<Guid?> AuthorizeAsync(CancellationToken ct)
    {
        var guard = await sessionGuard.AuthorizeAsync("TokenConfiguration", requireAdmin: true, requireMfaFresh: true, ct);
        if (!guard.IsAuthorized) return null;
        var auth = await authorizationService.GetCurrentAsync();
        if (!auth.IsAdmin || !auth.IsMfaAuthenticated || !auth.IsMfaFresh || !Guid.TryParse(auth.AdminUserId, out var id)) return null;
        return await db.Users.AsNoTracking().AnyAsync(u => u.Id == id && u.Enabled && u.IsAdmin, ct) ? id : null;
    }

    private static Task AuditAsync(IAuditService audit, string eventType, Guid adminId, RegisteredToken token, CancellationToken ct) =>
        audit.RecordAuditAsync(new AuditRecord("TokenConfiguration", eventType, AuditOutcomes.Success,
            AuditActorTypes.AdminUser, ActorUserId: adminId,
             Metadata: new Dictionary<string, object?> { ["registeredTokenId"] = token.Id, ["certificateCount"] = token.Certificates.Count }), ct);

    private static async Task SaveAuditedAsync(SealForgeDbContext commandDb, IAuditService commandAudit,
        string eventType, Guid adminId, RegisteredToken token, CancellationToken ct, Action? commitStarting = null)
    {
        await using var transaction = commandDb.Database.IsRelational() ? await commandDb.Database.BeginTransactionAsync(ct) : null;
        try
        {
            await commandDb.SaveChangesAsync(ct);
            await AuditAsync(commandAudit, eventType, adminId, token, ct);
            commitStarting?.Invoke();
            if (transaction is not null) await transaction.CommitAsync(ct);
        }
        catch
        {
            if (transaction is not null) await transaction.RollbackAsync(CancellationToken.None);
            throw;
        }
    }

    private async Task CleanupKnownFailedEnrollmentAsync(SealForgeDbContext commandDb)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            if (await commandDb.RegisteredTokens.AsNoTracking().AnyAsync(t => t.Enabled, timeout.Token))
                return;
            await pinSecretService.ZeroizeAsync(timeout.Token);
        }
        catch
        {
            // Preserve original enrollment failure; cleanup is best-effort.
        }
    }

    private async Task<PinStoreOperationResponse> ZeroizeAfterCommitAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            return await pinSecretService.ZeroizeAsync(timeout.Token);
        }
        catch
        {
            return new PinStoreOperationResponse(false, "Worker encrypted PIN store timed out.");
        }
    }

    private static string SanitizeCleanupWarning(string? message) => message switch
    {
        "Worker encrypted PIN store timed out." => "Worker PIN cleanup timed out. Re-enter the PIN before signing, or restart the worker.",
        "Worker encrypted PIN store is unavailable." => "Worker PIN cleanup could not reach the worker. Re-enter the PIN before signing, or restart the worker.",
        _ => "Worker PIN cleanup was rejected. Re-enter the PIN before signing, or restart the worker."
    };
}
