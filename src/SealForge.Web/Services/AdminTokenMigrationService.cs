using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

/// <summary>
/// Explicit token/certificate migration. Previews are read-only; commits must
/// re-scan and match the preview snapshot before writing. Add Token remains in
/// <see cref="AdminTokenConfigurationService"/> and is not called here.
/// </summary>
public sealed class AdminTokenMigrationService(
    SealForgeDbContext db,
    IAdminActionAuthorizationService authorizationService,
    ISessionAuthorizationGuard sessionGuard,
    WorkerTokenSlotsService workerInventory,
    ICertificateKeyVerifier keyVerifier,
    ICertificateKeyVerifierWithPin transientKeyVerifier,
    WorkerPinSecretService pinSecretService,
    IServiceScopeFactory scopeFactory) : ITokenMigrationService
{
    private static readonly TokenMigrationAssignmentSummary EmptySummary =
        new(0, 0, Array.Empty<string>(), Array.Empty<string>());

    // Serializes every commit in this process so two admin migrations cannot
    // both validate a snapshot and then race to upgrade shared row locks.
    // Cross-instance safety is provided by the per-source advisory lock.
    private static readonly SemaphoreSlim MigrationGate = new(1, 1);

    public async Task<TokenMigrationPreviewResult> PreviewCurrentTokenAsync(
        Guid sourceRegistrationId,
        CancellationToken cancellationToken = default)
    {
        if (await AuthorizeAsync(cancellationToken) is null)
            return TokenMigrationPreviewResult.Failure(
                "A fresh MFA-authenticated administrator session is required.");

        var registration = await db.RegisteredTokens.AsNoTracking()
            .Include(token => token.Certificates)
            .SingleOrDefaultAsync(
                token => token.Enabled && token.Id == sourceRegistrationId,
                cancellationToken);
        if (registration is null)
            return TokenMigrationPreviewResult.Failure(
                "The current token registration is stale. Reload and retry.");

        var assignments = await LoadAssignmentsAsync(registration.Id, cancellationToken);
        var summaries = BuildSummaries(assignments);

        var inventory = await ReadInventoryAsync(registration, cancellationToken);
        if (!inventory.Succeeded)
            return TokenMigrationPreviewResult.Failure(
                inventory.Error ?? "The authenticated token inventory failed.");
        var observed = inventory.Token!;
        var newCertificates = inventory.Certificates;
        var fingerprints = new HashSet<string>(
            newCertificates.Select(certificate => certificate.Fingerprint),
            StringComparer.Ordinal);

        var activeOld = registration.Certificates
            .Where(certificate => !certificate.IsRetired)
            .ToArray();
        var unchanged = activeOld
            .Where(certificate => fingerprints.Contains(certificate.Fingerprint))
            .Select(certificate => certificate.Fingerprint)
            .ToArray();
        var missing = activeOld
            .Where(certificate => !fingerprints.Contains(certificate.Fingerprint))
            .Select(certificate => certificate.Fingerprint)
            .ToArray();
        var reactivatable = registration.Certificates
            .Where(certificate => certificate.IsRetired &&
                fingerprints.Contains(certificate.Fingerprint))
            .Select(certificate => certificate.Fingerprint)
            .ToArray();

        var oldCertificates = BuildOldCertificates(registration, summaries, reactivatable);

        var target = new TokenMigrationTarget(
            observed.SlotId,
            observed.Label ?? registration.Label,
            observed.Serial,
            observed.Manufacturer,
            observed.SourceLib ?? registration.ModulePath);
        var source = new TokenMigrationSource(
            registration.Id,
            registration.SlotId,
            registration.Label,
            registration.Serial,
            registration.Manufacturer,
            registration.ModulePath,
            registration.TimestampUrl,
            registration.PinPersist,
            Attached: true);
        var snapshot = new TokenMigrationSnapshot(
            registration.Id,
            registration.Certificates
                .Select(certificate => certificate.Fingerprint)
                .Distinct(StringComparer.Ordinal)
                .ToArray(),
            assignments
                .Select(assignment => new TokenMigrationAssignmentRevision(
                    assignment.Id,
                    assignment.Revision))
                .ToArray(),
            fingerprints.OrderBy(fingerprint => fingerprint, StringComparer.Ordinal).ToArray(),
            target,
            registration.Certificates
                .Where(certificate => certificate.IsRetired)
                .Select(certificate => certificate.Fingerprint)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(fingerprint => fingerprint, StringComparer.Ordinal)
                .ToArray());

        var changed = missing.Length > 0 ||
            reactivatable.Length > 0 ||
            newCertificates.Any(certificate => !registration.Certificates
                .Any(old => old.Fingerprint == certificate.Fingerprint));
        var preview = new TokenMigrationPreview(
            TokenMigrationMode.CurrentTokenCertificates,
            source,
            target,
            oldCertificates,
            newCertificates,
            unchanged,
            missing,
            reactivatable,
            snapshot,
            changed ? null : "No certificate change detected.");
        return TokenMigrationPreviewResult.Success(preview);
    }

    public async Task<TokenMigrationPreviewResult> PreviewNewTokenAsync(
        Guid sourceRegistrationId,
        TokenMigrationTarget target,
        EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(encryptedPin);
        if (await AuthorizeAsync(cancellationToken) is null)
            return TokenMigrationPreviewResult.Failure(
                "A fresh MFA-authenticated administrator session is required.");

        var registration = await db.RegisteredTokens.AsNoTracking()
            .Include(token => token.Certificates)
            .SingleOrDefaultAsync(
                token => token.Enabled && token.Id == sourceRegistrationId,
                cancellationToken);
        if (registration is null)
            return TokenMigrationPreviewResult.Failure(
                "The current token registration is stale. Reload and retry.");
        if (SamePhysicalToken(registration, target))
            return TokenMigrationPreviewResult.Failure(
                "The selected target is the current registered token. Use the current-token certificate path.");

        var assignments = await LoadAssignmentsAsync(registration.Id, cancellationToken);
        var summaries = BuildSummaries(assignments);
        var inventory = await workerInventory.GetEnrollmentInventoryWithPinAsync(
            new TokenSlotInfo(
                target.SlotId,
                target.Label,
                target.Serial,
                target.Manufacturer,
                target.SourceLib,
                TokenSlotStatus.PinRequired),
            encryptedPin,
            cancellationToken);
        if (!inventory.Succeeded || inventory.Token is null)
            return TokenMigrationPreviewResult.Failure(
                inventory.Error ?? "The authenticated target token inventory failed.");
        var observed = inventory.Token;
        if (!TargetMatches(target, observed))
            return TokenMigrationPreviewResult.Failure(
                "The worker returned a different physical token identity. Migration was not applied.");
        var parsed = ParseInventory(observed);
        if (!parsed.Succeeded)
            return TokenMigrationPreviewResult.Failure(parsed.Error!);

        var targetFingerprints = parsed.Certificates
            .Select(certificate => certificate.Fingerprint)
            .ToHashSet(StringComparer.Ordinal);
        var sourceActive = registration.Certificates
            .Where(certificate => !certificate.IsRetired)
            .ToArray();
        var unchanged = sourceActive
            .Where(certificate => targetFingerprints.Contains(certificate.Fingerprint))
            .Select(certificate => certificate.Fingerprint)
            .ToArray();
        var missing = sourceActive
            .Where(certificate => !targetFingerprints.Contains(certificate.Fingerprint))
            .Select(certificate => certificate.Fingerprint)
            .ToArray();
        var oldCertificates = BuildOldCertificates(registration, summaries);
        var canonicalTarget = new TokenMigrationTarget(
            observed.SlotId,
            observed.Label ?? target.Label,
            observed.Serial,
            observed.Manufacturer,
            observed.SourceLib ?? target.SourceLib);
        var source = new TokenMigrationSource(
            registration.Id,
            registration.SlotId,
            registration.Label,
            registration.Serial,
            registration.Manufacturer,
            registration.ModulePath,
            registration.TimestampUrl,
            registration.PinPersist,
            Attached: null);
        var snapshot = new TokenMigrationSnapshot(
            registration.Id,
            registration.Certificates
                .Select(certificate => certificate.Fingerprint)
                .Distinct(StringComparer.Ordinal)
                .ToArray(),
            assignments
                .Select(assignment => new TokenMigrationAssignmentRevision(
                    assignment.Id,
                    assignment.Revision))
                .ToArray(),
            targetFingerprints
                .OrderBy(fingerprint => fingerprint, StringComparer.Ordinal)
                .ToArray(),
            canonicalTarget,
            registration.Certificates
                .Where(certificate => certificate.IsRetired)
                .Select(certificate => certificate.Fingerprint)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(fingerprint => fingerprint, StringComparer.Ordinal)
                .ToArray());
        var requiresMapping = oldCertificates.Any(certificate =>
            !certificate.IsRetired &&
            certificate.Assignments.EnabledCount > 0);
        var blockingReason = requiresMapping &&
            !parsed.Certificates.Any(certificate => certificate.Eligible)
                ? "The target token has no code-signing-eligible certificate for the permissions that need mapping."
                : null;
        var preview = new TokenMigrationPreview(
            TokenMigrationMode.NewToken,
            source,
            canonicalTarget,
            oldCertificates,
            parsed.Certificates,
            unchanged,
            missing,
            ReactivatableFingerprints: [],
            snapshot,
            blockingReason);
        return TokenMigrationPreviewResult.Success(preview);
    }

    public async Task<TokenConfigurationResult> CommitCurrentTokenAsync(
        TokenCurrentCertificateCommitRequest request,
        CancellationToken cancellationToken = default)
    {
        await MigrationGate.WaitAsync(cancellationToken);
        try
        {
            return await CommitCurrentTokenCoreAsync(request, cancellationToken);
        }
        finally
        {
            MigrationGate.Release();
        }
    }

    private async Task<TokenConfigurationResult> CommitCurrentTokenCoreAsync(
        TokenCurrentCertificateCommitRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var adminId = await AuthorizeAsync(cancellationToken);
        if (adminId is null)
            return TokenConfigurationResult.Failure(
                "A fresh MFA-authenticated administrator session is required.");

        await using var scope = scopeFactory.CreateAsyncScope();
        var commandDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var commandAudit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var registration = await commandDb.RegisteredTokens
            .Include(token => token.Certificates)
            .SingleOrDefaultAsync(
                token => token.Enabled && token.Id == request.SourceRegistrationId,
                cancellationToken);
        if (registration is null)
            return TokenConfigurationResult.Failure(
                "The current token registration is stale. Reload and retry.");

        var assignments = await commandDb.SigningAssignments
            .Where(assignment =>
                assignment.TokenCertificate.RegisteredTokenId == registration.Id)
            .ToListAsync(cancellationToken);
        if (!SnapshotMatches(request.Snapshot, registration, assignments))
            return TokenConfigurationResult.Failure(
                "The registration, certificate inventory, or permission set changed since preview. Review again.");

        var inventory = await ReadInventoryAsync(registration, cancellationToken);
        if (!inventory.Succeeded)
            return TokenConfigurationResult.Failure(inventory.Error!);
        var observedFingerprints = new HashSet<string>(
            inventory.Certificates.Select(certificate => certificate.Fingerprint),
            StringComparer.Ordinal);
        if (!observedFingerprints.SetEquals(request.Snapshot.TargetCertificateFingerprints))
            return TokenConfigurationResult.Failure(
                "The token certificate inventory changed since preview. Review again.");

        var mappings = request.Mappings ?? [];
        var reactivate = new HashSet<string>(
            request.ReactivateFingerprints ?? [],
            StringComparer.Ordinal);
        var oldById = registration.Certificates.ToDictionary(certificate => certificate.Id);
        var assignmentsByCertificate = assignments
            .GroupBy(assignment => assignment.TokenCertificateId)
            .ToDictionary(group => group.Key, group => group.ToArray());
        var mappingByOld = new Dictionary<Guid, string>();
        foreach (var mapping in mappings)
        {
            if (!oldById.TryGetValue(mapping.OldCertificateId, out var oldCertificate))
                return TokenConfigurationResult.Failure(
                    "A mapping references a certificate outside the source registration.");
            if (string.IsNullOrWhiteSpace(mapping.NewCertificateFingerprint))
                return TokenConfigurationResult.Failure(
                    "A mapping is missing its target certificate.");
            if (!mappingByOld.TryAdd(oldCertificate.Id, mapping.NewCertificateFingerprint))
                return TokenConfigurationResult.Failure(
                    $"Duplicate mapping for certificate '{oldCertificate.Label}'.");
            if (!observedFingerprints.Contains(mapping.NewCertificateFingerprint))
                return TokenConfigurationResult.Failure(
                    $"The target certificate for '{oldCertificate.Label}' is not present on the token.");
            if (string.Equals(
                    oldCertificate.Fingerprint,
                    mapping.NewCertificateFingerprint,
                    StringComparison.Ordinal))
                return TokenConfigurationResult.Failure(
                    $"Certificate '{oldCertificate.Label}' is already on the token; no mapping is needed.");
            if (!assignmentsByCertificate.TryGetValue(oldCertificate.Id, out var oldAssignments) ||
                oldAssignments.Length == 0)
                return TokenConfigurationResult.Failure(
                    $"Certificate '{oldCertificate.Label}' has no permissions to migrate.");
            var targetInfo = inventory.Sources[mapping.NewCertificateFingerprint];
            if (string.IsNullOrWhiteSpace(targetInfo.KeyId))
                return TokenConfigurationResult.Failure(
                    $"The target certificate for '{oldCertificate.Label}' has no private key identity.");
            var eligibility = CodeSigningCertificatePolicy.Validate(
                targetInfo.Der!,
                DateTimeOffset.UtcNow);
            if (eligibility is not null)
                return TokenConfigurationResult.Failure(
                    $"The target certificate for '{oldCertificate.Label}' is not eligible: {eligibility}");
            var targetExisting = registration.Certificates.SingleOrDefault(
                certificate => certificate.Fingerprint == mapping.NewCertificateFingerprint);
            if (targetExisting is { IsRetired: true } && !reactivate.Contains(mapping.NewCertificateFingerprint))
                return TokenConfigurationResult.Failure(
                    $"The target certificate for '{oldCertificate.Label}' is retired; select reactivation first.");
            var target = new SigningTarget(
                registration.Id,
                targetExisting?.Id ?? Guid.NewGuid(),
                registration.ModulePath,
                registration.SlotId,
                registration.Serial,
                registration.Manufacturer,
                targetInfo.Thumbprint!,
                mapping.NewCertificateFingerprint,
                targetInfo.Label ?? string.Empty,
                targetInfo.KeyId!,
                registration.TimestampUrl);
            var key = await keyVerifier.VerifyMigrationTargetAsync(target, cancellationToken);
            if (!key.Success ||
                !string.Equals(key.KeyId, targetInfo.KeyId, StringComparison.Ordinal) ||
                !string.Equals(
                    key.CertificateLabel,
                    targetInfo.Label ?? string.Empty,
                    StringComparison.Ordinal))
                return TokenConfigurationResult.Failure(
                    $"The target certificate '{targetInfo.Label}' did not pass live private-key validation.");
        }

        var replacedFingerprints = new HashSet<string>(
            mappingByOld.Keys.Select(id => oldById[id].Fingerprint),
            StringComparer.Ordinal);
        if (mappings.Any(mapping => replacedFingerprints.Contains(mapping.NewCertificateFingerprint)))
            return TokenConfigurationResult.Failure(
                "A certificate that is being replaced cannot be a mapping target. Choose a certificate that remains active.");

        foreach (var fingerprint in reactivate)
        {
            var oldCertificate = registration.Certificates.SingleOrDefault(
                certificate => certificate.Fingerprint == fingerprint);
            if (oldCertificate is null || !oldCertificate.IsRetired)
                return TokenConfigurationResult.Failure(
                    "A reactivation target is not a retired certificate of this registration.");
            if (!observedFingerprints.Contains(fingerprint))
                return TokenConfigurationResult.Failure(
                    "A reactivation target is not present on the token.");
            if (mappingByOld.ContainsKey(oldCertificate.Id))
                return TokenConfigurationResult.Failure(
                    "A certificate cannot be reactivated and mapped at the same time.");
            var target = new SigningTarget(
                registration.Id,
                oldCertificate.Id,
                registration.ModulePath,
                registration.SlotId,
                registration.Serial,
                registration.Manufacturer,
                oldCertificate.Thumbprint,
                oldCertificate.Fingerprint,
                oldCertificate.Label,
                oldCertificate.KeyId,
                registration.TimestampUrl);
            var key = await keyVerifier.VerifyMigrationTargetAsync(target, cancellationToken);
            if (!key.Success ||
                !string.Equals(key.KeyId, oldCertificate.KeyId, StringComparison.Ordinal) ||
                !string.Equals(
                    key.CertificateLabel,
                    oldCertificate.Label,
                    StringComparison.Ordinal))
                return TokenConfigurationResult.Failure(
                    $"The reactivated certificate '{oldCertificate.Label}' did not pass live private-key validation.");
        }

        foreach (var oldCertificate in registration.Certificates.Where(
            certificate => !certificate.IsRetired))
        {
            if (observedFingerprints.Contains(oldCertificate.Fingerprint))
                continue;
            var certificateAssignments = assignmentsByCertificate.GetValueOrDefault(
                oldCertificate.Id) ?? [];
            if (certificateAssignments.Any(assignment => assignment.Enabled) &&
                !mappingByOld.ContainsKey(oldCertificate.Id))
                return TokenConfigurationResult.Failure(
                    $"A missing certificate with enabled permissions requires a mapping: '{oldCertificate.Label}'.");
        }

        var projectedAssignments = assignments
            .Select(assignment => new
            {
                assignment.UserId,
                assignment.ApiClientId,
                Target = mappingByOld.TryGetValue(
                    assignment.TokenCertificateId,
                    out var targetFingerprint)
                    ? TargetIdentity(targetFingerprint, registration)
                    : $"cert:{assignment.TokenCertificateId}"
            })
            .ToArray();
        if (projectedAssignments
            .GroupBy(item => new { item.UserId, item.ApiClientId, item.Target })
            .Any(group => group.Count() > 1))
            return TokenConfigurationResult.Failure(
                "The mapping would create duplicate permissions for the same principal and certificate. Choose a different target.");

        if (!await SnapshotStillMatchesAsync(
                commandDb,
                request.Snapshot,
                registration.Id,
                cancellationToken))
            return TokenConfigurationResult.Failure(
                "The registration or permission set changed during validation. Review again.");

        var added = 0;
        var newByFingerprint = new Dictionary<string, TokenCertificate>(StringComparer.Ordinal);
        foreach (var certificateInfo in inventory.Certificates)
        {
            if (registration.Certificates.Any(certificate =>
                certificate.Fingerprint == certificateInfo.Fingerprint))
                continue;
            TokenCertificate certificate;
            try
            {
                var source = inventory.Sources[certificateInfo.Fingerprint];
                certificate = new TokenCertificate(
                    registration.Id,
                    source.Label,
                    source.Der!,
                    source.KeyId);
            }
            catch (Exception error) when (error is ArgumentException or CryptographicException)
            {
                return TokenConfigurationResult.Failure(
                    "A refreshed certificate is invalid. Migration was not applied.");
            }

            if (certificate.Fingerprint != certificateInfo.Fingerprint ||
                certificate.Thumbprint != certificateInfo.Thumbprint)
                return TokenConfigurationResult.Failure(
                    "Certificate inventory fingerprint validation failed. Migration was not applied.");
            registration.Certificates.Add(certificate);
            commandDb.TokenCertificates.Add(certificate);
            newByFingerprint[certificateInfo.Fingerprint] = certificate;
            added++;
        }

        var retired = 0;
        foreach (var oldCertificate in registration.Certificates
            .Where(certificate => !certificate.IsRetired)
            .ToArray())
        {
            if (!observedFingerprints.Contains(oldCertificate.Fingerprint) ||
                mappingByOld.ContainsKey(oldCertificate.Id))
            {
                oldCertificate.Retire();
                retired++;
            }
        }

        var reactivated = 0;
        var updated = 0;
        foreach (var fingerprint in reactivate)
        {
            var certificate = registration.Certificates.Single(
                candidate => candidate.Fingerprint == fingerprint);
            if (certificate.IsRetired)
            {
                certificate.Reactivate();
                foreach (var assignment in assignments.Where(
                    candidate => candidate.TokenCertificateId == certificate.Id))
                {
                    // Authority returns with the reactivated certificate.
                    // Bump every bound revision so in-flight jobs fail closed.
                    assignment.Configure(
                        assignment.Name,
                        assignment.UserId,
                        assignment.ApiClientId,
                        certificate.Id,
                        assignment.Enabled,
                        assignment.RequiresAdminApproval);
                    updated++;
                }
                reactivated++;
            }
        }

        foreach (var assignment in assignments)
        {
            if (!mappingByOld.TryGetValue(
                assignment.TokenCertificateId,
                out var targetFingerprint))
                continue;
            var target = newByFingerprint.GetValueOrDefault(targetFingerprint) ??
                registration.Certificates.Single(
                    certificate => certificate.Fingerprint == targetFingerprint);
            assignment.Configure(
                assignment.Name,
                assignment.UserId,
                assignment.ApiClientId,
                target.Id,
                assignment.Enabled,
                assignment.RequiresAdminApproval);
            updated++;
        }

        if (added == 0 && retired == 0 && reactivated == 0 && updated == 0)
            return TokenConfigurationResult.Failure(
                "No certificate change was applied.");

        if (await AuthorizeAsync(cancellationToken) != adminId)
            return TokenConfigurationResult.Failure(
                "Administrator authorization changed during certificate migration. No changes were saved.");

        await using var transaction = commandDb.Database.IsRelational()
            ? await commandDb.Database.BeginTransactionAsync(cancellationToken)
            : null;
        try
        {
            await AcquireSourceMigrationLockAsync(
                commandDb, registration.Id, cancellationToken);
            await LockAssignmentsForMigrationAsync(
                commandDb, assignments, registration.Id, cancellationToken);
            // Revalidate after the row locks are held so a revoke that committed
            // while this request waited is still detected.
            if (!await SnapshotStillMatchesAsync(
                    commandDb,
                    request.Snapshot,
                    registration.Id,
                    cancellationToken))
                return TokenConfigurationResult.Failure(
                    "The registration or permission set changed during validation. Review again.");
            await LockActingAdministratorAsync(commandDb, adminId.Value, cancellationToken);
            if (await AuthorizeAsync(cancellationToken) != adminId)
                return TokenConfigurationResult.Failure(
                    "Administrator authorization changed during certificate migration. No changes were saved.");

            await commandDb.SaveChangesAsync(cancellationToken);
            await commandAudit.RecordAuditAsync(new AuditRecord(
                "TokenMigration",
                "TokenCertificatesMigrated",
                AuditOutcomes.Success,
                AuditActorTypes.AdminUser,
                ActorUserId: adminId.Value,
                Metadata: new Dictionary<string, object?>
                {
                    ["registeredTokenId"] = registration.Id,
                    ["added"] = added,
                    ["retired"] = retired,
                    ["reactivated"] = reactivated,
                    ["updated"] = updated,
                    ["mappings"] = mappingByOld.ToDictionary(
                        pair => oldById[pair.Key].Fingerprint,
                        pair => pair.Value)
                }), cancellationToken);
            if (transaction is not null)
                await transaction.CommitAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            if (transaction is not null)
                await transaction.RollbackAsync(CancellationToken.None);
            return TokenConfigurationResult.Failure(
                "The certificate migration conflicted with another operation. Migration was not applied.");
        }
        catch
        {
            if (transaction is not null)
                await transaction.RollbackAsync(CancellationToken.None);
            throw;
        }

        return new TokenConfigurationResult(
            true,
            Warning: $"Certificate migration completed: {added} added, {retired} retired, {reactivated} reactivated, {updated} permissions updated.");
    }

    public async Task<TokenConfigurationResult> CommitNewTokenAsync(
        TokenNewTokenCommitRequest request,
        CancellationToken cancellationToken = default)
    {
        await MigrationGate.WaitAsync(cancellationToken);
        try
        {
            return await CommitNewTokenCoreAsync(request, cancellationToken);
        }
        finally
        {
            MigrationGate.Release();
        }
    }

    private async Task<TokenConfigurationResult> CommitNewTokenCoreAsync(
        TokenNewTokenCommitRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var adminId = await AuthorizeAsync(cancellationToken);
        if (adminId is null)
            return TokenConfigurationResult.Failure(
                "A fresh MFA-authenticated administrator session is required.");
        if (string.IsNullOrWhiteSpace(request.Target.Serial) ||
            string.IsNullOrWhiteSpace(request.Target.Manufacturer) ||
            string.IsNullOrWhiteSpace(request.Target.SourceLib))
            return TokenConfigurationResult.Failure(
                "The target token identity is incomplete. Scan again.");
        if (!TimestampAuthorityUrl.TryNormalize(
                request.Settings.TimestampUrl,
                out var timestampUrl,
                out _))
            return TokenConfigurationResult.Failure(
                "The timestamp authority URL is invalid.");

        await using var scope = scopeFactory.CreateAsyncScope();
        var commandDb = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var commandAudit = scope.ServiceProvider.GetRequiredService<IAuditService>();
        var source = await commandDb.RegisteredTokens
            .Include(token => token.Certificates)
            .SingleOrDefaultAsync(
                token => token.Enabled && token.Id == request.SourceRegistrationId,
                cancellationToken);
        if (source is null)
            return TokenConfigurationResult.Failure(
                "The current token registration is stale. Reload and retry.");
        if (SamePhysicalToken(source, request.Target))
            return TokenConfigurationResult.Failure(
                "The selected target is the current registered token. Use the current-token certificate path.");

        var assignments = await commandDb.SigningAssignments
            .Where(assignment =>
                assignment.TokenCertificate.RegisteredTokenId == source.Id)
            .ToListAsync(cancellationToken);
        if (!SnapshotMatches(request.Snapshot, source, assignments))
            return TokenConfigurationResult.Failure(
                "The registration, certificate inventory, or permission set changed since preview. Review again.");

        var inventory = await workerInventory.GetEnrollmentInventoryWithPinAsync(
            new TokenSlotInfo(
                request.Target.SlotId,
                request.Target.Label ?? string.Empty,
                request.Target.Serial,
                request.Target.Manufacturer,
                request.Target.SourceLib,
                TokenSlotStatus.PinRequired),
            request.EncryptedPin,
            cancellationToken);
        if (!inventory.Succeeded || inventory.Token is null)
            return TokenConfigurationResult.Failure(
                inventory.Error ?? "The authenticated target token inventory failed.");
        var observed = inventory.Token;
        if (!TargetMatches(request.Target, observed))
            return TokenConfigurationResult.Failure(
                "The worker returned a different physical token identity. Migration was not applied.");
        var parsed = ParseInventory(observed);
        if (!parsed.Succeeded)
            return TokenConfigurationResult.Failure(parsed.Error!);
        var targetFingerprints = parsed.Certificates
            .Select(certificate => certificate.Fingerprint)
            .ToHashSet(StringComparer.Ordinal);
        if (!targetFingerprints.SetEquals(request.Snapshot.TargetCertificateFingerprints))
            return TokenConfigurationResult.Failure(
                "The token certificate inventory changed since preview. Review again.");

        var oldById = source.Certificates.ToDictionary(certificate => certificate.Id);
        var assignmentsByCertificate = assignments
            .GroupBy(assignment => assignment.TokenCertificateId)
            .ToDictionary(group => group.Key, group => group.ToArray());
        var mappingByOld = new Dictionary<Guid, string>();
        foreach (var mapping in request.Mappings ?? [])
        {
            if (!oldById.TryGetValue(mapping.OldCertificateId, out var oldCertificate))
                return TokenConfigurationResult.Failure(
                    "A mapping references a certificate outside the source registration.");
            if (string.IsNullOrWhiteSpace(mapping.NewCertificateFingerprint))
                return TokenConfigurationResult.Failure(
                    "A mapping is missing its target certificate.");
            if (!mappingByOld.TryAdd(oldCertificate.Id, mapping.NewCertificateFingerprint))
                return TokenConfigurationResult.Failure(
                    $"Duplicate mapping for certificate '{oldCertificate.Label}'.");
            if (!targetFingerprints.Contains(mapping.NewCertificateFingerprint))
                return TokenConfigurationResult.Failure(
                    $"The target certificate for '{oldCertificate.Label}' is not present on the token.");
            if (!assignmentsByCertificate.TryGetValue(oldCertificate.Id, out var oldAssignments) ||
                oldAssignments.Length == 0)
                return TokenConfigurationResult.Failure(
                    $"Certificate '{oldCertificate.Label}' has no permissions to migrate.");
            var targetInfo = parsed.Sources[mapping.NewCertificateFingerprint];
            if (string.IsNullOrWhiteSpace(targetInfo.KeyId))
                return TokenConfigurationResult.Failure(
                    $"The target certificate for '{oldCertificate.Label}' has no private key identity.");
            var eligibility = CodeSigningCertificatePolicy.Validate(
                targetInfo.Der!,
                DateTimeOffset.UtcNow);
            if (eligibility is not null)
                return TokenConfigurationResult.Failure(
                    $"The target certificate for '{oldCertificate.Label}' is not eligible: {eligibility}");
            var target = new SigningTarget(
                Guid.NewGuid(),
                Guid.NewGuid(),
                observed.SourceLib ?? request.Target.SourceLib,
                observed.SlotId,
                observed.Serial!,
                observed.Manufacturer!,
                targetInfo.Thumbprint!,
                mapping.NewCertificateFingerprint,
                targetInfo.Label ?? string.Empty,
                targetInfo.KeyId!,
                timestampUrl);
            var key = await transientKeyVerifier.VerifyWithPinAsync(
                target,
                request.EncryptedPin,
                cancellationToken);
            if (!key.Success ||
                !string.Equals(key.KeyId, targetInfo.KeyId, StringComparison.Ordinal) ||
                !string.Equals(
                    key.CertificateLabel,
                    targetInfo.Label ?? string.Empty,
                    StringComparison.Ordinal))
                return TokenConfigurationResult.Failure(
                    $"The target certificate '{targetInfo.Label}' did not pass live private-key validation.");
        }

        foreach (var oldCertificate in source.Certificates)
        {
            if (oldCertificate.IsRetired)
                continue;
            var certificateAssignments = assignmentsByCertificate.GetValueOrDefault(
                oldCertificate.Id) ?? [];
            if (certificateAssignments.Any(assignment => assignment.Enabled) &&
                !mappingByOld.ContainsKey(oldCertificate.Id))
                return TokenConfigurationResult.Failure(
                    $"A certificate with enabled permissions requires a mapping: '{oldCertificate.Label}'.");
        }

        var projectedAssignments = assignments
            .Where(assignment => mappingByOld.ContainsKey(assignment.TokenCertificateId))
            .Select(assignment => new
            {
                assignment.UserId,
                assignment.ApiClientId,
                TargetFingerprint = mappingByOld[assignment.TokenCertificateId]
            })
            .ToArray();
        if (projectedAssignments
            .GroupBy(item => new
            {
                item.UserId,
                item.ApiClientId,
                item.TargetFingerprint
            })
            .Any(group => group.Count() > 1))
            return TokenConfigurationResult.Failure(
                "The mapping would create duplicate permissions for the same principal and certificate. Choose a different target.");

        RegisteredToken newToken;
        try
        {
            newToken = new RegisteredToken(
                observed.SlotId,
                observed.SourceLib ?? request.Target.SourceLib,
                observed.Label ?? request.Target.Label ?? string.Empty,
                observed.Serial!,
                observed.Manufacturer!);
        }
        catch (ArgumentException)
        {
            return TokenConfigurationResult.Failure(
                "The target token identity is invalid. Migration was not applied.");
        }
        newToken.SetOperationalSettings(
            timestampUrl,
            request.Settings.PinPersist,
            request.Settings.PinSingleUse);
        var newByFingerprint = new Dictionary<string, TokenCertificate>(
            StringComparer.Ordinal);
        foreach (var certificateInfo in parsed.Certificates)
        {
            var sourceInfo = parsed.Sources[certificateInfo.Fingerprint];
            TokenCertificate certificate;
            try
            {
                certificate = new TokenCertificate(
                    newToken.Id,
                    sourceInfo.Label,
                    sourceInfo.Der!,
                    sourceInfo.KeyId);
            }
            catch (Exception error) when (error is ArgumentException or CryptographicException)
            {
                return TokenConfigurationResult.Failure(
                    "A target certificate is invalid. Migration was not applied.");
            }

            if (certificate.Fingerprint != certificateInfo.Fingerprint ||
                certificate.Thumbprint != certificateInfo.Thumbprint)
                return TokenConfigurationResult.Failure(
                    "Certificate inventory fingerprint validation failed. Migration was not applied.");
            newToken.Certificates.Add(certificate);
            newByFingerprint[certificateInfo.Fingerprint] = certificate;
        }

        if (!await SnapshotStillMatchesAsync(
                commandDb,
                request.Snapshot,
                source.Id,
                cancellationToken))
            return TokenConfigurationResult.Failure(
                "The registration or permission set changed during validation. Review again.");

        var migrationId = Guid.NewGuid();
        var prepared = await pinSecretService.PrepareEncryptedBlobAsync(
            request.EncryptedPin with { RegisteredTokenId = newToken.Id },
            migrationId,
            cancellationToken);
        if (!prepared.Success)
            return TokenConfigurationResult.Failure(
                prepared.Message ?? "The new token PIN could not be staged.");

        var added = parsed.Certificates.Count;
        var updated = 0;
        var activePinInvalidated = false;
        try
        {
            await using var transaction = commandDb.Database.IsRelational()
                ? await commandDb.Database.BeginTransactionAsync(cancellationToken)
                : null;
            try
            {
                await AcquireSourceMigrationLockAsync(
                    commandDb, source.Id, cancellationToken);
                // Exclusive assignment locks make a publishing worker wait
                // until the certificate/token retirements commit.
                await LockAssignmentsForMigrationAsync(
                    commandDb, assignments, source.Id, cancellationToken);
                // Revalidate after the row locks are held so a revoke that
                // committed while this request waited is still detected.
                if (!await SnapshotStillMatchesAsync(
                        commandDb,
                        request.Snapshot,
                        source.Id,
                        cancellationToken))
                {
                    await DiscardPreparedPinAsync(migrationId);
                    return TokenConfigurationResult.Failure(
                        "The registration or permission set changed during validation. Review again.");
                }
                await LockActingAdministratorAsync(commandDb, adminId.Value, cancellationToken);
                if (await AuthorizeAsync(cancellationToken) != adminId)
                {
                    await DiscardPreparedPinAsync(migrationId);
                    return TokenConfigurationResult.Failure(
                        "Administrator authorization changed during token migration. No changes were saved.");
                }

                // Clear the old active PIN before the database points at the
                // new token. If activation never runs, signing fails closed
                // instead of trying the previous token's PIN.
                var cleared = await pinSecretService.InvalidateActiveBlobAsync(cancellationToken);
                if (!cleared.Success)
                {
                    await DiscardPreparedPinAsync(migrationId);
                    return TokenConfigurationResult.Failure(
                        cleared.Message ??
                        "The stored PIN could not be cleared safely. Migration was not applied.");
                }
                activePinInvalidated = true;

                source.Retire();
                foreach (var certificate in source.Certificates)
                    certificate.Retire();
                await commandDb.SaveChangesAsync(cancellationToken);

                commandDb.RegisteredTokens.Add(newToken);
                foreach (var certificate in newByFingerprint.Values)
                    commandDb.TokenCertificates.Add(certificate);
                foreach (var assignment in assignments)
                {
                    if (!mappingByOld.TryGetValue(
                        assignment.TokenCertificateId,
                        out var targetFingerprint))
                        continue;
                    var target = newByFingerprint[targetFingerprint];
                    assignment.Configure(
                        assignment.Name,
                        assignment.UserId,
                        assignment.ApiClientId,
                        target.Id,
                        assignment.Enabled,
                        assignment.RequiresAdminApproval);
                    updated++;
                }

                await commandDb.SaveChangesAsync(cancellationToken);
                await commandAudit.RecordAuditAsync(new AuditRecord(
                    "TokenMigration",
                    "TokenMigrated",
                    AuditOutcomes.Success,
                    AuditActorTypes.AdminUser,
                    ActorUserId: adminId.Value,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["oldRegistrationId"] = source.Id,
                        ["newRegistrationId"] = newToken.Id,
                        ["oldSerial"] = source.Serial,
                        ["newSerial"] = newToken.Serial,
                        ["added"] = added,
                        ["updated"] = updated,
                        ["mappings"] = mappingByOld.ToDictionary(
                            pair => oldById[pair.Key].Fingerprint,
                            pair => pair.Value)
                    }), cancellationToken);
                if (transaction is not null)
                    await transaction.CommitAsync(cancellationToken);
            }
            catch (DbUpdateException)
            {
                if (transaction is not null)
                    await transaction.RollbackAsync(CancellationToken.None);
                await DiscardPreparedPinAsync(migrationId);
                return TokenConfigurationResult.Failure(
                    activePinInvalidated
                        ? "The token migration conflicted with another operation. The stored PIN was cleared; re-enter it before signing."
                        : "The token migration conflicted with another operation. Migration was not applied.");
            }
            catch
            {
                if (transaction is not null)
                    await transaction.RollbackAsync(CancellationToken.None);
                await DiscardPreparedPinAsync(migrationId);
                throw;
            }
        }
        catch (Exception error) when (error is ArgumentException or CryptographicException)
        {
            await DiscardPreparedPinAsync(migrationId);
            return TokenConfigurationResult.Failure(
                activePinInvalidated
                    ? "The token migration could not be completed. The stored PIN was cleared; re-enter it before signing."
                    : "The token migration could not be completed. Migration was not applied.");
        }

        var activation = await pinSecretService.ActivatePreparedBlobAsync(
            migrationId,
            cancellationToken);
        var warning = $"Token replaced: {added} certificate(s) added, {updated} permission(s) updated.";
        if (!activation.Success)
        {
            await DiscardPreparedPinAsync(migrationId);
            warning += " PIN activation failed; the new token is active but signing is blocked until the PIN is re-entered.";
        }
        return new TokenConfigurationResult(true, Warning: warning);
    }

    private async Task DiscardPreparedPinAsync(Guid migrationId)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await pinSecretService.DiscardPreparedBlobAsync(migrationId, timeout.Token);
        }
        catch
        {
            // The staged blob is encrypted and inert; it cannot be activated by
            // another request because activation is bound to this migration id.
        }
    }

    private async Task<InventoryReadResult> ReadInventoryAsync(
        RegisteredToken registration,
        CancellationToken cancellationToken)
    {
        var requested = new TokenSlotInfo(
            registration.SlotId,
            registration.Label,
            registration.Serial,
            registration.Manufacturer,
            registration.ModulePath,
            TokenSlotStatus.Operable);
        var inventory = await workerInventory.GetEnrollmentInventoryAsync(
            requested,
            cancellationToken);
        if (!inventory.Succeeded || inventory.Token is null)
            return InventoryReadResult.Failure(
                inventory.Error ?? "The authenticated token inventory failed.");
        var observed = inventory.Token;
        if (!IdentityMatches(registration, observed))
            return InventoryReadResult.Failure(
                "The worker returned a different physical token identity. Migration was not applied.");
        return ParseInventory(observed);
    }

    private static InventoryReadResult ParseInventory(TokenSlotInfo observed)
    {
        if (observed.Certificates is not { Count: > 0 })
            return InventoryReadResult.Failure(
                "The token has no readable certificate inventory.");

        var now = DateTimeOffset.UtcNow;
        var certificates = new List<TokenMigrationNewCertificate>(
            observed.Certificates.Count);
        var sources = new Dictionary<string, TokenCertificateInfo>(
            StringComparer.Ordinal);
        foreach (var item in observed.Certificates)
        {
            if (item.Error is not null || item.Der is not { Length: > 0 })
                return InventoryReadResult.Failure(
                    "A certificate is missing its public DER data. Migration was not applied.");

            var thumbprint = Convert.ToHexString(SHA1.HashData(item.Der));
            var fingerprint = Convert.ToHexString(SHA256.HashData(item.Der));
            if (!string.Equals(
                    thumbprint,
                    item.Thumbprint,
                    StringComparison.OrdinalIgnoreCase))
                return InventoryReadResult.Failure(
                    "Certificate inventory fingerprint validation failed. Migration was not applied.");
            if (sources.ContainsKey(fingerprint))
                return InventoryReadResult.Failure(
                    "The token exposes ambiguous duplicate certificate objects. Migration was not applied.");

            var eligibility = string.IsNullOrWhiteSpace(item.KeyId)
                ? "No private key identity is present."
                : CodeSigningCertificatePolicy.Validate(item.Der, now);
            certificates.Add(new TokenMigrationNewCertificate(
                item.Label ?? string.Empty,
                thumbprint,
                fingerprint,
                item.KeyId ?? string.Empty,
                eligibility is null,
                eligibility));
            sources[fingerprint] = item;
        }

        return new InventoryReadResult(
            true,
            null,
            observed,
            certificates,
            sources);
    }

    private static TokenMigrationOldCertificate[] BuildOldCertificates(
        RegisteredToken registration,
        IReadOnlyDictionary<Guid, TokenMigrationAssignmentSummary> summaries,
        IEnumerable<string>? reactivatableFingerprints = null) =>
        registration.Certificates
            .Where(certificate => !certificate.IsRetired ||
                summaries.ContainsKey(certificate.Id) ||
                reactivatableFingerprints?.Contains(certificate.Fingerprint, StringComparer.Ordinal) == true)
            .OrderBy(certificate => certificate.Label, StringComparer.Ordinal)
            .Select(certificate => new TokenMigrationOldCertificate(
                certificate.Id,
                certificate.Label,
                certificate.Thumbprint,
                certificate.Fingerprint,
                certificate.KeyId,
                certificate.IsRetired,
                summaries.GetValueOrDefault(certificate.Id) ?? EmptySummary))
            .ToArray();

    private static bool SamePhysicalToken(
        RegisteredToken registration,
        TokenMigrationTarget target) =>
        string.Equals(registration.Serial, target.Serial, StringComparison.Ordinal) &&
        string.Equals(
            registration.ModulePath,
            target.SourceLib,
            StringComparison.Ordinal) &&
        string.Equals(
            registration.Manufacturer,
            target.Manufacturer,
            StringComparison.OrdinalIgnoreCase);

    private static bool TargetMatches(
        TokenMigrationTarget target,
        TokenSlotInfo observed) =>
        string.Equals(observed.Serial, target.Serial, StringComparison.Ordinal) &&
        string.Equals(
            observed.Manufacturer,
            target.Manufacturer,
            StringComparison.OrdinalIgnoreCase) &&
        string.Equals(
            observed.SourceLib,
            target.SourceLib,
            StringComparison.Ordinal);

    private static Task AcquireSourceMigrationLockAsync(
        SealForgeDbContext db,
        Guid sourceRegistrationId,
        CancellationToken cancellationToken) =>
        TokenMigrationLock.AcquireAsync(db, sourceRegistrationId, cancellationToken);

    private static async Task LockAssignmentsForMigrationAsync(
        SealForgeDbContext db,
        IEnumerable<SigningAssignment> assignments,
        Guid registrationId,
        CancellationToken cancellationToken)
    {
        if (!db.Database.IsRelational())
            return;
        foreach (var assignment in assignments.OrderBy(item => item.Id))
        {
            await SigningAuthorizationLock.AcquireForUpdateAsync(
                db,
                assignment.Id,
                assignment.TokenCertificateId,
                registrationId,
                cancellationToken);
        }
    }

    private static Task LockActingAdministratorAsync(
        SealForgeDbContext db,
        Guid adminId,
        CancellationToken cancellationToken)
    {
        if (!db.Database.IsRelational())
            return Task.CompletedTask;
        return db.Database.ExecuteSqlInterpolatedAsync(
            $@"SELECT 1 FROM public.users WHERE ""Id"" = {adminId} FOR SHARE",
            cancellationToken);
    }

    private static async Task<bool> SnapshotStillMatchesAsync(
        SealForgeDbContext commandDb,
        TokenMigrationSnapshot snapshot,
        Guid registrationId,
        CancellationToken cancellationToken)
    {
        if (!await commandDb.RegisteredTokens.AsNoTracking()
                .AnyAsync(token => token.Id == registrationId && token.Enabled, cancellationToken))
            return false;

        var certificates = await commandDb.TokenCertificates.AsNoTracking()
            .Where(certificate => certificate.RegisteredTokenId == registrationId)
            .Select(certificate => new { certificate.Fingerprint, certificate.RetiredAt })
            .ToListAsync(cancellationToken);
        if (!certificates.Select(certificate => certificate.Fingerprint)
                .ToHashSet(StringComparer.Ordinal).SetEquals(
                    snapshot.SourceCertificateFingerprints ?? []))
            return false;
        if (!certificates.Where(certificate => certificate.RetiredAt != null)
                .Select(certificate => certificate.Fingerprint)
                .ToHashSet(StringComparer.Ordinal).SetEquals(
                    snapshot.RetiredCertificateFingerprints ?? []))
            return false;

        var assignments = await commandDb.SigningAssignments.AsNoTracking()
            .Where(assignment =>
                assignment.TokenCertificate.RegisteredTokenId == registrationId)
            .Select(assignment => new TokenMigrationAssignmentRevision(
                assignment.Id,
                assignment.Revision))
            .ToListAsync(cancellationToken);
        var current = assignments
            .OrderBy(item => item.AssignmentId)
            .ThenBy(item => item.Revision)
            .ToArray();
        var expected = (snapshot.Assignments ?? [])
            .OrderBy(item => item.AssignmentId)
            .ThenBy(item => item.Revision)
            .ToArray();
        return current.SequenceEqual(expected);
    }

    private static bool SnapshotMatches(
        TokenMigrationSnapshot snapshot,
        RegisteredToken registration,
        IReadOnlyList<SigningAssignment> assignments)
    {
        if (snapshot is null ||
            snapshot.SourceRegistrationId != registration.Id)
            return false;

        var currentCertificates = registration.Certificates
            .Select(certificate => certificate.Fingerprint)
            .ToHashSet(StringComparer.Ordinal);
        var expectedCertificates = (snapshot.SourceCertificateFingerprints ?? [])
            .ToHashSet(StringComparer.Ordinal);
        if (!currentCertificates.SetEquals(expectedCertificates))
            return false;

        var currentRetired = registration.Certificates
            .Where(certificate => certificate.IsRetired)
            .Select(certificate => certificate.Fingerprint)
            .ToHashSet(StringComparer.Ordinal);
        var expectedRetired = (snapshot.RetiredCertificateFingerprints ?? [])
            .ToHashSet(StringComparer.Ordinal);
        if (!currentRetired.SetEquals(expectedRetired))
            return false;

        var currentAssignments = assignments
            .Select(assignment => new TokenMigrationAssignmentRevision(
                assignment.Id,
                assignment.Revision))
            .OrderBy(item => item.AssignmentId)
            .ThenBy(item => item.Revision)
            .ToArray();
        var expectedAssignments = (snapshot.Assignments ?? [])
            .OrderBy(item => item.AssignmentId)
            .ThenBy(item => item.Revision)
            .ToArray();
        return currentAssignments.SequenceEqual(expectedAssignments);
    }

    private static string TargetIdentity(
        string fingerprint,
        RegisteredToken registration)
    {
        var existing = registration.Certificates.SingleOrDefault(
            certificate => certificate.Fingerprint == fingerprint);
        return existing is null
            ? $"new:{fingerprint}"
            : $"cert:{existing.Id}";
    }

    private async Task<List<AssignmentRow>> LoadAssignmentsAsync(
        Guid registrationId,
        CancellationToken cancellationToken)
    {
        var rows = await db.SigningAssignments.AsNoTracking()
            .Where(assignment => assignment.TokenCertificate.RegisteredTokenId == registrationId)
            .Select(assignment => new AssignmentRow(
                assignment.Id,
                assignment.Revision,
                assignment.Enabled,
                assignment.TokenCertificateId,
                assignment.UserId,
                assignment.ApiClientId))
            .ToListAsync(cancellationToken);

        var userIds = rows
            .Where(row => row.UserId.HasValue)
            .Select(row => row.UserId!.Value)
            .Distinct()
            .ToArray();
        var clientIds = rows
            .Where(row => row.ApiClientId.HasValue)
            .Select(row => row.ApiClientId!.Value)
            .Distinct()
            .ToArray();
        var users = userIds.Length == 0
            ? new Dictionary<Guid, string>()
            : await db.Users.AsNoTracking()
                .Where(user => userIds.Contains(user.Id))
                .ToDictionaryAsync(user => user.Id, user => user.DisplayName, cancellationToken);
        var clients = clientIds.Length == 0
            ? new Dictionary<Guid, string>()
            : await db.ApiClients.AsNoTracking()
                .Where(client => clientIds.Contains(client.Id))
                .ToDictionaryAsync(client => client.Id, client => client.Name, cancellationToken);

        return rows.Select(row => row with
        {
            PrincipalName = row.UserId is { } userId
                ? users.GetValueOrDefault(userId) ?? $"user {userId}"
                : clients.GetValueOrDefault(row.ApiClientId!.Value) ?? $"client {row.ApiClientId}"
        }).ToList();
    }

    private static Dictionary<Guid, TokenMigrationAssignmentSummary> BuildSummaries(
        IReadOnlyList<AssignmentRow> assignments) =>
        assignments
            .GroupBy(assignment => assignment.CertificateId)
            .ToDictionary(
                group => group.Key,
                group =>
                {
                    var enabled = group.Where(assignment => assignment.Enabled).ToArray();
                    var disabled = group.Where(assignment => !assignment.Enabled).ToArray();
                    return new TokenMigrationAssignmentSummary(
                        enabled.Length,
                        disabled.Length,
                        enabled.Select(assignment => assignment.PrincipalName)
                            .Distinct(StringComparer.Ordinal)
                            .OrderBy(name => name, StringComparer.Ordinal)
                            .ToArray(),
                        disabled.Select(assignment => assignment.PrincipalName)
                            .Distinct(StringComparer.Ordinal)
                            .OrderBy(name => name, StringComparer.Ordinal)
                            .ToArray());
                });

    private async Task<Guid?> AuthorizeAsync(CancellationToken cancellationToken)
    {
        var guard = await sessionGuard.AuthorizeAsync(
            "TokenMigration",
            requireAdmin: true,
            requireMfaFresh: true,
            cancellationToken);
        if (!guard.IsAuthorized)
            return null;
        var authorization = await authorizationService.GetCurrentAsync();
        if (!authorization.IsAdmin ||
            !authorization.IsMfaAuthenticated ||
            !authorization.IsMfaFresh ||
            !Guid.TryParse(authorization.AdminUserId, out var adminId))
            return null;

        return await db.Users.AsNoTracking()
            .AnyAsync(user => user.Id == adminId && user.Enabled && user.IsAdmin, cancellationToken)
            ? adminId
            : null;
    }

    private static bool IdentityMatches(RegisteredToken registration, TokenSlotInfo observed) =>
        string.Equals(observed.SourceLib, registration.ModulePath, StringComparison.Ordinal) &&
        string.Equals(observed.Serial, registration.Serial, StringComparison.Ordinal) &&
        string.Equals(observed.Manufacturer, registration.Manufacturer, StringComparison.OrdinalIgnoreCase);

    private sealed record AssignmentRow(
        Guid Id,
        Guid Revision,
        bool Enabled,
        Guid CertificateId,
        Guid? UserId,
        Guid? ApiClientId,
        string PrincipalName = "");

    private sealed record InventoryReadResult(
        bool Succeeded,
        string? Error,
        TokenSlotInfo? Token,
        IReadOnlyList<TokenMigrationNewCertificate> Certificates,
        IReadOnlyDictionary<string, TokenCertificateInfo> Sources)
    {
        public static InventoryReadResult Failure(string error) =>
            new(
                false,
                error,
                null,
                Array.Empty<TokenMigrationNewCertificate>(),
                new Dictionary<string, TokenCertificateInfo>(StringComparer.Ordinal));
    }
}
