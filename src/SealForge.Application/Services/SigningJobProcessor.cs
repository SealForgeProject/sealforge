using System.IO;
using System.Security.Cryptography;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Application.Dtos;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Domain.Security;

namespace SealForge.Application.Services;

/// <summary>
/// Orchestrates the signing job processing pipeline:
/// scanner -> key access guard -> sign -> timestamp -> verify -> storage retention.
/// The worker resolves a processing file path from the neutral InputArtifactReference
/// via the storage abstraction, keeping the domain storage-neutral.
/// </summary>
public class SigningJobProcessor
{
    private const string AuditCategory = "SigningLifecycle";
    private const string TokenAuditCategory = "TokenState";

    private readonly IArtifactScanner _scanner;
    private readonly IKeyAccessProvider _keyAccessProvider;
    private readonly ISigningTool _signingTool;
    private readonly IVerificationTool _verificationTool;
    private readonly IArtifactStorage _storage;
    private readonly ISigningPermissionAuthorizationService _permissions;
    private readonly IAuditService _auditService;
    private readonly ISecretFileLeaseProvider? _secretFileLeaseProvider;
    private readonly NupkgInnerSigningPreflight _nupkgPreflight;
    private readonly NupkgInnerSigningLimits _nupkgLimits;
    private readonly string _nupkgWorkspaceRoot;
    private readonly Func<string, long> _availableFreeSpace;
    private readonly IRuntimeConfigurationService? _runtimeConfiguration;
    private readonly IJobProgressSink? _progressSink;
    private readonly IVstoSigningTool? _vstoSigningTool;
    private readonly IVstoVerificationTool? _vstoVerificationTool;

    /// <summary>Audit stage label for the package-internal signing step.</summary>
    private const string NupkgInnerStage = "NupkgInnerSign";

    /// <summary>Upper bound for the whole inner stage of one job.</summary>
    private static readonly TimeSpan NupkgInnerBudgetCap = TimeSpan.FromMinutes(4);

    /// <summary>Lease time kept free so failure recording and cleanup can finish.</summary>
    private static readonly TimeSpan NupkgLeaseReserve = TimeSpan.FromSeconds(20);

    /// <summary>
    /// Creates a processor with the given key selector and a no-op audit writer.
    /// Use the audit-enabled overload in production DI.
    /// </summary>
    public SigningJobProcessor(
        IArtifactScanner scanner,
        IKeyAccessProvider keyAccessProvider,
        ISigningTool signingTool,
        IVerificationTool verificationTool,
        IArtifactStorage storage,
        ISigningPermissionAuthorizationService permissions)
        : this(
            scanner,
            keyAccessProvider,
            signingTool,
            verificationTool,
            storage,
            permissions,
            NullAuditService.Instance,
            null)
    {
    }

    /// <summary>
    /// Creates a processor with the given key selector.
    /// </summary>
    public SigningJobProcessor(
        IArtifactScanner scanner,
        IKeyAccessProvider keyAccessProvider,
        ISigningTool signingTool,
        IVerificationTool verificationTool,
        IArtifactStorage storage,
        ISigningPermissionAuthorizationService permissions,
        IAuditService auditService,
        ISecretFileLeaseProvider? secretFileLeaseProvider = null,
        NupkgInnerSigningPreflight? nupkgPreflight = null,
        NupkgInnerSigningLimits? nupkgLimits = null,
        string? nupkgWorkspaceRoot = null,
        Func<string, long>? availableFreeSpace = null,
        IRuntimeConfigurationService? runtimeConfiguration = null,
        IJobProgressSink? progressSink = null,
        IVstoSigningTool? vstoSigningTool = null,
        IVstoVerificationTool? vstoVerificationTool = null)
    {
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _keyAccessProvider = keyAccessProvider ?? throw new ArgumentNullException(nameof(keyAccessProvider));
        _signingTool = signingTool ?? throw new ArgumentNullException(nameof(signingTool));
        _verificationTool = verificationTool ?? throw new ArgumentNullException(nameof(verificationTool));
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _permissions = permissions ?? throw new ArgumentNullException(nameof(permissions));
        _auditService = auditService ?? throw new ArgumentNullException(nameof(auditService));
        _secretFileLeaseProvider = secretFileLeaseProvider;
        _nupkgPreflight = nupkgPreflight ?? new NupkgInnerSigningPreflight();
        _nupkgLimits = nupkgLimits ?? NupkgInnerSigningLimits.Default;
        _nupkgWorkspaceRoot = string.IsNullOrWhiteSpace(nupkgWorkspaceRoot)
            ? Path.Combine(Path.GetTempPath(), "sealforge-nupkg")
            : nupkgWorkspaceRoot;
        _availableFreeSpace = availableFreeSpace ?? DefaultAvailableFreeSpace;
        _runtimeConfiguration = runtimeConfiguration;
        _progressSink = progressSink;
        _vstoSigningTool = vstoSigningTool;
        _vstoVerificationTool = vstoVerificationTool;
    }

    /// <summary>
    /// Process a signing job through the full pipeline. Returns the final status.
    /// The processing file path is obtained from the input artifact reference.
    /// </summary>
    public async Task<SigningJobStatus> ProcessAsync(
        SigningJob job,
        KeyAccessState keyAccessState,
        CancellationToken cancellationToken)
    {
        await RecordSigningAuditAsync(
            job,
            AuditEventTypes.SigningAttempt,
            AuditOutcomes.Started,
            "ProcessingStarted",
            cancellationToken: cancellationToken);

        var permission = await ReadPermissionAsync(job, cancellationToken);
        if (!permission.IsAuthorized)
            return await DenyPermissionAsync(job, cancellationToken);
        var target = permission.Target!;

        // PIN provisioning is an administrator action. Never enter or retry
        // PIN handling inside the signing operation; hold the job instead.
        if (_secretFileLeaseProvider is not null)
        {
            var pinStatus = await ReadPinStatusAsync(cancellationToken);
            if (!pinStatus.Available)
            {
                var reason = pinStatus.IsZeroized
                    ? "PIN zeroized — administrator PIN re-entry is required."
                    : pinStatus.Exists && pinStatus.HasContent
                        ? "PIN required — administrator PIN re-entry is required."
                        : "PIN required — an administrator must configure the PIN.";
                job.AwaitPin(reason);
                await RecordSigningAuditAsync(
                    job,
                    AuditEventTypes.JobAwaitingPin,
                    AuditOutcomes.Blocked,
                    "PinPreflight",
                    reason,
                    cancellationToken);
                return job.Status;
            }
        }

        // A soft-lock is persistent and fail-closed. Do not touch the artifact
        // or open another token session until an MFA-authenticated admin has
        // explicitly re-enabled the key access state.
        if (!keyAccessState.CanSign)
        {
            job.BlockByTokenState();
            await RecordTokenAuditAsync(
                job,
                keyAccessState,
                AuditEventTypes.JobBlockedByTokenState,
                AuditOutcomes.Blocked,
                "ExistingSoftLock",
                keyAccessState.SanitizedSummary,
                cancellationToken);
            return job.Status;
        }

        // Resolve the processing file path from the neutral input artifact reference
        string processingPath;
        try
        {
            processingPath = await _storage.CreateProcessingCopyAsync(
                job.InputArtifactReference ?? job.FileName,
                job.Id.ToString("N"),
                cancellationToken);
        }
        catch (Exception ex)
        {
            var message = $"Unable to resolve input artifact for processing: {ex.Message}";
            job.RecordSignFailure(message);
            await RecordSigningAuditAsync(
                job,
                AuditEventTypes.SigningFailed,
                AuditOutcomes.Failure,
                "PrepareForProcessing",
                message,
                cancellationToken);
            return job.Status;
        }

        NupkgInnerPackageWorkspace? innerWorkspace = null;
        var processingCopyPath = processingPath;
        try
        {
            // 1. Scan the artifact
            var scanResult = await _scanner.ScanAsync(processingPath, cancellationToken);

            // If scanner reports Infected, fail immediately
            if (scanResult.Status == ScannerStatus.Infected)
            {
                var message = $"Artifact scan failed: {scanResult.Message}";
                job.RecordSignFailure(message);
                await RecordSigningAuditAsync(
                    job,
                    AuditEventTypes.SigningFailed,
                    AuditOutcomes.Failure,
                    "ArtifactScan",
                    message,
                    cancellationToken);
                return job.Status;
            }
            // Skipped or Clean are both acceptable — proceed

            // Revocation or expiry during scanning must be observed before private-key access.
            permission = await ReadPermissionAsync(job, cancellationToken);
            if (!permission.IsAuthorized)
                return await DenyPermissionAsync(job, cancellationToken);
            target = permission.Target!;

            // 2. Inner package signing: inspect and sign selected package files
            //    before the outer package is signed. Inspection itself never
            //    touches the token.
            var uploadedArtifactPath = processingPath;
            if (job.ArtifactType == ArtifactType.Nupkg && job.HasNupkgInnerSelection)
            {
                var inner = await SignNupkgInnerAsync(
                    job, processingPath, keyAccessState, cancellationToken, processingCopyPath);
                innerWorkspace = inner.Workspace;
                if (inner.TerminalStatus is { } terminal)
                    return terminal;

                processingPath = inner.OutputPath!;
            }

            // 3. Re-authorize the immutable target immediately before signing.
            // JsignSigningTool performs the single PKCS#11/PIN validation for
            // this private-key use; a failure soft-locks through the shared
            // signing-failure path instead of opening the token twice.
            var outerPermission = await ReadPermissionAsync(job, cancellationToken);
            if (!outerPermission.IsAuthorized || outerPermission.Target is null)
                return await DenyPermissionAsync(job, cancellationToken);
            target = outerPermission.Target;

            SigningResult signResult;
            if (job.ArtifactType == ArtifactType.Vsto)
            {
                var vstoOutcome = await SignAndVerifyVstoAsync(
                    job, processingPath, target, keyAccessState, cancellationToken);
                if (vstoOutcome.TerminalStatus is { } vstoStatus)
                    return vstoStatus;
                signResult = vstoOutcome.SigningResult!;
            }
            else
            {
                // 4. Sign using only the immutable, reauthorized job target.
                await RecordProgressAsync(job, "OuterSigningStarted", null, cancellationToken);
                signResult = await _signingTool.SignAsync(processingPath, job.ArtifactType, target, cancellationToken);
                if (!signResult.Success)
                    return await HandleSignFailureAsync(job, target, keyAccessState, signResult, cancellationToken);
                if (!string.Equals(signResult.CertificateThumbprint, target.CertificateThumbprint, StringComparison.Ordinal) ||
                    signResult.CertificateFingerprint != target.CertificateFingerprint || signResult.KeyId != target.KeyId)
                {
                    job.RecordSignFailure("Signing certificate did not match the authorized target.", errorCode: "SIGNING_TARGET_MISMATCH");
                    await RecordSigningAuditAsync(job, AuditEventTypes.SigningFailed, AuditOutcomes.Denied, "CertificateBinding", cancellationToken: cancellationToken);
                    await CleanupFailedArtifacts(job, cancellationToken);
                    return job.Status;
                }
                job.RecordSignSuccess();
                await RecordSigningAuditAsync(
                    job,
                    AuditEventTypes.SigningSucceeded,
                    AuditOutcomes.Success,
                    "Sign",
                    cancellationToken: cancellationToken);

                // 4. Timestamp (mandatory — no skip flag)
                await RecordProgressAsync(job, "TimestampStarted", null, cancellationToken);
                var timestampResult = await _signingTool.TimestampAsync(processingPath, cancellationToken);
                if (!timestampResult.Success)
                {
                    var message = timestampResult.Message ?? "Timestamping failed";
                    job.RecordTimestampFailure(message);
                    await RecordSigningAuditAsync(
                        job,
                        AuditEventTypes.TimestampFailed,
                        AuditOutcomes.Failure,
                        "Timestamp",
                        message,
                        cancellationToken);
                    await CleanupFailedArtifacts(job, cancellationToken);
                    return job.Status;
                }
                job.RecordTimestampSuccess();
                await RecordSigningAuditAsync(
                    job,
                    AuditEventTypes.TimestampSucceeded,
                    AuditOutcomes.Success,
                    "Timestamp",
                    cancellationToken: cancellationToken);

                // 5. Verify
                await RecordProgressAsync(job, "VerificationStarted", null, cancellationToken);
                var verifyResult = await _verificationTool.VerifyAsync(
                    processingPath,
                    job.ArtifactType,
                    target.CertificateFingerprint,
                    cancellationToken);
                if (!verifyResult.IsSigned)
                {
                    var message = verifyResult.Message ?? "Verification failed";
                    job.RecordVerifyFailure(message, verifyResult.Detail, verifyResult.ErrorCode?.ToString());
                    await RecordSigningAuditAsync(
                        job,
                        AuditEventTypes.VerificationFailed,
                        AuditOutcomes.Failure,
                        "Verify",
                        message,
                        cancellationToken);
                    await CleanupFailedArtifacts(job, cancellationToken);
                    return job.Status;
                }
                job.RecordVerifySuccess();
                await RecordSigningAuditAsync(
                    job,
                    AuditEventTypes.VerificationSucceeded,
                    AuditOutcomes.Success,
                    "Verify",
                    cancellationToken: cancellationToken);
            }

            // 6. Store the signed output
            // Attempt-unique reference: a stale worker must never overwrite a
            // recovery winner's published bytes.
            var artifactReference = await _storage.StoreForJobAsync(
                processingPath,
                "output",
                job.Id.ToString("N") + Guid.NewGuid().ToString("N"),
                cancellationToken);

            // 7. Re-authorize immediately before publish. A permission revoked
            // during sign/verify must not leave a downloadable artifact.
            var publishPermission = await ReadPermissionAsync(job, cancellationToken);
            if (!publishPermission.IsAuthorized ||
                (job.SigningAssignmentId.HasValue && !publishPermission.MatchesJob(job)))
            {
                try
                {
                    await _storage.DeleteAsync(artifactReference, CancellationToken.None);
                }
                catch
                {
                    // Best-effort cleanup; the job still fails closed.
                }
                return await DenyPermissionAsync(job, cancellationToken);
            }

            // 8. Compute the hash before marking ready, so a hash failure is
            // still a normal Processing -> Failed transition.
            var fileHash = await ComputeSha256HashAsync(processingPath, cancellationToken);
            job.MarkReadyForDownload(artifactReference, fileHash);

            // The final verifier has bound the output signer to this permission fingerprint.
            var evidenceMetadata = BuildBaseMetadata(job, "ReadyForDownload", null);
            evidenceMetadata["certificateThumbprint"] = target.CertificateThumbprint;
            evidenceMetadata["certificateFingerprint"] = target.CertificateFingerprint;
            evidenceMetadata["fileHash"] = fileHash;
            evidenceMetadata["timestampUrl"] = signResult.TimestampUrl;

            // The worker persists this completion audit in the same transaction
            // as ReadyForDownload. Writing it here would make the audit durable
            // before the job state that it describes.
            job.RecordCompletionMetadata(evidenceMetadata);

            // Input deletion is deliberately deferred until the worker has
            // persisted ReadyForDownload. Deleting it here could remove the
            // only recovery input when the final DB write fails.
            return job.Status;
        }
        catch (Exception ex)
        {
            // Unexpected error — fail the job. FailureReason is public, so a
            // worker filesystem path from an IO exception must not reach it.
            var message = "Unexpected processing error. See the failure detail for administrator review.";
            job.RecordSignFailure(
                message,
                SensitiveDataSanitizer.SanitizeDiagnosticOutput(ex.ToString()));
            await RecordSigningAuditAsync(
                job,
                AuditEventTypes.SigningFailed,
                AuditOutcomes.Failure,
                "UnexpectedProcessingError",
                message,
                CancellationToken.None);
            await CleanupFailedArtifacts(job, cancellationToken);
            return job.Status;
        }
        finally
        {
            if (innerWorkspace is not null)
            {
                await innerWorkspace.DisposeAsync();
                // The workspace is scoped under a per-job directory so stale
                // recovery can identify it. Remove the empty parent too.
                try
                {
                    var jobWorkspaceRoot = Path.Combine(_nupkgWorkspaceRoot, job.Id.ToString("N"));
                    if (Directory.Exists(jobWorkspaceRoot) && !Directory.EnumerateFileSystemEntries(jobWorkspaceRoot).Any())
                        Directory.Delete(jobWorkspaceRoot);
                }
                catch (IOException)
                {
                    // Best-effort cleanup; recovery reaps anything left behind.
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
            // The job-keyed copy stays until the worker commits the terminal
            // state. Deleting it here would make stale recovery fall back to
            // the unsigned upload after a crash before that commit.
        }
    }

    private sealed record NupkgInnerOutcome(
        string? OutputPath,
        SigningJobStatus? TerminalStatus,
        NupkgInnerPackageWorkspace? Workspace = null);

    private sealed record VstoOutcome(
        SigningJobStatus? TerminalStatus,
        SigningResult? SigningResult = null);

    private async Task<VstoOutcome> SignAndVerifyVstoAsync(
        SigningJob job,
        string processingPath,
        SigningTarget target,
        KeyAccessState keyAccessState,
        CancellationToken cancellationToken)
    {
        if (_vstoSigningTool is null || _vstoVerificationTool is null)
        {
            const string message = "VSTO signing is not configured on this worker.";
            job.RecordSignFailure(message, errorCode: "SIGNING_CONFIGURATION_INVALID");
            await RecordSigningAuditAsync(
                job, AuditEventTypes.SigningFailed, AuditOutcomes.Failure,
                "VstoConfiguration", message, cancellationToken);
            await CleanupFailedArtifacts(job, cancellationToken);
            return new VstoOutcome(job.Status);
        }

        await RecordProgressAsync(job, "VstoSigningStarted", null, cancellationToken);
        var signing = await _vstoSigningTool.SignAsync(processingPath, target, cancellationToken);
        if (!signing.Success)
        {
            if (signing.FailedStage == VstoSigningStage.Timestamp)
            {
                var timestampMessage = signing.Message ?? "Timestamping failed";
                job.RecordTimestampFailure(timestampMessage, signing.ErrorCode?.ToString());
                await RecordSigningAuditAsync(
                    job, AuditEventTypes.TimestampFailed, AuditOutcomes.Failure,
                    "VstoTimestamp", timestampMessage, cancellationToken);
                await CleanupFailedArtifacts(job, cancellationToken);
                return new VstoOutcome(job.Status);
            }

            if (signing.FailedStage == VstoSigningStage.Preflight)
            {
                var preflightMessage = signing.Message ?? "The VSTO bundle could not be prepared for signing.";
                job.RecordSignFailure(preflightMessage, signing.Detail, signing.ErrorCode?.ToString());
                await RecordSigningAuditAsync(
                    job, AuditEventTypes.SigningFailed, AuditOutcomes.Failure,
                    "VstoPreflight", preflightMessage, cancellationToken);
                await CleanupFailedArtifacts(job, cancellationToken);
                return new VstoOutcome(job.Status);
            }

            var signFailure = new SigningResult(
                processingPath,
                false,
                signing.Message,
                signing.CertificateThumbprint,
                null,
                signing.ErrorCode,
                signing.Detail,
                signing.CertificateFingerprint,
                signing.KeyId);
            var terminal = await HandleSignFailureAsync(
                job, target, keyAccessState, signFailure, cancellationToken);
            return new VstoOutcome(terminal);
        }

        if (!string.Equals(signing.CertificateThumbprint, target.CertificateThumbprint, StringComparison.Ordinal) ||
            signing.CertificateFingerprint != target.CertificateFingerprint || signing.KeyId != target.KeyId)
        {
            job.RecordSignFailure("Signing certificate did not match the authorized target.", errorCode: "SIGNING_TARGET_MISMATCH");
            await RecordSigningAuditAsync(job, AuditEventTypes.SigningFailed, AuditOutcomes.Denied, "CertificateBinding", cancellationToken: cancellationToken);
            await CleanupFailedArtifacts(job, cancellationToken);
            return new VstoOutcome(job.Status);
        }

        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        await RecordSigningAuditAsync(
            job, AuditEventTypes.SigningSucceeded, AuditOutcomes.Success,
            "VstoManifestSign", cancellationToken: cancellationToken);
        await RecordSigningAuditAsync(
            job, AuditEventTypes.TimestampSucceeded, AuditOutcomes.Success,
            "VstoManifestTimestamp", cancellationToken: cancellationToken);

        await RecordProgressAsync(job, "VerificationStarted", null, cancellationToken);
        var verification = await _vstoVerificationTool.VerifyAsync(
            processingPath, target.CertificateFingerprint, cancellationToken);
        if (!verification.IsSigned)
        {
            var message = verification.Message ?? "Verification failed";
            job.RecordVerifyFailure(message, verification.Detail, verification.ErrorCode?.ToString());
            await RecordSigningAuditAsync(
                job, AuditEventTypes.VerificationFailed, AuditOutcomes.Failure,
                "VstoVerify", message, cancellationToken);
            await CleanupFailedArtifacts(job, cancellationToken);
            return new VstoOutcome(job.Status);
        }

        job.RecordVerifySuccess();
        await RecordSigningAuditAsync(
            job, AuditEventTypes.VerificationSucceeded, AuditOutcomes.Success,
            "VstoVerify", cancellationToken: cancellationToken);
        return new VstoOutcome(
            null,
            new SigningResult(
                processingPath,
                true,
                CertificateThumbprint: signing.CertificateThumbprint,
                TimestampUrl: signing.TimestampUrl,
                CertificateFingerprint: signing.CertificateFingerprint,
                KeyId: signing.KeyId));
    }

    /// <summary>
    /// Classifies a signing-tool failure. A Jsign failure can itself prove that
    /// PKCS#11 access was lost after preflight, so the token state is soft-locked
    /// rather than retried. Returns the job's terminal status.
    /// </summary>
    private async Task<SigningJobStatus> HandleSignFailureAsync(
        SigningJob job,
        SigningTarget target,
        KeyAccessState keyAccessState,
        SigningResult signResult,
        CancellationToken cancellationToken)
    {
        // Do not re-open the token when the subprocess has already reported a
        // PKCS#11/provider identifier or explicit secret-authentication failure:
        // persist the sanitized soft-lock immediately.
        if (IsJsignTokenAccessFailure(signResult.Message))
        {
            var tokenMessage = signResult.Message ?? "Jsign reported a PKCS#11 key access failure.";
            keyAccessState.SoftLock(tokenMessage);
            await ZeroizePinAfterTokenFailureAsync(job);
            job.BlockByTokenState();
            await RecordTokenAuditAsync(
                job, keyAccessState, AuditEventTypes.TokenSoftLock, AuditOutcomes.Failure,
                "JsignTokenAccess", tokenMessage, cancellationToken);
            await RecordTokenAuditAsync(
                job, keyAccessState, AuditEventTypes.JobBlockedByTokenState, AuditOutcomes.Blocked,
                "JsignTokenAccessSoftLock", keyAccessState.SanitizedSummary, cancellationToken);
            await CleanupFailedArtifacts(job, cancellationToken);
            return job.Status;
        }

        // The sign subprocess can lose token access after the preflight session
        // has succeeded. Re-check token access before classifying this as an
        // ordinary signing failure; a failed session must soft-lock the key
        // instead of allowing another job to retry it.
        var postSigningKeyResult = await _keyAccessProvider.SelectKeyAsync(target, cancellationToken);
        if (!postSigningKeyResult.Success)
        {
            var tokenMessage = postSigningKeyResult.Message ?? "Key access error after signing failure";
            keyAccessState.SoftLock(tokenMessage);
            await ZeroizePinAfterTokenFailureAsync(job);
            job.BlockByTokenState();
            await RecordTokenAuditAsync(
                job, keyAccessState, AuditEventTypes.TokenSoftLock, AuditOutcomes.Failure,
                "PostSigningKeyAccess", tokenMessage, cancellationToken);
            await RecordTokenAuditAsync(
                job, keyAccessState, AuditEventTypes.JobBlockedByTokenState, AuditOutcomes.Blocked,
                "PostSigningKeyAccessSoftLock", keyAccessState.SanitizedSummary, cancellationToken);
            await CleanupFailedArtifacts(job, cancellationToken);
            return job.Status;
        }

        var message = signResult.Message ?? "Signing failed";
        job.RecordSignFailure(message, signResult.Detail, signResult.ErrorCode?.ToString());
        await RecordSigningAuditAsync(
            job, AuditEventTypes.SigningFailed, AuditOutcomes.Failure, "Sign", message, cancellationToken);
        await CleanupFailedArtifacts(job, cancellationToken);
        return job.Status;
    }

    /// <summary>
    /// Signs the selected files inside a NuGet package, verifies each signature,
    /// then rebuilds the package. The returned path is an unsigned repacked
    /// package; the caller signs it as the outer artifact.
    ///
    /// Nothing is signed if inspection finds an already-signed package or file.
    /// The whole stage is bounded by the smaller of four minutes and the
    /// remaining job lease, minus a reserve for failure recording and cleanup.
    /// </summary>
    private async Task<NupkgInnerOutcome> SignNupkgInnerAsync(
        SigningJob job,
        string packagePath,
        KeyAccessState keyAccessState,
        CancellationToken cancellationToken,
        string? stableOutputPath = null)
    {
        var budget = ComputeNupkgInnerBudget(job);
        if (budget <= TimeSpan.Zero)
            return new NupkgInnerOutcome(null, await FailInnerAsync(
                job,
                SigningErrorCode.NUPKG_INNER_TIMEOUT,
                "The inner signing step has no remaining job lease time.",
                cancellationToken));

        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(budget);
        var ct = budgetCts.Token;

        NupkgInnerPackageWorkspace? workspace = null;
        try
        {
            var limits = await ResolveNupkgLimitsAsync(job, cancellationToken);
            var preflight = job.NupkgInnerEntries.Count != 0
                ? await _nupkgPreflight.InspectEntriesAsync(
                    packagePath, job.NupkgInnerEntries, limits, ct)
                : await _nupkgPreflight.InspectAsync(
                    packagePath, job.NupkgInnerArtifactTypes, limits, ct);
            if (!preflight.Success)
                return new NupkgInnerOutcome(null, await FailInnerAsync(
                    job,
                    MapInnerError(preflight.Error),
                    preflight.Message ?? "The package could not be prepared for inner signing.",
                    cancellationToken));

            await RecordProgressAsync(
                job, "NupkgInnerStarted", preflight.SelectedEntries.Count.ToString(), ct);

            // Scope the workspace to the job so a crash leaves a directory that
            // stale recovery can identify and reap.
            workspace = await NupkgInnerPackageWorkspace.PrepareAsync(
                packagePath,
                preflight.SelectedEntries,
                Path.Combine(_nupkgWorkspaceRoot, job.Id.ToString("N")),
                limits,
                _availableFreeSpace,
                ct);

            foreach (var file in workspace.Files)
            {
                var artifactType = Path.GetExtension(file.EntryName).ToLowerInvariant() == ".exe"
                    ? ArtifactType.Exe
                    : ArtifactType.Dll;

                var permission = await ReadPermissionAsync(job, ct);
                if (!permission.IsAuthorized || permission.Target is null)
                    return new NupkgInnerOutcome(
                        null,
                        await DenyPermissionAsync(job, cancellationToken),
                        workspace);

                var target = permission.Target;
                await RecordProgressAsync(job, "NupkgInnerFileSigning", file.EntryName, ct);
                var signResult = await _signingTool.SignAsync(file.LocalPath, artifactType, target, ct);
                if (!signResult.Success)
                {
                    await RecordProgressAsync(job, "NupkgInnerFileFailed", file.EntryName, ct);
                    return new NupkgInnerOutcome(null, await HandleSignFailureAsync(
                        job, target, keyAccessState, signResult, cancellationToken), workspace);
                }

                if (!string.Equals(signResult.CertificateThumbprint, target.CertificateThumbprint, StringComparison.Ordinal) ||
                    signResult.CertificateFingerprint != target.CertificateFingerprint ||
                    signResult.KeyId != target.KeyId)
                {
                    return new NupkgInnerOutcome(null, await FailInnerAsync(
                        job,
                        SigningErrorCode.SIGNING_TARGET_MISMATCH,
                        "Signing certificate did not match the authorized target.",
                        cancellationToken), workspace);
                }

                await RecordProgressAsync(job, "NupkgInnerFileTimestamping", file.EntryName, ct);
                var timestamp = await _signingTool.TimestampAsync(file.LocalPath, ct);
                if (!timestamp.Success)
                {
                    await RecordProgressAsync(job, "NupkgInnerFileFailed", file.EntryName, ct);
                    var message = timestamp.Message ?? "Timestamping failed";
                    job.RecordTimestampFailure(message);
                    await RecordSigningAuditAsync(
                        job, AuditEventTypes.TimestampFailed, AuditOutcomes.Failure,
                        NupkgInnerStage, message, cancellationToken);
                    await CleanupFailedArtifacts(job, cancellationToken);
                    return new NupkgInnerOutcome(null, job.Status, workspace);
                }

                await RecordProgressAsync(job, "NupkgInnerFileVerifying", file.EntryName, ct);
                var verification = await _verificationTool.VerifyAsync(
                    file.LocalPath, artifactType, target.CertificateFingerprint, ct);
                if (!verification.IsSigned)
                {
                    await RecordProgressAsync(job, "NupkgInnerFileFailed", file.EntryName, ct);
                    var message = verification.Message ?? "Verification failed";
                    job.RecordVerifyFailure(message, verification.Detail, verification.ErrorCode?.ToString());
                    await RecordSigningAuditAsync(
                        job, AuditEventTypes.VerificationFailed, AuditOutcomes.Failure,
                        NupkgInnerStage, message, cancellationToken);
                    await CleanupFailedArtifacts(job, cancellationToken);
                    return new NupkgInnerOutcome(null, job.Status, workspace);
                }

                await RecordProgressAsync(job, "NupkgInnerFileVerified", file.EntryName, ct);
            }

            await RecordProgressAsync(
                job, "NupkgInnerCompleted", workspace.Files.Count.ToString(), ct);

            // Keep the rebuilt package at the job-keyed processing path so a
            // crash after outer signing leaves the signed bytes recoverable.
            var outputPath = await workspace.BuildAsync(ct, stableOutputPath);
            var preservedCount = preflight.PreservedEntries.Count;
            var signedDetail = $"{workspace.Files.Count} package-internal file(s) signed and verified";
            if (preservedCount != 0)
                signedDetail += $"; {preservedCount} already-signed file(s) preserved";
            await RecordSigningAuditAsync(
                job, AuditEventTypes.SigningSucceeded, AuditOutcomes.Success, NupkgInnerStage,
                signedDetail,
                cancellationToken);

            return new NupkgInnerOutcome(outputPath, null, workspace);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new NupkgInnerOutcome(null, await FailInnerAsync(
                job,
                SigningErrorCode.NUPKG_INNER_TIMEOUT,
                "The inner signing step exceeded its time budget.",
                cancellationToken), workspace);
        }
        catch (NupkgWorkspaceException ex)
        {
            return new NupkgInnerOutcome(null, await FailInnerAsync(
                job, MapInnerError(ex.Error), ex.Message, cancellationToken), workspace);
        }
        catch
        {
            // Cancellation or an unexpected tool failure: the workspace holds
            // client binaries, so it must never outlive this stage.
            if (workspace is not null)
                await workspace.DisposeAsync();
            throw;
        }
    }

    private async Task<SigningJobStatus> FailInnerAsync(
        SigningJob job,
        SigningErrorCode errorCode,
        string message,
        CancellationToken cancellationToken)
    {
        job.RecordSignFailure(message, errorCode: errorCode.ToString());
        await RecordSigningAuditAsync(
            job, AuditEventTypes.SigningFailed, AuditOutcomes.Failure,
            NupkgInnerStage, message, cancellationToken);
        await CleanupFailedArtifacts(job, cancellationToken);
        return job.Status;
    }

    private async Task<NupkgInnerSigningLimits> ResolveNupkgLimitsAsync(
        SigningJob job,
        CancellationToken cancellationToken)
    {
        if (job.NupkgInnerLimitOverride)
        {
            // Allow or an approved exceedance always uses the hard technical
            // ceilings; approval can never raise them above these bounds.
            return RuntimeConfigurationDefaults.CreateNupkgInnerLimits(
                RuntimeConfigurationDefaults.DefaultSnapshot,
                useHardMaximums: true);
        }

        NupkgInnerSigningLimits fallback;
        if (_runtimeConfiguration is null)
        {
            fallback = _nupkgLimits;
        }
        else
        {
            var configuration = await _runtimeConfiguration.RefreshAsync(cancellationToken);
            fallback = RuntimeConfigurationDefaults.CreateNupkgInnerLimits(configuration);
        }

        // Snapshot values captured at enqueue keep later threshold edits from
        // changing an already submitted job. Legacy jobs with no captured
        // values fall back to the current runtime limits.
        if (job.NupkgInnerMaxEntries is null &&
            job.NupkgInnerMaxTargets is null &&
            job.NupkgInnerMaxEntryMiB is null &&
            job.NupkgInnerMaxTotalMiB is null)
        {
            return fallback;
        }

        var bound = RuntimeConfigurationDefaults.CreateNupkgInnerLimits(
            RuntimeConfigurationDefaults.DefaultSnapshot,
            useHardMaximums: true);
        var fallbackEntryMiB = (int)Math.Clamp(
            fallback.MaxEntryBytes / (1024L * 1024L),
            RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBMinimum,
            RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBMaximum);
        var fallbackTotalMiB = (int)Math.Clamp(
            fallback.MaxTotalBytes / (1024L * 1024L),
            RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBMinimum,
            RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBMaximum);
        var maxEntries = Math.Clamp(
            job.NupkgInnerMaxEntries ?? fallback.MaxEntries,
            RuntimeConfigurationDefaults.NupkgInnerMaxEntriesMinimum,
            bound.MaxEntries);
        var maxTargets = Math.Clamp(
            job.NupkgInnerMaxTargets ?? fallback.MaxTargets,
            RuntimeConfigurationDefaults.NupkgInnerMaxTargetsMinimum,
            bound.MaxTargets);
        var maxEntryMiB = Math.Clamp(
            job.NupkgInnerMaxEntryMiB ?? fallbackEntryMiB,
            RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBMinimum,
            RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBMaximum);
        var maxTotalMiB = Math.Clamp(
            job.NupkgInnerMaxTotalMiB ?? fallbackTotalMiB,
            RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBMinimum,
            RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBMaximum);
        return new NupkgInnerSigningLimits(
            maxEntries,
            maxTargets,
            maxEntryMiB * 1024L * 1024L,
            maxTotalMiB * 1024L * 1024L);
    }

    private static TimeSpan ComputeNupkgInnerBudget(SigningJob job)
    {
        var budget = NupkgInnerBudgetCap;
        if (job.LeaseExpiresAt is { } expiresAt)
        {
            var remaining = expiresAt - DateTimeOffset.UtcNow - NupkgLeaseReserve;
            if (remaining < budget)
                budget = remaining;
        }

        return budget;
    }

    private static SigningErrorCode MapInnerError(NupkgInnerSigningError error) => error switch
    {
        NupkgInnerSigningError.PackageAlreadySigned => SigningErrorCode.NUPKG_ALREADY_SIGNED,
        NupkgInnerSigningError.NoMatchingFiles => SigningErrorCode.NUPKG_INNER_NONE_FOUND,
        NupkgInnerSigningError.NoUnsignedFiles => SigningErrorCode.NUPKG_INNER_NONE_UNSIGNED,
        NupkgInnerSigningError.AlreadySigned => SigningErrorCode.NUPKG_INNER_ALREADY_SIGNED,
        NupkgInnerSigningError.UnsafeEntryPath => SigningErrorCode.NUPKG_INNER_UNSAFE_ENTRY,
        NupkgInnerSigningError.DuplicateEntryPath => SigningErrorCode.NUPKG_INNER_DUPLICATE_ENTRY,
        NupkgInnerSigningError.LimitExceeded => SigningErrorCode.NUPKG_INNER_LIMIT_EXCEEDED,
        NupkgInnerSigningError.InsufficientDisk => SigningErrorCode.NUPKG_INNER_LIMIT_EXCEEDED,
        NupkgInnerSigningError.MissingEntry => SigningErrorCode.NUPKG_INNER_MISSING_ENTRY,
        NupkgInnerSigningError.InvalidPortableExecutable => SigningErrorCode.NUPKG_INNER_INVALID_PE,
        NupkgInnerSigningError.InvalidArchive => SigningErrorCode.NUPKG_INNER_INVALID_ARCHIVE,
        _ => SigningErrorCode.NUPKG_INNER_FAILED
    };

    private static long DefaultAvailableFreeSpace(string path)
    {
        try
        {
            return new DriveInfo(path).AvailableFreeSpace;
        }
        catch
        {
            return long.MaxValue;
        }
    }

    private async Task<SigningPermissionDecision> ReadPermissionAsync(SigningJob job, CancellationToken ct)
    {
        try { return await _permissions.AuthorizeJobAsync(job, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return SigningPermissionDecision.Denied(); }
    }

    private async Task<SigningJobStatus> DenyPermissionAsync(SigningJob job, CancellationToken ct)
    {
        job.RecordSignFailure("The signing permission was revoked, changed or is unavailable.", errorCode: "SIGNING_PERMISSION_DENIED");
        await RecordSigningAuditAsync(job, AuditEventTypes.SigningFailed, AuditOutcomes.Denied, "SigningPermission", cancellationToken: ct);
        return job.Status;
    }

    private static bool IsJsignTokenAccessFailure(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
            return false;

        return message.Contains("PKCS#11", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("PKCS11", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("CKR_", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("SunPKCS11", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("ProviderException", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("tokenPin", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("--storepass", StringComparison.OrdinalIgnoreCase) ||
               ContainsStandaloneTerm(message, "PIN") ||
               ContainsStandaloneTerm(message, "password");
    }

    private static bool ContainsStandaloneTerm(string value, string term)
    {
        var startIndex = 0;

        while (true)
        {
            var index = value.IndexOf(term, startIndex, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
                return false;

            var isPrefixedByWordCharacter = index > 0 && char.IsLetterOrDigit(value[index - 1]);
            var nextIndex = index + term.Length;
            var isFollowedByWordCharacter = nextIndex < value.Length && char.IsLetterOrDigit(value[nextIndex]);
            if (!isPrefixedByWordCharacter && !isFollowedByWordCharacter)
                return true;

            startIndex = nextIndex;
        }
    }

    private async Task<SecretFileLeaseStatus> ReadPinStatusAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await _secretFileLeaseProvider!.GetStatusAsync("token_pin", cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Fail closed without exposing provider or filesystem details.
            return new SecretFileLeaseStatus(
                Configured: true,
                Exists: false,
                Readable: false,
                OwnerOnly: false,
                HasContent: false,
                Available: false,
                IsEncryptedStore: true,
                IsZeroized: false,
                Source: "encrypted-blob",
                FailureCode: "PIN_STATUS_UNAVAILABLE");
        }
    }

    private async Task ZeroizePinAfterTokenFailureAsync(SigningJob job)
    {
        if (_secretFileLeaseProvider is null)
            return;

        try
        {
            // Zeroization is a safety action and must still run when the job's
            // cancellation token was signaled.
            var zeroized = await _secretFileLeaseProvider.ZeroizeAsync("token_pin", CancellationToken.None);
            if (!zeroized)
                return;
            await RecordSigningAuditAsync(
                job,
                AuditEventTypes.PinZeroized,
                AuditOutcomes.Blocked,
                "TokenAccessFailure",
                "PIN material was zeroized after token access failure.",
                CancellationToken.None);
        }
        catch
        {
            // The provider reports the unavailable state on the next health
            // check; never surface provider/file details in an audit message.
        }
    }

    private Task RecordProgressAsync(
        SigningJob job,
        string eventType,
        string? details,
        CancellationToken cancellationToken) =>
        _progressSink?.RecordAsync(job.Id, eventType, details, cancellationToken)
        ?? Task.CompletedTask;

    private async Task RecordSigningAuditAsync(
        SigningJob job,
        string eventType,
        string outcome,
        string stage,
        string? message = null,
        CancellationToken cancellationToken = default)
    {
        var metadata = BuildBaseMetadata(job, stage, message);
        await _auditService.RecordAuditAsync(new AuditRecord(
            AuditCategory,
            eventType,
            outcome,
            AuditActorTypes.Worker,
            JobId: job.Id,
            ClientCorrelationId: job.ClientCorrelationId,
            Metadata: metadata), cancellationToken);
    }

    private async Task RecordTokenAuditAsync(
        SigningJob job,
        KeyAccessState keyAccessState,
        string eventType,
        string outcome,
        string stage,
        string? message,
        CancellationToken cancellationToken)
    {
        var metadata = BuildBaseMetadata(job, stage, message);
        metadata["keyInstanceId"] = keyAccessState.KeyInstanceId;
        metadata["keyDisplayName"] = keyAccessState.DisplayName;
        metadata["locked"] = keyAccessState.IsLocked;
        metadata["lockedAt"] = keyAccessState.LockedAt;
        metadata["sanitizedSummary"] = keyAccessState.SanitizedSummary;

        await _auditService.RecordAuditAsync(new AuditRecord(
            TokenAuditCategory,
            eventType,
            outcome,
            AuditActorTypes.Worker,
            JobId: job.Id,
            ClientCorrelationId: job.ClientCorrelationId,
            Metadata: metadata), cancellationToken);
    }

    private static Dictionary<string, object?> BuildBaseMetadata(SigningJob job, string stage, string? message)
    {
        var metadata = new Dictionary<string, object?>
        {
            ["stage"] = stage,
            ["status"] = job.Status.ToString(),
            ["artifactType"] = job.ArtifactType.ToString(),
            ["jobId"] = job.Id,
            ["assignmentId"] = job.SigningAssignmentId,
            ["registeredTokenId"] = job.RegisteredTokenId,
            ["certificateId"] = job.TokenCertificateId,
            ["certificateFingerprint"] = job.CertificateFingerprint,
            ["userId"] = job.UserId,
            ["apiClientId"] = job.ApiClientId
        };

        var safeMessage = SanitizeAuditMessage(message);
        if (!string.IsNullOrWhiteSpace(safeMessage))
        {
            metadata["message"] = safeMessage;
        }

        return metadata;
    }

    private static string? SanitizeAuditMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
            return null;

        var sanitized = SensitiveDataSanitizer.Sanitize(message).Trim();
        var lineBreak = sanitized.IndexOfAny(['\r', '\n']);
        if (lineBreak >= 0)
            sanitized = sanitized[..lineBreak];

        const int maxLength = 240;
        return sanitized.Length > maxLength
            ? sanitized[..maxLength] + "..."
            : sanitized;
    }

    private async Task CleanupFailedArtifacts(SigningJob job, CancellationToken cancellationToken)
    {
        try
        {
            // Clean up any partial outputs stored for this job
            if (job.OutputArtifactReference != null)
            {
                await _storage.DeleteAsync(job.OutputArtifactReference, cancellationToken);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    private static async Task<string> ComputeSha256HashAsync(string filePath, CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(filePath);
        var hash = await SHA256.HashDataAsync(stream, cancellationToken);
        return Convert.ToHexStringLower(hash);
    }

    private sealed class NullAuditService : IAuditService
    {
        public static readonly NullAuditService Instance = new();

        public Task RecordAuditAsync(AuditRecord record, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task RecordAccessAsync(AccessRecord record, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }
}
