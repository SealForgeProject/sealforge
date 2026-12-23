using System.ComponentModel.DataAnnotations.Schema;
using SealForge.Domain.Enums;
using SealForge.Domain.Security;

namespace SealForge.Domain.Entities;

/// <summary>
/// Aggregate root for a signing job. Tracks its lifecycle through domain methods.
/// </summary>
public class SigningJob
{
    /// <summary>Hard technical ceiling for selected inner files, regardless of permission limits.</summary>
    public const int MaxNupkgInnerEntries = 256;
    private readonly List<ValueObjects.JobEvent> _events = new();

    public Guid Id { get; private set; }
    public string FileName { get; private set; } = null!;
    public ArtifactType ArtifactType { get; private set; }
    public SigningJobStatus Status { get; private set; }
    public bool IsDownloadable => Status == SigningJobStatus.ReadyForDownload;
    public string? FailureReason { get; private set; }
    /// <summary>
    /// Machine-readable failure classification from the signing/verification tool.
    /// Exposed in public status responses so API consumers can branch on it.
    /// </summary>
    public string? ErrorCode { get; private set; }
    /// <summary>
    /// Sanitized diagnostic detail retained for administrator troubleshooting.
    /// This value is intentionally excluded from public status responses.
    /// </summary>
    public string? FailureDetail { get; private set; }
    public string? InputArtifactReference { get; private set; }
    public string? OutputArtifactReference { get; private set; }
    /// <summary>
    /// Ephemeral metadata for the worker to persist the completion audit in the
    /// same transaction as ReadyForDownload. It is never stored on the job row.
    /// </summary>
    [NotMapped]
    public IReadOnlyDictionary<string, object?>? CompletionMetadata { get; private set; }
    public string? ClientCorrelationId { get; private set; }
    /// <summary>
    /// Interactive user who submitted the job. API-client jobs intentionally keep
    /// this value null because they belong to the system/API-client scope.
    /// </summary>
    public Guid? UserId { get; private set; }
    public Guid? ApiClientId { get; private set; }
    public Guid? SigningAssignmentId { get; private set; }
    public Guid? PermissionRevision { get; private set; }
    public bool RequiresAdminApproval { get; private set; }
    public DateTimeOffset? ApprovedAt { get; private set; }
    public Guid? RegisteredTokenId { get; private set; }
    public Guid? TokenCertificateId { get; private set; }
    /// <summary>
    /// Artifact types inside a NuGet package that must receive their own
    /// Authenticode signature. Zero means package-only signing.
    /// </summary>
    public ArtifactType NupkgInnerArtifactTypes { get; private set; }
    /// <summary>
    /// Exact package-relative paths selected for inner signing. Empty means
    /// package-only or the legacy extension selection.
    /// </summary>
    public IReadOnlyList<string> NupkgInnerEntries { get; private set; } = Array.Empty<string>();
    /// <summary>
    /// True when either an extension or an exact-entry inner selection exists.
    /// </summary>
    public bool HasNupkgInnerSelection =>
        NupkgInnerArtifactTypes != 0 || NupkgInnerEntries.Count != 0;
    /// <summary>
    /// True when this job may use the hard NUPKG inner-signing ceilings instead
    /// of the configured limits. Set only for an allowing permission or after
    /// an administrator approved a limit-exceedance job.
    /// </summary>
    public bool NupkgInnerLimitOverride { get; private set; }
    /// <summary>
    /// Effective NUPKG inner-signing thresholds captured at enqueue time.
    /// Later threshold edits must not change an already submitted job.
    /// Null values are legacy rows and fall back to the current runtime limits.
    /// </summary>
    public int? NupkgInnerMaxEntries { get; private set; }
    public int? NupkgInnerMaxTargets { get; private set; }
    public int? NupkgInnerMaxEntryMiB { get; private set; }
    public int? NupkgInnerMaxTotalMiB { get; private set; }
    /// <summary>SHA-256 of the exact stored output bytes; null for legacy or unavailable outputs.</summary>
    public string? OutputSha256 { get; private set; }
    /// <summary>Canonical lowercase UUID supplied in Idempotency-Key, if any.</summary>
    public Guid? IdempotencyKey { get; private set; }
    /// <summary>Versioned canonical request digest bound to the idempotency key.</summary>
    public string? IdempotencyRequestDigest { get; private set; }
    public string? CertificateThumbprint { get; private set; }
    public string? CertificateFingerprint { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset? CompletedAt { get; private set; }

    // Lease fields for worker queue management
    public string? LeasedBy { get; private set; }
    public DateTimeOffset? LeasedAt { get; private set; }
    public DateTimeOffset? LeaseExpiresAt { get; private set; }
    public int AttemptCount { get; private set; }

    // Download tracking
    public DateTimeOffset? DownloadedAt { get; private set; }

    // Retention / artifact TTL (null = not yet set or uses default policy)
    public DateTimeOffset? ArtifactExpiresAt { get; private set; }

    // Internal flags for sign/timestamp/verify success before ReadyForDownload
    private bool _signSucceeded;
    private bool _timestampSucceeded;
    private bool _verifySucceeded;

    public bool IsLeaseExpired =>
        LeasedAt.HasValue && LeaseExpiresAt.HasValue && DateTimeOffset.UtcNow > LeaseExpiresAt.Value;

    public IReadOnlyList<ValueObjects.JobEvent> Events => _events;

    private SigningJob() { } // EF Core

    public SigningJob(string fileName, ArtifactType artifactType, string? clientCorrelationId = null)
    {
        Id = Guid.NewGuid();
        FileName = fileName;
        ArtifactType = artifactType;
        Status = SigningJobStatus.Created;
        CreatedAt = DateTimeOffset.UtcNow;
        ClientCorrelationId = clientCorrelationId;
    }

    public void SetInputArtifactReference(string inputArtifactReference)
    {
        if (string.IsNullOrWhiteSpace(inputArtifactReference))
            throw new ArgumentException("InputArtifactReference must not be null or empty.", nameof(inputArtifactReference));
        InputArtifactReference = inputArtifactReference;
    }

    /// <summary>
    /// Associates an interactive signing job with its submitting user.
    /// </summary>
    public void AssignToUser(Guid userId)
    {
        if (userId == Guid.Empty)
            throw new ArgumentException("UserId must not be empty.", nameof(userId));
        if (SigningAssignmentId.HasValue || Status != SigningJobStatus.Created)
            throw new InvalidOperationException("Job ownership cannot change after authorization.");
        UserId = userId;
    }

    public void BindPermission(SigningAssignment permission, TokenCertificate certificate, RegisteredToken token)
    {
        if (Status != SigningJobStatus.Created || SigningAssignmentId.HasValue)
            throw new InvalidOperationException("A job's signing permission is immutable once bound.");
        if (!permission.Enabled || !token.Enabled || permission.TokenCertificateId != certificate.Id ||
            certificate.RegisteredTokenId != token.Id || permission.UserId.HasValue == permission.ApiClientId.HasValue)
            throw new ArgumentException("The permission, certificate and token must form an enabled target.");
        if (UserId.HasValue && UserId != permission.UserId)
            throw new InvalidOperationException("A signing permission cannot replace the job owner.");
        SigningAssignmentId = permission.Id;
        PermissionRevision = permission.Revision;
        RequiresAdminApproval = permission.RequiresAdminApproval;
        TokenCertificateId = certificate.Id;
        RegisteredTokenId = token.Id;
        CertificateThumbprint = certificate.Thumbprint;
        CertificateFingerprint = certificate.Fingerprint;
        UserId = permission.UserId;
        ApiClientId = permission.ApiClientId;
    }

    /// <summary>
    /// Records which files inside a NuGet package must be signed before the
    /// package itself. Only .exe and .dll are supported; zero means package-only.
    /// The selection is fixed once the job is enqueued.
    /// </summary>
    public void SelectNupkgInnerArtifacts(ArtifactType innerTypes)
    {
        const ArtifactType supported = ArtifactType.Exe | ArtifactType.Dll;

        if (Status != SigningJobStatus.Created)
            throw new InvalidOperationException("The NuGet inner-file selection cannot change after enqueue.");
        if (ArtifactType != ArtifactType.Nupkg)
            throw new InvalidOperationException("Inner-file signing is only available for NuGet packages.");
        if ((innerTypes & ~supported) != 0)
            throw new ArgumentException("Only .exe and .dll files can be signed inside a NuGet package.", nameof(innerTypes));

        NupkgInnerArtifactTypes = innerTypes;
        NupkgInnerEntries = Array.Empty<string>();
    }

    /// <summary>
    /// Records exact package-relative paths that must be signed before the
    /// package itself. Entry paths are ZIP names, never host paths.
    /// </summary>
    public void SelectNupkgInnerEntries(IReadOnlyList<string> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);

        if (Status != SigningJobStatus.Created)
            throw new InvalidOperationException("The NuGet inner-file selection cannot change after enqueue.");
        if (ArtifactType != ArtifactType.Nupkg)
            throw new InvalidOperationException("Inner-file signing is only available for NuGet packages.");
        if (entries.Count is 0 or > MaxNupkgInnerEntries)
            throw new ArgumentException(
                $"Select between 1 and {MaxNupkgInnerEntries} package entries.", nameof(entries));

        var copy = new string[entries.Count];
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (var index = 0; index < entries.Count; index++)
        {
            var entry = entries[index];
            if (!IsSafeInnerEntry(entry))
                throw new ArgumentException(
                    $"The package entry '{entry}' is not a safe .exe/.dll path.", nameof(entries));
            if (!seen.Add(entry))
                throw new ArgumentException(
                    $"The package entry '{entry}' is selected more than once.", nameof(entries));

            copy[index] = entry;
        }

        NupkgInnerEntries = Array.AsReadOnly(copy);
        NupkgInnerArtifactTypes = 0;
    }

    private static bool IsSafeInnerEntry(string? entry)
    {
        if (string.IsNullOrWhiteSpace(entry) || entry.Length > 512 ||
            entry.Contains('\\') || entry.Any(char.IsControl))
        {
            return false;
        }

        var extension = Path.GetExtension(entry).ToLowerInvariant();
        if (extension is not (".exe" or ".dll"))
            return false;
        if (entry.StartsWith('/') || (entry.Length > 1 && entry[1] == ':'))
            return false;

        var segments = entry.Split('/');
        foreach (var segment in segments)
            if (segment.Length == 0 || segment is "." or "..")
                return false;

        return true;
    }

    /// <summary>
    /// Allows this job to use the hard inner-signing ceilings. When
    /// <paramref name="requireAdminApproval"/> is true the job is held in
    /// PendingApproval until an administrator approves it.
    /// </summary>
    public void AuthorizeNupkgInnerLimitOverride(bool requireAdminApproval)
    {
        if (Status != SigningJobStatus.Created)
            throw new InvalidOperationException("The NUPKG limit override cannot change after enqueue.");
        if (ArtifactType != ArtifactType.Nupkg)
            throw new InvalidOperationException("A NUPKG limit override requires a NuGet package.");

        NupkgInnerLimitOverride = true;
        if (requireAdminApproval)
            RequiresAdminApproval = true;
    }

    /// <summary>
    /// Captures the effective inner-signing thresholds before the job is queued.
    /// </summary>
    public void RecordNupkgInnerLimits(int maxEntries, int maxTargets, int maxEntryMiB, int maxTotalMiB)
    {
        if (Status != SigningJobStatus.Created)
            throw new InvalidOperationException("NUPKG inner limits cannot change after enqueue.");
        if (maxEntries is < NupkgInnerLimitOverrides.MaxEntriesMinimum or > NupkgInnerLimitOverrides.MaxEntriesMaximum ||
            maxTargets is < NupkgInnerLimitOverrides.MaxTargetsMinimum or > NupkgInnerLimitOverrides.MaxTargetsMaximum ||
            maxEntryMiB is < NupkgInnerLimitOverrides.MaxEntryMiBMinimum or > NupkgInnerLimitOverrides.MaxEntryMiBMaximum ||
            maxTotalMiB is < NupkgInnerLimitOverrides.MaxTotalMiBMinimum or > NupkgInnerLimitOverrides.MaxTotalMiBMaximum)
        {
            throw new ArgumentOutOfRangeException(nameof(maxEntries), "NUPKG inner limits exceed the hard safety ceilings.");
        }

        NupkgInnerMaxEntries = maxEntries;
        NupkgInnerMaxTargets = maxTargets;
        NupkgInnerMaxEntryMiB = maxEntryMiB;
        NupkgInnerMaxTotalMiB = maxTotalMiB;
    }

    /// <summary>Binds an idempotency key and its canonical request digest before enqueue.</summary>
    public void BindIdempotency(Guid idempotencyKey, string requestDigest)
    {
        if (Status != SigningJobStatus.Created || IdempotencyKey.HasValue)
            throw new InvalidOperationException("A job idempotency key is immutable and must be bound before enqueue.");
        if (idempotencyKey == Guid.Empty)
            throw new ArgumentException("Idempotency key must not be empty.", nameof(idempotencyKey));
        if (string.IsNullOrWhiteSpace(requestDigest) || requestDigest.Length != 64 ||
            !requestDigest.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f'))
            throw new ArgumentException("Request digest must be a lowercase SHA-256 hex string.", nameof(requestDigest));
        IdempotencyKey = idempotencyKey;
        IdempotencyRequestDigest = requestDigest;
    }

    /// <summary>
    /// Submits a newly created job to the worker queue or holds it for administrator approval.
    /// </summary>
    public void Enqueue()
    {
        if (Status != SigningJobStatus.Created)
            throw new InvalidOperationException($"Cannot enqueue job in status {Status}.");
        Status = RequiresAdminApproval ? SigningJobStatus.PendingApproval : SigningJobStatus.Queued;
        _events.Add(new ValueObjects.JobEvent(Id, RequiresAdminApproval ? "PendingApproval" : "Enqueued"));
    }

    public void Approve()
    {
        if (Status != SigningJobStatus.PendingApproval)
            throw new InvalidOperationException($"Cannot approve job in status {Status}.");
        ApprovedAt = DateTimeOffset.UtcNow;
        Status = SigningJobStatus.Queued;
        _events.Add(new ValueObjects.JobEvent(Id, "Approved"));
    }

    public void Reject()
    {
        if (Status != SigningJobStatus.PendingApproval)
            throw new InvalidOperationException($"Cannot reject job in status {Status}.");
        Status = SigningJobStatus.Rejected;
        CompletedAt = DateTimeOffset.UtcNow;
        _events.Add(new ValueObjects.JobEvent(Id, "Rejected"));
    }

    /// <summary>
    /// Transitions the job from Queued to Processing. Must only be called after a worker
    /// acquires a lease on the job.
    /// </summary>
    public void StartProcessing()
    {
        if (Status != SigningJobStatus.Queued)
            throw new InvalidOperationException($"Cannot start processing job in status {Status}.");
        Status = SigningJobStatus.Processing;
        _events.Add(new ValueObjects.JobEvent(Id, "ProcessingStarted"));
    }

    public void RecordSignSuccess()
    {
        if (Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot record sign success in status {Status}.");
        _signSucceeded = true;
        _events.Add(new ValueObjects.JobEvent(Id, "Signed"));
    }

    public void RecordTimestampSuccess()
    {
        if (Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot record timestamp success in status {Status}.");
        _timestampSucceeded = true;
        _events.Add(new ValueObjects.JobEvent(Id, "Timestamped"));
    }

    public void RecordVerifySuccess()
    {
        if (Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot record verify success in status {Status}.");
        _verifySucceeded = true;
        _events.Add(new ValueObjects.JobEvent(Id, "Verified"));
    }

    /// <summary>
    /// Marks the job ReadyForDownload. Enforces: must be in Processing state, and sign,
    /// timestamp, and verification must all have succeeded. Output artifact reference
    /// is recorded for download.
    /// </summary>
    public void MarkReadyForDownload(string outputArtifactReference, string? outputSha256 = null)
    {
        if (Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot mark ready for download in status {Status}.");
        if (!_signSucceeded)
            throw new InvalidOperationException("Cannot mark ReadyForDownload without successful sign.");
        if (!_timestampSucceeded)
            throw new InvalidOperationException("Cannot mark ReadyForDownload without successful timestamp.");
        if (!_verifySucceeded)
            throw new InvalidOperationException("Cannot mark ReadyForDownload without successful verification.");
        if (string.IsNullOrWhiteSpace(outputArtifactReference))
            throw new ArgumentException("OutputArtifactReference must not be null or empty.", nameof(outputArtifactReference));
        ValidateOutputSha256(outputSha256);
        OutputArtifactReference = outputArtifactReference;
        OutputSha256 = outputSha256;
        Status = SigningJobStatus.ReadyForDownload;
        CompletedAt = DateTimeOffset.UtcNow;
        _events.Add(new ValueObjects.JobEvent(Id, "ReadyForDownload"));
    }

    private static void ValidateOutputSha256(string? outputSha256)
    {
        if (outputSha256 is null)
            return;
        if (outputSha256.Length != 64 ||
            !outputSha256.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f'))
            throw new ArgumentException("OutputSha256 must be 64 lowercase hexadecimal characters.", nameof(outputSha256));
    }

    /// <summary>Drops the published output digest together with its artifact reference.</summary>
    public void ClearOutputSha256()
    {
        OutputSha256 = null;
    }

    /// <summary>
    /// Attaches the completion evidence for the worker's atomic final write.
    /// The metadata is intentionally not persisted on the job row.
    /// </summary>
    public void RecordCompletionMetadata(IReadOnlyDictionary<string, object?> metadata)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        if (Status != SigningJobStatus.ReadyForDownload)
            throw new InvalidOperationException("Completion metadata requires ReadyForDownload.");
        CompletionMetadata = metadata;
    }

    /// <summary>
    /// Finalizes a job whose worker disappeared after the artifact was signed,
    /// timestamped and verified. The caller must verify the artifact and bind
    /// the output to the job's authorized certificate fingerprint first.
    /// </summary>
    public void RecoverVerifiedOutput(
        string outputArtifactReference,
        string? outputSha256 = null,
        string? expectedRecoveryOwner = null)
    {
        if (Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot recover a job in status {Status}.");
        if (expectedRecoveryOwner is not null)
        {
            if (!string.Equals(LeasedBy, expectedRecoveryOwner, StringComparison.Ordinal))
                throw new InvalidOperationException("The recovery claim is no longer held by this process.");
        }
        else if (LeaseExpiresAt.HasValue && !IsLeaseExpired)
        {
            throw new InvalidOperationException("Cannot recover a job whose lease is still active.");
        }
        if (string.IsNullOrWhiteSpace(outputArtifactReference))
            throw new ArgumentException("OutputArtifactReference must not be null or empty.", nameof(outputArtifactReference));
        ValidateOutputSha256(outputSha256);

        _signSucceeded = true;
        _timestampSucceeded = true;
        _verifySucceeded = true;
        FailureReason = null;
        FailureDetail = null;
        ErrorCode = null;
        OutputArtifactReference = outputArtifactReference;
        OutputSha256 = outputSha256;
        Status = SigningJobStatus.ReadyForDownload;
        CompletedAt = DateTimeOffset.UtcNow;
        ReleaseLease();
        _events.Add(new ValueObjects.JobEvent(Id, "Verified"));
        _events.Add(new ValueObjects.JobEvent(Id, "RecoveredAfterLeaseExpiry"));
        _events.Add(new ValueObjects.JobEvent(Id, "ReadyForDownload"));
    }

    /// <summary>
    /// Fails a job whose output was already prepared when the final
    /// publication authorization was denied. Only valid while the job is
    /// Processing or ReadyForDownload.
    /// </summary>
    public void FailAfterPublishDenial(string reason, string? errorCode = null)
    {
        if (Status is not (SigningJobStatus.Processing or SigningJobStatus.ReadyForDownload))
            throw new InvalidOperationException($"Cannot deny publication in status {Status}.");

        OutputArtifactReference = null;
        OutputSha256 = null;
        _signSucceeded = false;
        _timestampSucceeded = false;
        _verifySucceeded = false;
        Fail(reason, detail: null, errorCode);
        ReleaseLease();
        _events.Add(new ValueObjects.JobEvent(Id, "PublishDenied", FailureReason ?? reason));
    }

    public void RecordSignFailure(string reason, string? detail = null, string? errorCode = null)
    {
        if (Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot record sign failure in status {Status}.");
        Fail(reason, detail, errorCode);
        _events.Add(new ValueObjects.JobEvent(Id, "SignFailed", FailureDetail ?? FailureReason));
    }

    public void RecordTimestampFailure(string reason, string? errorCode = null)
    {
        if (Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot record timestamp failure in status {Status}.");
        Fail(reason, errorCode: errorCode);
        _events.Add(new ValueObjects.JobEvent(Id, "TimestampFailed", reason));
    }

    public void RecordVerifyFailure(string reason, string? detail = null, string? errorCode = null)
    {
        if (Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot record verify failure in status {Status}.");
        Fail(reason, detail, errorCode);
        _events.Add(new ValueObjects.JobEvent(Id, "VerifyFailed", FailureDetail ?? FailureReason));
    }

    /// <summary>
    /// Blocks the job due to a soft-locked token/key. Only valid from Queued or Processing states.
    /// Signing is prevented until the token/key is re-enabled by an admin.
    /// </summary>
    public void BlockByTokenState()
    {
        if (Status != SigningJobStatus.Queued && Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot block job in status {Status}.");
        Status = SigningJobStatus.BlockedByTokenState;
        _events.Add(new ValueObjects.JobEvent(Id, "BlockedByTokenState"));
    }

    /// <summary>
    /// Re-queues a token-blocked job after an administrator explicitly
    /// re-enabled the key access state. The job is retried from the queue.
    /// </summary>
    public void RequeueAfterTokenReEnable()
    {
        if (Status != SigningJobStatus.BlockedByTokenState)
            throw new InvalidOperationException(
                $"Cannot requeue a token-blocked job in status {Status}.");

        Status = SigningJobStatus.Queued;
        FailureReason = null;
        ReleaseLease();
        _events.Add(new ValueObjects.JobEvent(Id, "RequeuedAfterTokenReEnable"));
    }

    /// <summary>
    /// Holds a job until an administrator provisions a usable PIN. The worker
    /// must not retry the signing pipeline while the PIN is unavailable.
    /// </summary>
    public void AwaitPin(string reason)
    {
        if (Status != SigningJobStatus.Queued && Status != SigningJobStatus.Processing)
            throw new InvalidOperationException($"Cannot await a PIN in status {Status}.");

        Status = SigningJobStatus.AwaitingPin;
        FailureReason = SensitiveDataSanitizer.Sanitize(reason);
        ReleaseLease();
        _events.Add(new ValueObjects.JobEvent(Id, "AwaitingPin", FailureReason));
    }

    /// <summary>
    /// Re-queues a job after a usable PIN becomes available.
    /// </summary>
    public void RequeueAfterPin()
    {
        if (Status != SigningJobStatus.AwaitingPin)
            throw new InvalidOperationException($"Cannot requeue job in status {Status}.");

        Status = SigningJobStatus.Queued;
        FailureReason = null;
        _events.Add(new ValueObjects.JobEvent(Id, "RequeuedAfterPin"));
    }

    public bool CanCancel => LeasedBy is null && Status is (
        SigningJobStatus.Created or SigningJobStatus.Queued or SigningJobStatus.PendingApproval or
        SigningJobStatus.AwaitingPin or SigningJobStatus.BlockedByTokenState);

    public void Cancel()
    {
        if (!CanCancel)
            throw new InvalidOperationException($"Cannot cancel job in status {Status}.");
        Status = SigningJobStatus.Cancelled;
        FailureReason = null;
        CompletedAt = DateTimeOffset.UtcNow;
        _events.Add(new ValueObjects.JobEvent(Id, "Cancelled"));
    }

    /// <summary>
    /// Try to acquire a lease for worker processing. Only accepts Queued jobs.
    /// If already leased and lease not expired, returns false.
    /// </summary>
    public bool TryAcquireLease(string workerId, TimeSpan duration)
    {
        if (Status != SigningJobStatus.Queued)
            return false;
        if (LeasedBy != null && LeaseExpiresAt.HasValue && LeaseExpiresAt.Value > DateTimeOffset.UtcNow)
            return false;

        LeasedBy = workerId;
        LeasedAt = DateTimeOffset.UtcNow;
        LeaseExpiresAt = DateTimeOffset.UtcNow + duration;
        return true;
    }

    /// <summary>
    /// Renew/extend the lease. Only the lease-holding worker can renew.
    /// </summary>
    /// <summary>
    /// Claim a Processing job whose lease already expired. Used only by stale
    /// recovery; a live lease is never taken from its holder.
    /// </summary>
    public bool TryClaimExpiredLease(string workerId, TimeSpan duration)
    {
        if (Status != SigningJobStatus.Processing)
            return false;
        if (LeaseExpiresAt.HasValue && LeaseExpiresAt.Value > DateTimeOffset.UtcNow)
            return false;

        LeasedBy = workerId;
        LeasedAt = DateTimeOffset.UtcNow;
        LeaseExpiresAt = DateTimeOffset.UtcNow + duration;
        return true;
    }

    public bool TryRenewLease(string workerId, TimeSpan extension)
    {
        if (LeasedBy != workerId)
            return false;
        LeaseExpiresAt = DateTimeOffset.UtcNow + extension;
        return true;
    }

    /// <summary>
    /// Release the lease.
    /// </summary>
    public void ReleaseLease()
    {
        LeasedBy = null;
        LeasedAt = null;
        LeaseExpiresAt = null;
    }

    /// <summary>
    /// Record that the artifact was downloaded. The first download shortens the
    /// expiry to the post-download TTL; repeated downloads never extend it.
    /// </summary>
    public void MarkDownloaded(TimeSpan postDownloadTtl)
    {
        if (Status != SigningJobStatus.ReadyForDownload)
            throw new InvalidOperationException($"Cannot mark downloaded unless status is ReadyForDownload. Current status: {Status}.");
        var now = DateTimeOffset.UtcNow;
        DownloadedAt ??= now;
        var proposedExpiry = now + postDownloadTtl;
        if (ArtifactExpiresAt is null || proposedExpiry < ArtifactExpiresAt)
            ArtifactExpiresAt = proposedExpiry;
        _events.Add(new ValueObjects.JobEvent(Id, "Downloaded"));
    }

    /// <summary>
    /// Set the absolute expiry for the artifact (used by retention service).
    /// </summary>
    public void SetArtifactExpiry(DateTimeOffset expiresAt)
    {
        ArtifactExpiresAt = expiresAt;
    }

    /// <summary>
    /// Clear the output artifact reference (used by retention cleanup after deletion).
    /// </summary>
    public void ClearOutputArtifactReference()
    {
        OutputArtifactReference = null;
        OutputSha256 = null;
    }

    /// <summary>
    /// Clear the input artifact reference (used by retention cleanup after deletion).
    /// </summary>
    public void ClearInputArtifactReference()
    {
        InputArtifactReference = null;
    }

    public void Expire()
    {
        if (Status != SigningJobStatus.ReadyForDownload)
            throw new InvalidOperationException($"Cannot expire job in status {Status}.");
        Status = SigningJobStatus.Expired;
        CompletedAt = DateTimeOffset.UtcNow;
        _events.Add(new ValueObjects.JobEvent(Id, "Expired"));
    }

    /// <summary>
    /// Expires a job that never left Created, such as an abandoned upload that
    /// was never enqueued. Only valid before the job is submitted.
    /// </summary>
    public void ExpireUnsubmitted()
    {
        if (Status != SigningJobStatus.Created)
            throw new InvalidOperationException(
                $"Cannot expire an unsubmitted job in status {Status}.");
        Status = SigningJobStatus.Expired;
        CompletedAt = DateTimeOffset.UtcNow;
        _events.Add(new ValueObjects.JobEvent(Id, "ExpiredUnsubmitted"));
    }

    private void Fail(string reason, string? detail = null, string? errorCode = null)
    {
        Status = SigningJobStatus.Failed;
        FailureReason = SensitiveDataSanitizer.Sanitize(reason);
        ErrorCode = errorCode;
        FailureDetail = SanitizeFailureDetail(detail);
        CompletedAt = DateTimeOffset.UtcNow;
    }

    private static string? SanitizeFailureDetail(string? detail)
    {
        if (string.IsNullOrWhiteSpace(detail))
            return null;

        return SensitiveDataSanitizer.SanitizeDiagnosticOutput(detail, maximumLength: 4_000);
    }
}
