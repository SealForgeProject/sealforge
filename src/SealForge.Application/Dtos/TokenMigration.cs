namespace SealForge.Application.Dtos;

/// <summary>Explicit migration paths; Add Token remains a separate flow.</summary>
public enum TokenMigrationMode
{
    NewToken,
    CurrentTokenCertificates
}

public sealed record TokenMigrationSettings(
    string TimestampUrl, bool PinPersist, bool PinSingleUse = false);

/// <summary>The currently registered token, shown even when it is not attached.</summary>
public sealed record TokenMigrationSource(
    Guid RegistrationId,
    ulong SlotId,
    string Label,
    string Serial,
    string Manufacturer,
    string ModulePath,
    string TimestampUrl,
    bool PinPersist,
    bool? Attached);

/// <summary>A token candidate read from the worker discovery scan.</summary>
public sealed record TokenMigrationTarget(
    ulong SlotId,
    string? Label,
    string? Serial,
    string? Manufacturer,
    string SourceLib);

/// <summary>Permission counts and principal names for one old certificate.</summary>
public sealed record TokenMigrationAssignmentSummary(
    int EnabledCount,
    int DisabledCount,
    IReadOnlyList<string> EnabledPrincipals,
    IReadOnlyList<string> DisabledPrincipals)
{
    public int TotalCount => EnabledCount + DisabledCount;
}

/// <summary>A known certificate that may need an explicit target mapping.</summary>
public sealed record TokenMigrationOldCertificate(
    Guid CertificateId,
    string Label,
    string Thumbprint,
    string Fingerprint,
    string KeyId,
    bool IsRetired,
    TokenMigrationAssignmentSummary Assignments);

/// <summary>A certificate found on the target token in the current scan.</summary>
public sealed record TokenMigrationNewCertificate(
    string Label,
    string Thumbprint,
    string Fingerprint,
    string KeyId,
    bool Eligible,
    string? IneligibleReason);

/// <summary>Explicit old-to-new choice. New certificates are identified by fingerprint.</summary>
public sealed record TokenCertificateMapping(
    Guid OldCertificateId,
    string NewCertificateFingerprint);

/// <summary>Assignment identity and revision used to detect concurrent changes.</summary>
public sealed record TokenMigrationAssignmentRevision(Guid AssignmentId, Guid Revision);

/// <summary>Immutable preview evidence. Commit must re-scan and match it.</summary>
public sealed record TokenMigrationSnapshot(
    Guid SourceRegistrationId,
    IReadOnlyList<string> SourceCertificateFingerprints,
    IReadOnlyList<TokenMigrationAssignmentRevision> Assignments,
    IReadOnlyList<string> TargetCertificateFingerprints,
    TokenMigrationTarget Target,
    IReadOnlyList<string>? RetiredCertificateFingerprints = null);

public sealed record TokenMigrationPreview(
    TokenMigrationMode Mode,
    TokenMigrationSource Source,
    TokenMigrationTarget Target,
    IReadOnlyList<TokenMigrationOldCertificate> OldCertificates,
    IReadOnlyList<TokenMigrationNewCertificate> NewCertificates,
    IReadOnlyList<string> UnchangedFingerprints,
    IReadOnlyList<string> MissingFingerprints,
    IReadOnlyList<string> ReactivatableFingerprints,
    TokenMigrationSnapshot Snapshot,
    string? BlockingReason);

public sealed record TokenMigrationPreviewResult(
    bool Succeeded,
    TokenMigrationPreview? Preview,
    string? Error)
{
    public static TokenMigrationPreviewResult Success(TokenMigrationPreview preview) =>
        new(true, preview, null);

    public static TokenMigrationPreviewResult Failure(string error) =>
        new(false, null, error);
}

public sealed record TokenCurrentCertificateCommitRequest(
    Guid SourceRegistrationId,
    IReadOnlyList<TokenCertificateMapping> Mappings,
    IReadOnlyList<string> ReactivateFingerprints,
    TokenMigrationSnapshot Snapshot);

public sealed record TokenNewTokenCommitRequest(
    Guid SourceRegistrationId,
    TokenMigrationTarget Target,
    TokenMigrationSettings Settings,
    EncryptedPinBlob EncryptedPin,
    IReadOnlyList<TokenCertificateMapping> Mappings,
    TokenMigrationSnapshot Snapshot);
