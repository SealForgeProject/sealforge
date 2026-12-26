using SealForge.Domain.Enums;

namespace SealForge.Domain.Entities;

/// <summary>
/// Links an API client or user to a specific signing profile/assignment.
/// </summary>
public class SigningAssignment
{
    public Guid Id { get; private set; }
    public string Name { get; private set; } = null!;
    public Guid? ApiClientId { get; private set; }
    public Guid? UserId { get; private set; }
    public Guid TokenCertificateId { get; private set; }
    public TokenCertificate TokenCertificate { get; private set; } = null!;
    public Guid Revision { get; private set; } = Guid.NewGuid();
    public bool Enabled { get; private set; } = true;
    public bool RequiresAdminApproval { get; private set; }
    /// <summary>
    /// Opt-in capability for VSTO ClickOnce manifest signing. Disabled by
    /// default and only valid for an RSA code-signing certificate.
    /// </summary>
    public bool SupportsVsto { get; private set; }
    public NupkgInnerLimitPolicy NupkgInnerLimitPolicy { get; private set; } = NupkgInnerLimitPolicy.Reject;
    public int? NupkgInnerMaxEntries { get; private set; }
    public int? NupkgInnerMaxTargets { get; private set; }
    public int? NupkgInnerMaxEntryMiB { get; private set; }
    public int? NupkgInnerMaxTotalMiB { get; private set; }
    /// <summary>
    /// Concurrency token for all permission edits. Numeric threshold edits keep
    /// <see cref="Revision"/> unchanged so queued jobs stay authorized, while
    /// this version still detects concurrent updates to the same row.
    /// </summary>
    public int ConfigurationVersion { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    public ApiClient? ApiClient { get; private set; }

    private SigningAssignment() { } // EF Core

    public SigningAssignment(string name)
    {
        Id = Guid.NewGuid();
        Name = name;
        CreatedAt = DateTimeOffset.UtcNow;
    }

    public NupkgInnerLimitOverrides GetNupkgInnerLimitOverrides() =>
        new(NupkgInnerMaxEntries, NupkgInnerMaxTargets, NupkgInnerMaxEntryMiB, NupkgInnerMaxTotalMiB);

    public void Configure(
        string name,
        Guid? userId,
        Guid? apiClientId,
        Guid tokenCertificateId,
        bool enabled,
        bool requiresAdminApproval = false,
        NupkgInnerLimitPolicy? nupkgInnerLimitPolicy = null,
        NupkgInnerLimitOverrides? nupkgInnerLimitOverrides = null,
        bool? supportsVsto = null)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Assignment name is required.", nameof(name));

        var hasUser = userId.HasValue && userId.Value != Guid.Empty;
        var hasApiClient = apiClientId.HasValue && apiClientId.Value != Guid.Empty;
        if (hasUser == hasApiClient)
            throw new ArgumentException("Exactly one user or API client must be assigned.");

        if (tokenCertificateId == Guid.Empty)
            throw new ArgumentException("An enrolled certificate is required.", nameof(tokenCertificateId));

        if (nupkgInnerLimitOverrides?.Validate() is { } limitError)
            throw new ArgumentOutOfRangeException(nameof(nupkgInnerLimitOverrides), limitError);

        var nextName = name.Trim();
        var nextUserId = hasUser ? userId : null;
        var nextApiClientId = hasApiClient ? apiClientId : null;
        var nextPolicy = nupkgInnerLimitPolicy ?? NupkgInnerLimitPolicy;
        var nextSupportsVsto = supportsVsto ?? SupportsVsto;

        // A permission transferred to another principal must not silently carry
        // the previous owner's custom thresholds. Disable/enable and token
        // migration keep the same principal and preserve them.
        var principalChanged = (UserId.HasValue || ApiClientId.HasValue) &&
            (UserId != nextUserId || ApiClientId != nextApiClientId);
        if (principalChanged)
            nupkgInnerLimitOverrides = NupkgInnerLimitOverrides.Empty;

        var authorizationChanged = !string.Equals(Name, nextName, StringComparison.Ordinal) ||
            UserId != nextUserId ||
            ApiClientId != nextApiClientId ||
            TokenCertificateId != tokenCertificateId ||
            Enabled != enabled ||
            RequiresAdminApproval != requiresAdminApproval ||
            NupkgInnerLimitPolicy != nextPolicy ||
            SupportsVsto != nextSupportsVsto;
        var previousOverrides = GetNupkgInnerLimitOverrides();

        Name = nextName;
        UserId = nextUserId;
        ApiClientId = nextApiClientId;
        TokenCertificateId = tokenCertificateId;
        Enabled = enabled;
        RequiresAdminApproval = requiresAdminApproval;
        SupportsVsto = nextSupportsVsto;
        NupkgInnerLimitPolicy = nextPolicy;
        if (nupkgInnerLimitOverrides is not null)
        {
            NupkgInnerMaxEntries = nupkgInnerLimitOverrides.MaxEntries;
            NupkgInnerMaxTargets = nupkgInnerLimitOverrides.MaxTargets;
            NupkgInnerMaxEntryMiB = nupkgInnerLimitOverrides.MaxEntryMiB;
            NupkgInnerMaxTotalMiB = nupkgInnerLimitOverrides.MaxTotalMiB;
        }

        var limitsChanged = previousOverrides != GetNupkgInnerLimitOverrides();
        // Only a numeric threshold change leaves the authorization revision
        // intact. Every other edit (including a reactivation/token-migration
        // bump with identical fields) rotates authority as before.
        if (authorizationChanged || !limitsChanged)
            Revision = Guid.NewGuid();
        ConfigurationVersion++;
    }
}
