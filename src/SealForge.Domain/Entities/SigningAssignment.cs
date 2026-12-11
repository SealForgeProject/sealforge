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
    public NupkgInnerLimitPolicy NupkgInnerLimitPolicy { get; private set; } = NupkgInnerLimitPolicy.Reject;
    public DateTimeOffset CreatedAt { get; private set; }

    public ApiClient? ApiClient { get; private set; }

    private SigningAssignment() { } // EF Core

    public SigningAssignment(string name)
    {
        Id = Guid.NewGuid();
        Name = name;
        CreatedAt = DateTimeOffset.UtcNow;
    }

    public void Configure(
        string name,
        Guid? userId,
        Guid? apiClientId,
        Guid tokenCertificateId,
        bool enabled,
        bool requiresAdminApproval = false,
        NupkgInnerLimitPolicy? nupkgInnerLimitPolicy = null)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Assignment name is required.", nameof(name));

        var hasUser = userId.HasValue && userId.Value != Guid.Empty;
        var hasApiClient = apiClientId.HasValue && apiClientId.Value != Guid.Empty;
        if (hasUser == hasApiClient)
            throw new ArgumentException("Exactly one user or API client must be assigned.");

        if (tokenCertificateId == Guid.Empty)
            throw new ArgumentException("An enrolled certificate is required.", nameof(tokenCertificateId));
        Name = name.Trim();
        UserId = hasUser ? userId : null;
        ApiClientId = hasApiClient ? apiClientId : null;
        TokenCertificateId = tokenCertificateId;
        Enabled = enabled;
        RequiresAdminApproval = requiresAdminApproval;
        NupkgInnerLimitPolicy = nupkgInnerLimitPolicy ?? NupkgInnerLimitPolicy;
        Revision = Guid.NewGuid();
    }
}
