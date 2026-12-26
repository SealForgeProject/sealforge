using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Application.Interfaces;

public sealed record SigningAssignmentChange(
    string Name,
    Guid? UserId,
    Guid? ApiClientId,
    Guid TokenCertificateId,
    bool Enabled,
    bool RequiresAdminApproval = false,
    NupkgInnerLimitPolicy NupkgInnerLimitPolicy = NupkgInnerLimitPolicy.Reject,
    NupkgInnerLimitOverrides? NupkgInnerLimitOverrides = null,
    bool SupportsVsto = false);

public sealed record SigningAssignmentManagementResult(
    bool Succeeded,
    bool Changed,
    Guid? AssignmentId,
    string? Error)
{
    public static SigningAssignmentManagementResult Success(Guid assignmentId, bool changed) =>
        new(true, changed, assignmentId, null);

    public static SigningAssignmentManagementResult Failure(string error) =>
        new(false, false, null, error);
}

public interface ISigningAssignmentManagementService
{
    Task<SigningAssignmentManagementResult> CreateAsync(
        SigningAssignmentChange change,
        CancellationToken cancellationToken = default);

    Task<SigningAssignmentManagementResult> UpdateAsync(
        Guid assignmentId,
        SigningAssignmentChange change,
        CancellationToken cancellationToken = default);

    Task<SigningAssignmentManagementResult> SetEnabledAsync(
        Guid assignmentId,
        bool enabled,
        CancellationToken cancellationToken = default);

    Task<SigningAssignmentManagementResult> DeleteAsync(
        Guid assignmentId,
        CancellationToken cancellationToken = default);
}
