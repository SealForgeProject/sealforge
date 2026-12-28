using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Application.Services;

/// <summary>
/// Result of evaluating a NUPKG upload against a signing permission's
/// limit-exceedance policy. <see cref="Error"/> is set only for a hard reject.
/// </summary>
public sealed record NupkgInnerLimitDecision(
    bool AllowHardMaximums,
    bool RequireAdminApproval,
    string? Error,
    NupkgInnerSigningLimits? AppliedLimits = null)
{
    public static NupkgInnerLimitDecision None { get; } = new(false, false, null);
}

/// <summary>
/// Applies one permission's NUPKG inner-signing limit policy before a job is
/// queued. The upload is inspected only when the policy needs it; an allowing
/// permission still goes through the worker's hard safety ceilings.
/// </summary>
public sealed class NupkgInnerLimitPolicyEvaluator(
    NupkgInnerSigningPreflight preflight,
    IRuntimeConfigurationService runtimeConfiguration)
{
    public async Task<NupkgInnerLimitDecision> EvaluateAsync(
        string packagePath,
        ArtifactType innerTypes,
        NupkgInnerLimitPolicy policy,
        CancellationToken cancellationToken = default,
        IReadOnlyList<string>? innerEntries = null,
        SigningAssignment? assignment = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);

        if (innerTypes == 0 && innerEntries is not { Count: > 0 })
            return NupkgInnerLimitDecision.None;

        var hardResolution = NupkgInnerLimitResolution.HardCeilings();
        var hardLimits = hardResolution.Limits;
        if (policy == NupkgInnerLimitPolicy.Allow)
        {
            if (assignment?.RequiresAdminApproval == true)
            {
                // An override job that would wait for administrator approval
                // must be rejected before queueing when it already exceeds the
                // hard technical ceilings; otherwise it can never succeed.
                var allowHardResult = innerEntries is { Count: > 0 }
                    ? await preflight.InspectEntriesAsync(packagePath, innerEntries, hardLimits, cancellationToken)
                    : await preflight.InspectAsync(packagePath, innerTypes, hardLimits, cancellationToken);
                if (!allowHardResult.Success && allowHardResult.Error == NupkgInnerSigningError.LimitExceeded)
                {
                    return new NupkgInnerLimitDecision(
                        AllowHardMaximums: false,
                        RequireAdminApproval: false,
                        Error: allowHardResult.Message ?? "The package exceeds the hard inner-signing ceilings.");
                }
            }

            return new NupkgInnerLimitDecision(
                AllowHardMaximums: true,
                RequireAdminApproval: false,
                Error: null,
                AppliedLimits: hardLimits);
        }

        var configuration = await runtimeConfiguration.RefreshAsync(cancellationToken);
        var effectiveResolution = NupkgInnerLimitResolution.Resolve(configuration, assignment);
        var limits = effectiveResolution.Limits;
        var result = innerEntries is { Count: > 0 }
            ? await preflight.InspectEntriesAsync(packagePath, innerEntries, limits, cancellationToken)
            : await preflight.InspectAsync(packagePath, innerTypes, limits, cancellationToken);

        if (!result.Success && result.Error == NupkgInnerSigningError.LimitExceeded)
        {
            if (policy == NupkgInnerLimitPolicy.Reject)
            {
                return new NupkgInnerLimitDecision(
                    AllowHardMaximums: false,
                    RequireAdminApproval: false,
                    Error: result.Message ?? "The package exceeds the inner-signing limits.");
            }

            // An approval never exceeds the technical ceilings. Check them now
            // so an oversized package is rejected instead of creating a job
            // that waits for an approval it can never use.
            var hardResult = innerEntries is { Count: > 0 }
                ? await preflight.InspectEntriesAsync(packagePath, innerEntries, hardLimits, cancellationToken)
                : await preflight.InspectAsync(packagePath, innerTypes, hardLimits, cancellationToken);
            if (!hardResult.Success)
            {
                return new NupkgInnerLimitDecision(
                    AllowHardMaximums: false,
                    RequireAdminApproval: false,
                    Error: hardResult.Message ?? "The package exceeds the hard inner-signing ceilings.");
            }

            return new NupkgInnerLimitDecision(
                AllowHardMaximums: true,
                RequireAdminApproval: true,
                Error: null,
                AppliedLimits: hardLimits);
        }

        return new NupkgInnerLimitDecision(
            AllowHardMaximums: false,
            RequireAdminApproval: false,
            Error: null,
            AppliedLimits: limits);
    }
}
