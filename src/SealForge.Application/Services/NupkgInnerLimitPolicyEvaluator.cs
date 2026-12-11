using SealForge.Application.Interfaces;
using SealForge.Domain.Enums;

namespace SealForge.Application.Services;

/// <summary>
/// Result of evaluating a NUPKG upload against a signing permission's
/// limit-exceedance policy. <see cref="Error"/> is set only for a hard reject.
/// </summary>
public sealed record NupkgInnerLimitDecision(
    bool AllowHardMaximums,
    bool RequireAdminApproval,
    string? Error)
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
        IReadOnlyList<string>? innerEntries = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);

        if (innerTypes == 0 && innerEntries is not { Count: > 0 })
            return NupkgInnerLimitDecision.None;

        if (policy == NupkgInnerLimitPolicy.Allow)
            return new NupkgInnerLimitDecision(
                AllowHardMaximums: true,
                RequireAdminApproval: false,
                Error: null);

        var configuration = await runtimeConfiguration.RefreshAsync(cancellationToken);
        var limits = RuntimeConfigurationDefaults.CreateNupkgInnerLimits(configuration);
        var result = innerEntries is { Count: > 0 }
            ? await preflight.InspectEntriesAsync(packagePath, innerEntries, limits, cancellationToken)
            : await preflight.InspectAsync(packagePath, innerTypes, limits, cancellationToken);

        if (result.Success || result.Error != NupkgInnerSigningError.LimitExceeded)
            return NupkgInnerLimitDecision.None;

        return policy switch
        {
            NupkgInnerLimitPolicy.Reject => new NupkgInnerLimitDecision(
                AllowHardMaximums: false,
                RequireAdminApproval: false,
                Error: result.Message ?? "The package exceeds the inner-signing limits."),
            NupkgInnerLimitPolicy.RequireAdminApproval => new NupkgInnerLimitDecision(
                AllowHardMaximums: true,
                RequireAdminApproval: true,
                Error: null),
            _ => NupkgInnerLimitDecision.None
        };
    }
}
