namespace SealForge.Domain.Enums;

/// <summary>
/// Per-permission behavior when a NuGet inner-signing limit is exceeded.
/// </summary>
public enum NupkgInnerLimitPolicy
{
    /// <summary>Reject the upload with the limit error.</summary>
    Reject = 0,

    /// <summary>Hold the job for administrator approval; approval permits the override.</summary>
    RequireAdminApproval = 1,

    /// <summary>Allow the known principal to use the hard safety ceilings.</summary>
    Allow = 2
}
