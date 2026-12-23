namespace SealForge.Domain.Entities;

/// <summary>
/// Optional per-permission NUPKG inner-signing thresholds. Null fields inherit
/// the current runtime setting; values are validated against the hard ceilings.
/// </summary>
public sealed record NupkgInnerLimitOverrides(
    int? MaxEntries = null,
    int? MaxTargets = null,
    int? MaxEntryMiB = null,
    int? MaxTotalMiB = null)
{
    public const int MaxEntriesMinimum = 100;
    public const int MaxEntriesMaximum = 65_534;
    public const int MaxTargetsMinimum = 1;
    public const int MaxTargetsMaximum = SigningJob.MaxNupkgInnerEntries;
    public const int MaxEntryMiBMinimum = 1;
    public const int MaxEntryMiBMaximum = 2048;
    public const int MaxTotalMiBMinimum = 1;
    public const int MaxTotalMiBMaximum = 4096;

    public static NupkgInnerLimitOverrides Empty { get; } = new();

    public int CustomizedCount =>
        (MaxEntries.HasValue ? 1 : 0) +
        (MaxTargets.HasValue ? 1 : 0) +
        (MaxEntryMiB.HasValue ? 1 : 0) +
        (MaxTotalMiB.HasValue ? 1 : 0);

    public string? Validate()
    {
        if (MaxEntries is < MaxEntriesMinimum or > MaxEntriesMaximum)
            return $"The NUPKG entry limit must be between {MaxEntriesMinimum} and {MaxEntriesMaximum}.";
        if (MaxTargets is < MaxTargetsMinimum or > MaxTargetsMaximum)
            return $"The NUPKG selected-file limit must be between {MaxTargetsMinimum} and {MaxTargetsMaximum}.";
        if (MaxEntryMiB is < MaxEntryMiBMinimum or > MaxEntryMiBMaximum)
            return $"The NUPKG per-file limit must be between {MaxEntryMiBMinimum} and {MaxEntryMiBMaximum} MiB.";
        if (MaxTotalMiB is < MaxTotalMiBMinimum or > MaxTotalMiBMaximum)
            return $"The NUPKG total limit must be between {MaxTotalMiBMinimum} and {MaxTotalMiBMaximum} MiB.";
        return null;
    }
}
