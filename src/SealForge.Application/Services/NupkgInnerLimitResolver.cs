using SealForge.Domain.Entities;

namespace SealForge.Application.Services;

public enum NupkgInnerLimitSource
{
    System,
    Permission,
    HardCeiling
}

public sealed record NupkgInnerLimitValue(int Value, NupkgInnerLimitSource Source);

public sealed record NupkgInnerLimitResolution(
    NupkgInnerLimitValue MaxEntries,
    NupkgInnerLimitValue MaxTargets,
    NupkgInnerLimitValue MaxEntryMiB,
    NupkgInnerLimitValue MaxTotalMiB)
{
    public int CustomizedCount =>
        (MaxEntries.Source == NupkgInnerLimitSource.Permission ? 1 : 0) +
        (MaxTargets.Source == NupkgInnerLimitSource.Permission ? 1 : 0) +
        (MaxEntryMiB.Source == NupkgInnerLimitSource.Permission ? 1 : 0) +
        (MaxTotalMiB.Source == NupkgInnerLimitSource.Permission ? 1 : 0);

    public NupkgInnerSigningLimits Limits => new(
        MaxEntries.Value,
        MaxTargets.Value,
        MaxEntryMiB.Value * 1024L * 1024L,
        MaxTotalMiB.Value * 1024L * 1024L);

    public static NupkgInnerLimitResolution Resolve(
        RuntimeConfigurationSnapshot runtime,
        SigningAssignment? assignment) =>
        Resolve(runtime, assignment?.GetNupkgInnerLimitOverrides());

    public static NupkgInnerLimitResolution Resolve(
        RuntimeConfigurationSnapshot runtime,
        NupkgInnerLimitOverrides? overrides)
    {
        ArgumentNullException.ThrowIfNull(runtime);

        static NupkgInnerLimitValue Field(
            int? permissionOverride,
            int systemValue,
            int minimum,
            int maximum)
        {
            if (permissionOverride is int custom)
                return new NupkgInnerLimitValue(Math.Clamp(custom, minimum, maximum), NupkgInnerLimitSource.Permission);
            return new NupkgInnerLimitValue(Math.Clamp(systemValue, minimum, maximum), NupkgInnerLimitSource.System);
        }

        return new NupkgInnerLimitResolution(
            Field(
                overrides?.MaxEntries,
                runtime.NupkgInnerMaxEntries,
                RuntimeConfigurationDefaults.NupkgInnerMaxEntriesMinimum,
                RuntimeConfigurationDefaults.NupkgInnerMaxEntriesMaximum),
            Field(
                overrides?.MaxTargets,
                runtime.NupkgInnerMaxTargets,
                RuntimeConfigurationDefaults.NupkgInnerMaxTargetsMinimum,
                RuntimeConfigurationDefaults.NupkgInnerMaxTargetsMaximum),
            Field(
                overrides?.MaxEntryMiB,
                runtime.NupkgInnerMaxEntryMiB,
                RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBMinimum,
                RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBMaximum),
            Field(
                overrides?.MaxTotalMiB,
                runtime.NupkgInnerMaxTotalMiB,
                RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBMinimum,
                RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBMaximum));
    }

    public static NupkgInnerLimitResolution HardCeilings() => new(
        new NupkgInnerLimitValue(
            RuntimeConfigurationDefaults.NupkgInnerMaxEntriesMaximum,
            NupkgInnerLimitSource.HardCeiling),
        new NupkgInnerLimitValue(
            RuntimeConfigurationDefaults.NupkgInnerMaxTargetsMaximum,
            NupkgInnerLimitSource.HardCeiling),
        new NupkgInnerLimitValue(
            RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBMaximum,
            NupkgInnerLimitSource.HardCeiling),
        new NupkgInnerLimitValue(
            RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBMaximum,
            NupkgInnerLimitSource.HardCeiling));
}
