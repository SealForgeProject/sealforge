using Microsoft.Extensions.Localization;

namespace SealForge.Web.Ui;

/// <summary>
/// Controls how long the worker keeps the provisioned token PIN.
/// The database stores this as two policy booleans; a registration can never
/// be both single-use and restart-persistent.
/// </summary>
public enum PinPersistenceMode
{
    WorkerSession,
    OneJob,
    AcrossRestarts
}

public static class PinPersistenceModeText
{
    public static string Label(
        PinPersistenceMode mode,
        IStringLocalizer<SharedResource> localizer) => mode switch
    {
        PinPersistenceMode.OneJob => localizer["AdminTokens.PinMode.OneJob"].Value,
        PinPersistenceMode.AcrossRestarts => localizer["AdminTokens.PinMode.AcrossRestarts"].Value,
        _ => localizer["AdminTokens.PinMode.WorkerSession"].Value
    };

    public static string Description(
        PinPersistenceMode mode,
        IStringLocalizer<SharedResource> localizer) => mode switch
    {
        PinPersistenceMode.OneJob => localizer["AdminTokens.PinMode.OneJobDescription"].Value,
        PinPersistenceMode.AcrossRestarts =>
            localizer["AdminTokens.PinMode.AcrossRestartsDescription"].Value,
        _ => localizer["AdminTokens.PinMode.WorkerSessionDescription"].Value
    };

    public static PinPersistenceMode FromPolicy(bool pinPersist, bool pinSingleUse) =>
        pinPersist
            ? PinPersistenceMode.AcrossRestarts
            : pinSingleUse
                ? PinPersistenceMode.OneJob
                : PinPersistenceMode.WorkerSession;
}
