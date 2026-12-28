using SealForge.Application.Interfaces;

namespace SealForge.Web.Ui;

/// <summary>
/// One entry in the rate-limit "Limit Kind" filter. A null kind is the
/// "All kinds" option, so clearing the filter and choosing that option agree.
/// </summary>
public sealed record LimitKindOption(RateLimitKind? Kind, string Label)
{
    public static LimitKindOption All { get; } = new(null, "All kinds");

    public static IReadOnlyList<LimitKindOption> Options { get; } =
    [
        All,
        new(RateLimitKind.LoginIp, "Login · IP"),
        new(RateLimitKind.LoginUsername, "Login · Username"),
        new(RateLimitKind.PasswordResetConsume, "Password Reset · Code use"),
        new(RateLimitKind.PasswordResetGenerate, "Password Reset · Code creation"),
        new(RateLimitKind.ApiClientTraffic, "API Client · Requests"),
    ];

    public static string LabelKeyFor(RateLimitKind? kind) => kind switch
    {
        null => "AdminLoginLimit.Kind.AllKinds",
        RateLimitKind.LoginIp => "AdminLoginLimit.Kind.LoginIp",
        RateLimitKind.LoginUsername => "AdminLoginLimit.Kind.LoginUsername",
        RateLimitKind.PasswordResetConsume => "AdminLoginLimit.Kind.PasswordResetConsume",
        RateLimitKind.PasswordResetGenerate => "AdminLoginLimit.Kind.PasswordResetGenerate",
        RateLimitKind.ApiClientTraffic => "AdminLoginLimit.Kind.ApiClientTraffic",
        _ => "Common.Unknown"
    };
}
