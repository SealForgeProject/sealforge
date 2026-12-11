namespace SealForge.Web.Ui;

/// <summary>
/// Keeps browser autocomplete disabled for secret fields. Vendor-specific
/// password-manager opt-outs are intentionally not used.
/// </summary>
public static class PasswordManagerAttributes
{
    public static Dictionary<string, object> Create() => new()
    {
        ["autocomplete"] = "off"
    };
}
