namespace SealForge.Application;

/// <summary>
/// Single source of truth for the RFC 3161 timestamp authority URL stored on
/// the active token registration. The value has no default: an empty value is
/// valid to store but blocks signing, so every consumer must treat it as
/// "not configured" rather than substitute a fallback.
/// </summary>
public static class TimestampAuthorityUrl
{
    public const int MaximumLength = RuntimeConfigurationDefaults.TimestampUrlMaximumLength;

    /// <summary>
    /// Trims and validates the value. Empty is allowed and means "not
    /// configured". Anything else must be an absolute http(s) URL without user
    /// information or control characters.
    /// </summary>
    public static string Normalize(string value)
    {
        var text = value.Trim();
        if (text.Length == 0)
            return text;

        if (text.Length > MaximumLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(value),
                value,
                $"The timestamp authority URL must be at most {MaximumLength} characters.");
        }

        if (text.Any(char.IsControl) ||
            !Uri.TryCreate(text, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) ||
            !string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new ArgumentException(
                "The timestamp authority must be an absolute http(s) URL without user information.",
                nameof(value));
        }

        return text;
    }

    /// <summary>
    /// Non-throwing variant for UI paths that surface validation as a message.
    /// </summary>
    public static bool TryNormalize(string? value, out string normalized, out string? error)
    {
        try
        {
            normalized = Normalize(value ?? string.Empty);
            error = null;
            return true;
        }
        catch (ArgumentException exception)
        {
            normalized = string.Empty;
            error = exception.Message;
            return false;
        }
    }
}
