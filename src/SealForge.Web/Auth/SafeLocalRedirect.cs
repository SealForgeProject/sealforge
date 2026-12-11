namespace SealForge.Web.Auth;

/// <summary>
/// Validates post-login destinations. Only local application paths are allowed;
/// absolute URLs, protocol-relative URLs and backslash variants are rejected.
/// </summary>
public static class SafeLocalRedirect
{
    public static string Resolve(string? destination, string fallback = "/")
    {
        if (string.IsNullOrWhiteSpace(destination))
            return fallback;

        var value = destination.Trim();
        if (value.Length == 0 || value[0] != '/' || value.Contains('\\', StringComparison.Ordinal))
            return fallback;
        if (value.Length > 1 && value[1] == '/')
            return fallback;
        if (value.Any(character => character < 0x20 || character == 0x7F))
            return fallback;

        return value;
    }
}
