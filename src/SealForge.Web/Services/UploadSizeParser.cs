namespace SealForge.Web.Services;

/// <summary>
/// Parses human-readable upload size strings (e.g., "1024m", "1g", "4096m")
/// to bytes. Enforces a V1 hard cap of 4096 MiB (4 GiB class).
/// Invalid or over-cap values throw <see cref="InvalidOperationException"/>.
/// </summary>
public static class UploadSizeParser
{
    /// <summary>
    /// V1 hard cap in bytes: 4096 MiB.
    /// </summary>
    public const long HardCapBytes = 4096L * 1024 * 1024; // 4_294_967_296

    /// <summary>
    /// Default upload size in bytes: 1024 MiB.
    /// </summary>
    public const long DefaultBytes = 1024L * 1024 * 1024; // 1_073_741_824

    /// <summary>
    /// Parse a human-readable size string to bytes.
    /// Accepted suffixes: k, m, g (case-insensitive).
    /// Plain numbers are treated as bytes.
    /// </summary>
    /// <param name="value">The size string to parse.</param>
    /// <returns>Size in bytes.</returns>
    /// <exception cref="InvalidOperationException">If the value is invalid or exceeds the hard cap.</exception>
    public static long ParseToBytes(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new InvalidOperationException("SEALFORGE_MAX_UPLOAD_SIZE must not be empty.");

        value = value.Trim().ToLowerInvariant();

        long multiplier = 1;
        string numberPart = value;

        if (value.EndsWith("k"))
        {
            multiplier = 1024;
            numberPart = value[..^1];
        }
        else if (value.EndsWith("m"))
        {
            multiplier = 1024 * 1024;
            numberPart = value[..^1];
        }
        else if (value.EndsWith("g"))
        {
            multiplier = 1024L * 1024 * 1024;
            numberPart = value[..^1];
        }

        if (!long.TryParse(numberPart, out var numericValue) || numericValue <= 0)
            throw new InvalidOperationException(
                $"SEALFORGE_MAX_UPLOAD_SIZE '{value}' is not a valid positive integer with optional suffix (k/m/g).");

        long bytes;
        checked
        {
            bytes = numericValue * multiplier;
        }

        if (bytes > HardCapBytes)
            throw new InvalidOperationException(
                $"SEALFORGE_MAX_UPLOAD_SIZE value {value} ({bytes:N0} bytes) exceeds the V1 hard cap of {HardCapBytes:N0} bytes (4096 MiB).");

        return bytes;
    }
}
