using System.Text.RegularExpressions;

namespace SealForge.Domain.Security;

/// <summary>
/// Shared sanitizer for sensitive data patterns across the domain.
/// Prevents passwords, API keys, recovery/setup codes, TOTP/bind/token secrets,
/// PINs, private keys, file contents, request bodies, and command-line secrets
/// (e.g., --storepass) from being persisted in audit logs, job events, or
/// failure reasons.
/// </summary>
public static partial class SensitiveDataSanitizer
{
    /// <summary>
    /// Sanitizes the input by replacing known sensitive patterns with [REDACTED].
    /// Returns an empty string if input is null or whitespace.
    /// </summary>
    public static string Sanitize(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return string.Empty;

        var result = SensitivePatternRegex().Replace(input, "[REDACTED]");
        return result;
    }

    /// <summary>
    /// Sanitizes the input, returning null if the input was null.
    /// </summary>
    public static string? SanitizeNullable(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return input;

        return SensitivePatternRegex().Replace(input, "[REDACTED]");
    }

    /// <summary>
    /// Sanitizes subprocess diagnostics before they are retained as failure detail.
    /// This additionally removes absolute file paths, which can disclose tenant,
    /// host, or deployment information even when they do not contain a secret.
    /// </summary>
    public static string SanitizeDiagnosticOutput(string? input, int maximumLength = 2_000)
    {
        if (maximumLength < 1)
            throw new ArgumentOutOfRangeException(nameof(maximumLength));

        if (string.IsNullOrWhiteSpace(input))
            return "No diagnostic output was provided.";

        var result = SensitivePatternRegex().Replace(input.Trim(), "[REDACTED]");
        result = CertificateIdentityRegex().Replace(result, "[REDACTED_CERTIFICATE_IDENTITY]");
        result = EmailAddressRegex().Replace(result, "[REDACTED_EMAIL]");
        result = FileUriPathRegex().Replace(result, "file:[REDACTED_PATH]");
        result = WindowsAbsolutePathRegex().Replace(result, "[REDACTED_PATH]");
        result = UncPathRegex().Replace(result, "[REDACTED_PATH]");
        result = UnixAbsolutePathRegex().Replace(result, "[REDACTED_PATH]");

        return result.Length > maximumLength
            ? result[..maximumLength] + "..."
            : result;
    }

    [GeneratedRegex(
        @"""?(password|apiKey|api_key|apikey|recoveryCode|setupCode|totpSecret|bindSecret|plaintextCode|tokenPin|token_pin|pin|secret|privateKey|fileContent|requestBody)""?\s*[=:]\s*""?[^""\s,;}\]]+""?|--storepass[= ]\s*\S+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex SensitivePatternRegex();

    [GeneratedRegex(
        @"^\s*(?:subject|issuer|signer(?:\s+certificate)?|certificate\s+(?:subject|issuer))\s*:\s*.+$",
        RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled)]
    private static partial Regex CertificateIdentityRegex();

    [GeneratedRegex(
        @"[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}",
        RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex EmailAddressRegex();

    [GeneratedRegex(@"file:/(?:[^\s""'<>|\\]+)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex FileUriPathRegex();

    [GeneratedRegex(@"(?<!\w)[A-Za-z]:[\\/](?:[^\s""'<>|]+)", RegexOptions.Compiled)]
    private static partial Regex WindowsAbsolutePathRegex();

    [GeneratedRegex(@"(?<!\\)\\\\[^\s""'<>|]+", RegexOptions.Compiled)]
    private static partial Regex UncPathRegex();

    [GeneratedRegex(@"(?<![:\w/])/(?:[^\s""'<>|\\]+)", RegexOptions.Compiled)]
    private static partial Regex UnixAbsolutePathRegex();
}
