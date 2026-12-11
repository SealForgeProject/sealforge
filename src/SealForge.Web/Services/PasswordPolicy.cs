namespace SealForge.Web.Services;

/// <summary>
/// Shared password validation rules for local account password operations.
/// </summary>
public static class PasswordPolicy
{
    public const int MinimumLength = 12;
    public const int MaxLength = 128;

    public static string? ValidateNewPassword(string? password)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            return "New password is required.";
        }

        var trimmed = password.Trim();
        if (trimmed.Length < MinimumLength)
        {
            return $"Password must be at least {MinimumLength} characters.";
        }

        if (password.Length > MaxLength)
        {
            return $"Password must be at most {MaxLength} characters.";
        }

        return null;
    }
}
