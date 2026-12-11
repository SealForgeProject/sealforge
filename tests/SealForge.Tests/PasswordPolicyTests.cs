using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class PasswordPolicyTests
{
    [Fact]
    public void ValidateNewPassword_Null_ReturnsRequiredError()
    {
        var error = PasswordPolicy.ValidateNewPassword(null);
        Assert.Equal("New password is required.", error);
    }

    [Fact]
    public void ValidateNewPassword_Empty_ReturnsRequiredError()
    {
        var error = PasswordPolicy.ValidateNewPassword("");
        Assert.Equal("New password is required.", error);
    }

    [Fact]
    public void ValidateNewPassword_WhitespaceOnly_ReturnsRequiredError()
    {
        var error = PasswordPolicy.ValidateNewPassword("            ");
        Assert.Equal("New password is required.", error);
    }

    [Fact]
    public void ValidateNewPassword_TooShort_ReturnsMinLengthError()
    {
        var error = PasswordPolicy.ValidateNewPassword("short");
        Assert.Equal($"Password must be at least {PasswordPolicy.MinimumLength} characters.", error);
    }

    [Fact]
    public void ValidateNewPassword_WhitespacePaddedTooShort_ReturnsMinLengthError()
    {
        var error = PasswordPolicy.ValidateNewPassword("   abc   ");
        Assert.Equal($"Password must be at least {PasswordPolicy.MinimumLength} characters.", error);
    }

    [Fact]
    public void ValidateNewPassword_ExactlyMinimum_ReturnsNull()
    {
        var error = PasswordPolicy.ValidateNewPassword("123456789012");
        Assert.Null(error);
    }

    [Fact]
    public void ValidateNewPassword_WhitespacePaddedValid_ReturnsNull()
    {
        var error = PasswordPolicy.ValidateNewPassword("   123456789012   ");
        Assert.Null(error);
    }

    [Fact]
    public void ValidateNewPassword_TooLong_ReturnsMaxLengthError()
    {
        var password = new string('x', 129);
        var error = PasswordPolicy.ValidateNewPassword(password);
        Assert.Equal($"Password must be at most {PasswordPolicy.MaxLength} characters.", error);
    }

    [Fact]
    public void ValidateNewPassword_ExactlyMaxLength_ReturnsNull()
    {
        var password = new string('x', 128);
        var error = PasswordPolicy.ValidateNewPassword(password);
        Assert.Null(error);
    }

    [Fact]
    public void ValidateNewPassword_ValidNormal_ReturnsNull()
    {
        var error = PasswordPolicy.ValidateNewPassword("mySecurePassword123");
        Assert.Null(error);
    }

    [Fact]
    public void ValidateNewPassword_ExactlyEleven_ReturnsMinLengthError()
    {
        var error = PasswordPolicy.ValidateNewPassword("12345678901");
        Assert.Equal($"Password must be at least {PasswordPolicy.MinimumLength} characters.", error);
    }
}
