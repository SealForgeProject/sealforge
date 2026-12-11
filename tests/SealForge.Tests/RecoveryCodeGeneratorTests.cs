using System.Text.RegularExpressions;
using SealForge.Infrastructure.Security;

namespace SealForge.Tests;

public sealed class RecoveryCodeGeneratorTests
{
    // Matches the standard XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX format:
    // 32 uppercase hex digits, hyphen-grouped in 4-char groups, no prefix
    private static readonly Regex FormatPattern = new(
        @"^[0-9A-F]{4}(-[0-9A-F]{4}){7}$",
        RegexOptions.Compiled);

    [Fact]
    public void Generate_ReturnsCodeInStandardFormat()
    {
        var code = RecoveryCodeGenerator.Generate();

        Assert.NotNull(code);
        Assert.Matches(FormatPattern, code);
    }

    [Fact]
    public void Generate_ProducesDifferentCodesOnSubsequentCalls()
    {
        var code1 = RecoveryCodeGenerator.Generate();
        var code2 = RecoveryCodeGenerator.Generate();

        Assert.NotEqual(code1, code2);
    }

    [Fact]
    public void GenerateBatch_DefaultCount_ReturnsOneCode()
    {
        var codes = RecoveryCodeGenerator.GenerateBatch();

        Assert.Single(codes);
    }

    [Fact]
    public void GenerateBatch_AllCodesMatchStandardFormat()
    {
        var codes = RecoveryCodeGenerator.GenerateBatch(10);

        Assert.All(codes, code => Assert.Matches(FormatPattern, code));
    }

    [Fact]
    public void GenerateBatch_AllCodesAreUnique()
    {
        var codes = RecoveryCodeGenerator.GenerateBatch(100);

        var uniqueCount = new HashSet<string>(codes).Count;
        Assert.Equal(100, uniqueCount);
    }
}
