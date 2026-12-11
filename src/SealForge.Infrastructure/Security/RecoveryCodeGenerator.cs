using System.Security.Cryptography;

namespace SealForge.Infrastructure.Security;

/// <summary>
/// Centralized recovery code generator producing the standard XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX format.
/// Each code is 128 bits of entropy (16 random bytes → 32 hex chars), uppercase,
/// hyphen-grouped in 4-char groups (industry standard style).
/// </summary>
public static class RecoveryCodeGenerator
{
    /// <summary>
    /// Generates a single recovery code in the XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX format.
    /// </summary>
    public static string Generate()
    {
        var bytes = new byte[16]; // 32 hex chars = 128 bits
        RandomNumberGenerator.Fill(bytes);
        var hex = Convert.ToHexString(bytes); // uppercase by default
        return string.Join("-", Enumerable.Range(0, 8).Select(i => hex.Substring(i * 4, 4)));
    }

    /// <summary>
    /// Generates a batch of unique recovery codes (one by default).
    /// </summary>
    /// <param name="count">Number of codes to generate (default 1).</param>
    public static List<string> GenerateBatch(int count = 1)
    {
        var codes = new List<string>(count);
        for (int i = 0; i < count; i++)
        {
            codes.Add(Generate());
        }
        return codes;
    }
}
