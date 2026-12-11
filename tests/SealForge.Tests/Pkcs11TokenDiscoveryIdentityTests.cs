using SealForge.Application.Dtos;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>
/// The discovery inventory must keep the same identity contract the signing
/// path uses: module + serial + manufacturer. Hiding a second candidate would
/// make the Admin UI report a token that is not the one that would be selected.
/// </summary>
public sealed class Pkcs11TokenDiscoveryIdentityTests
{
    [Fact]
    public void SameSerialInDifferentModules_IsNotDeduplicated()
    {
        var tokens = new[]
        {
            Token("/usr/lib/pkcs11/vendor-a.so", "SERIAL-7"),
            Token("/usr/lib/pkcs11/vendor-b.so", "SERIAL-7")
        };

        var result = Pkcs11TokenSlotScanner.DeduplicateTokens(tokens);

        Assert.Equal(2, result.Count);
    }

    [Fact]
    public void SerialComparison_IsCaseSensitive()
    {
        var tokens = new[]
        {
            Token("/usr/lib/pkcs11/vendor-a.so", "SERIAL-7"),
            Token("/usr/lib/pkcs11/vendor-a.so", "serial-7")
        };

        var result = Pkcs11TokenSlotScanner.DeduplicateTokens(tokens);

        Assert.Equal(2, result.Count);
    }

    [Fact]
    public void ExactIdentity_IsDeduplicatedOnce()
    {
        var tokens = new[]
        {
            Token("/usr/lib/pkcs11/vendor-a.so", "SERIAL-7"),
            Token("/usr/lib/pkcs11/vendor-a.so", "SERIAL-7")
        };

        var result = Pkcs11TokenSlotScanner.DeduplicateTokens(tokens);

        Assert.Single(result);
    }

    [Fact]
    public void LabelFallback_IsScopedToTheModule()
    {
        var tokens = new[]
        {
            Token("/usr/lib/pkcs11/vendor-a.so", serial: null),
            Token("/usr/lib/pkcs11/vendor-b.so", serial: null)
        };

        var result = Pkcs11TokenSlotScanner.DeduplicateTokens(tokens);

        Assert.Equal(2, result.Count);
    }

    private static TokenSlotInfo Token(string module, string? serial) =>
        new(7, "Test token", serial, "Vendor A", module, TokenSlotStatus.Operable);
}
