using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>
/// Registration matching for the isolated PKCS#11 status child. The selector
/// must never report a physical token that differs from the registered
/// identity; an absent match is token absence, not a different token.
/// </summary>
public sealed class Pkcs11StatusTokenSelectorTests
{
    private static readonly Pkcs11ExpectedTokenIdentity Registered = new(
        Serial: "SERIAL-7",
        Manufacturer: "Vendor A");

    [Fact]
    public void MatchedIdentity_SelectsRegisteredToken()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            new[]
            {
                new Pkcs11PresentToken(1, true, "SERIAL-1", "Vendor B"),
                new Pkcs11PresentToken(7, true, "SERIAL-7", "Vendor A")
            },
            presentSlotCount: 2,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.Matched, selection.Kind);
        Assert.Equal(1, selection.MatchedIndex);
        Assert.Equal(7UL, selection.FoundSlotId);
    }

    [Fact]
    public void ManufacturerMatch_IsCaseInsensitive()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            new[] { new Pkcs11PresentToken(7, true, "SERIAL-7", "vendor a") },
            presentSlotCount: 1,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.Matched, selection.Kind);
    }

    [Fact]
    public void SerialMatch_IsOrdinal()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            new[] { new Pkcs11PresentToken(7, true, "serial-7", "Vendor A") },
            presentSlotCount: 1,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.DifferentTokenPresent, selection.Kind);
    }

    [Fact]
    public void SameSerialDifferentSlot_IsStillTheRegisteredToken()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            new[] { new Pkcs11PresentToken(9, true, "SERIAL-7", "Vendor A") },
            presentSlotCount: 1,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.Matched, selection.Kind);
        Assert.Equal(9UL, selection.FoundSlotId);
    }

    [Fact]
    public void DuplicateSerialAndManufacturer_IsAmbiguous()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            new[]
            {
                new Pkcs11PresentToken(3, true, "SERIAL-7", "Vendor A"),
                new Pkcs11PresentToken(9, true, "SERIAL-7", "Vendor A")
            },
            presentSlotCount: 2,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.AmbiguousTokenPresent, selection.Kind);
    }

    [Fact]
    public void SameSerialDifferentManufacturer_IsDifferentTokenNotSlotChange()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            new[] { new Pkcs11PresentToken(9, true, "SERIAL-7", "Vendor B") },
            presentSlotCount: 1,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.DifferentTokenPresent, selection.Kind);
    }

    [Fact]
    public void DifferentInitializedToken_NeverFallsBackToIt()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            new[] { new Pkcs11PresentToken(1, true, "SERIAL-1", "Vendor B") },
            presentSlotCount: 1,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.DifferentTokenPresent, selection.Kind);
        Assert.Equal(-1, selection.MatchedIndex);
    }

    [Fact]
    public void MatchingSlotButUninitializedToken_IsNotReportedAsMatch()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            new[] { new Pkcs11PresentToken(7, false, "SERIAL-7", "Vendor A") },
            presentSlotCount: 1,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.NoInitializedToken, selection.Kind);
    }

    [Fact]
    public void NoPresentTokens_ReportsNoTokenPresent()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            Array.Empty<Pkcs11PresentToken>(),
            presentSlotCount: 0,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.NoTokenPresent, selection.Kind);
    }

    [Fact]
    public void PresentSlotsWithoutReadableTokenInfo_ReportsQueryFailure()
    {
        var selection = Pkcs11StatusTokenSelector.Select(
            Array.Empty<Pkcs11PresentToken>(),
            presentSlotCount: 1,
            Registered);

        Assert.Equal(Pkcs11TokenSelectionKind.TokenQueryFailed, selection.Kind);
    }
}
