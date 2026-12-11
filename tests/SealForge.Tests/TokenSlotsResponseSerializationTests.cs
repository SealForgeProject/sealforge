using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using SealForge.Application.Dtos;

namespace SealForge.Tests;

/// <summary>
/// Verifies the TokenSlotsResponse DTO serialization contract:
/// backward compatibility, bounded enum emission, and sanitization.
/// </summary>
public sealed class TokenSlotsResponseSerializationTests
{
    private static readonly JsonSerializerOptions WebOptions = new(JsonSerializerDefaults.Web);

    [Fact]
    public void OldJson_WithoutPcscDiagnosticField_DeserializesWithNullDiagnostic()
    {
        const string json = """
        {
          "tokens": [],
          "loadedLibraries": [],
          "checkedAtUtc": "2026-08-08T00:00:00+00:00"
        }
        """;

        var response = JsonSerializer.Deserialize<TokenSlotsResponse>(json, WebOptions);

        Assert.NotNull(response);
        Assert.Null(response!.PcscDiagnostic);
    }

    [Fact]
    public void NewJson_WithValidPcscDiagnostic_RoundTrips()
    {
        var response = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.Reachable);

        var json = JsonSerializer.Serialize(response, WebOptions);
        var deserialized = JsonSerializer.Deserialize<TokenSlotsResponse>(json, WebOptions);

        Assert.NotNull(deserialized);
        Assert.Equal(PcscDiagnosticStatus.Reachable, deserialized!.PcscDiagnostic);
    }

    [Fact]
    public void NullPcscDiagnostic_OmittedFromJson()
    {
        var response = new TokenSlotsResponse(
            Tokens: Array.Empty<TokenSlotInfo>(),
            LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: null);

        var json = JsonSerializer.Serialize(response, WebOptions);

        Assert.DoesNotContain("pcscDiagnostic", json);
    }

    [Fact]
    public void AllDefinedEnumValues_SerializeAsStrings()
    {
        foreach (var value in Enum.GetValues<PcscDiagnosticStatus>())
        {
            var response = new TokenSlotsResponse(
                Tokens: Array.Empty<TokenSlotInfo>(),
                LoadedLibraries: Array.Empty<Pkcs11LibraryInventory>(),
                CheckedAtUtc: DateTimeOffset.UtcNow,
                PcscDiagnostic: value);

            var json = JsonSerializer.Serialize(response, WebOptions);
            var node = JsonNode.Parse(json)!.AsObject();

            Assert.True(node.ContainsKey("pcscDiagnostic"));
            var serialized = node["pcscDiagnostic"]!.GetValue<string>();

            // Must be a defined enum name, never a raw path/errno/exception
            Assert.NotNull(serialized);
            Assert.True(Enum.IsDefined(typeof(PcscDiagnosticStatus), serialized),
                $"Value '{serialized}' for {value} is not a defined enum name");
            Assert.DoesNotContain("/", serialized);
            Assert.DoesNotContain("errno", serialized, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("exception", serialized, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void UnknownIntegerValue_DoesNotCrashDeserialization()
    {
        // Future-proof: older clients should survive new enum values
        const string json = """
        {
          "tokens": [],
          "loadedLibraries": [],
          "checkedAtUtc": "2026-08-08T00:00:00+00:00",
          "pcscDiagnostic": 99
        }
        """;

        var response = JsonSerializer.Deserialize<TokenSlotsResponse>(json, WebOptions);

        Assert.NotNull(response);
        // The deserialized value is (int)99, which is not a defined enum name.
        // The UI must never render raw integers — it should only match defined cases.
        var diagnostic = response!.PcscDiagnostic;
        Assert.True(diagnostic.HasValue);
        Assert.False(Enum.IsDefined(typeof(PcscDiagnosticStatus), diagnostic.Value));
    }

    [Fact]
    public void ResponseJson_NeverContainsRawSocketPathOrErrno()
    {
        // File-scoped check: no known raw path patterns or exception text
        // should ever appear in any TokenSlotsResponse serialization
        var response = new TokenSlotsResponse(
            Tokens: new[]
            {
                new TokenSlotInfo(
                    1, "TestToken", "SERIAL-001", "Vendor",
                    "/usr/lib/pkcs11/opensc-pkcs11.so",
                    TokenSlotStatus.Operable,
                    Certificates:
                    [
                        new TokenCertificateInfo("AA:BB", "cert-label"),
                        new TokenCertificateInfo(null, "unreadable-cert", Error: "CKR_FUNCTION_FAILED")
                    ])
            },
            LoadedLibraries: new[]
            {
                new Pkcs11LibraryInventory(
                    "/usr/lib/pkcs11/opensc-pkcs11.so",
                    Pkcs11LibraryLoadStatus.Loaded,
                    null, null)
            },
            CheckedAtUtc: DateTimeOffset.UtcNow,
            PcscDiagnostic: PcscDiagnosticStatus.SocketMissing);

        var json = JsonSerializer.Serialize(response, WebOptions);

        // The pcscDiagnostic field contains only the enum name, never a path
        Assert.DoesNotContain("/run/pcscd/pcscd.comm", json);
        Assert.DoesNotContain("/var/run/pcscd", json);
        Assert.DoesNotContain("errno", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("permission denied", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ECONNREFUSED", json, StringComparison.OrdinalIgnoreCase);

        // SourceLib preserves the library path (deploy-time setting — non-secret)
        Assert.Contains("/usr/lib/pkcs11/opensc-pkcs11.so", json);

        // The token slot carries its status as a defined enum name and its whole
        // certificate inventory (readable objects and read failures alike).
        Assert.Contains("\"status\":\"Operable\"", json);
        Assert.Contains("\"certificates\"", json);
        Assert.Contains("cert-label", json);
        Assert.Contains("unreadable-cert", json);
        Assert.Contains("CKR_FUNCTION_FAILED", json);
    }

    [Fact]
    public void SerializedJson_ContainsExactlySixEnumNames_NoExtraneousValues()
    {
        var enumNames = Enum.GetNames<PcscDiagnosticStatus>();
        Assert.Equal(6, enumNames.Length);

        // Verify the exact expected names (contract stability)
        Assert.Contains("NotApplicable", enumNames);
        Assert.Contains("NotConfigured", enumNames);
        Assert.Contains("SocketMissing", enumNames);
        Assert.Contains("ConnectionFailed", enumNames);
        Assert.Contains("Reachable", enumNames);
        Assert.Contains("Unknown", enumNames);
    }
}
