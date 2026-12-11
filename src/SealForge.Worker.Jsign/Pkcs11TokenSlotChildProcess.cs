using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using SealForge.Application.Dtos;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Entry point for the hidden worker child mode. The parent starts one process
/// for each module so native PKCS#11 global state and crashes cannot affect the
/// worker process or another module scan.
/// </summary>
internal static class Pkcs11TokenSlotChildProcess
{
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();

    public static int Run(string modulePath)
    {
        var response = Scan(modulePath);
        Console.WriteLine(JsonSerializer.Serialize(response, JsonOptions));
        return 0;
    }

    public static int RunPcscReachability(string? socketPath = null)
        => PcscReachabilityChildProcess.Run(socketPath);

    private static Pkcs11ChildScanResponse Scan(string modulePath)
    {
        if (Directory.Exists(modulePath))
        {
            return Failed(
                Pkcs11ModuleFailureCode.InvalidBinary,
                "Configured PKCS#11 module path is a directory.");
        }

        if (!File.Exists(modulePath))
        {
            return Failed(
                Pkcs11ModuleFailureCode.FileNotFound,
                "Configured PKCS#11 module file was not found.");
        }

        try
        {
            Pkcs11NativeLibraryResolver.EnsureRegistered();
            var factories = new Pkcs11InteropFactories();
            using var library = factories.Pkcs11LibraryFactory.LoadPkcs11Library(
                factories,
                modulePath,
                AppType.SingleThreaded);

            IReadOnlyList<ISlot> slots;
            try
            {
                slots = library.GetSlotList(SlotsType.WithTokenPresent);
            }
            catch (Exception)
            {
                return Failed(
                    Pkcs11ModuleFailureCode.SlotQueryFailed,
                    "PKCS#11 module slot information could not be queried.");
            }

            var tokens = new List<TokenSlotInfo>(slots.Count);
            foreach (var slot in slots)
            {
                tokens.Add(ReadSlot(slot, factories, modulePath));
            }

            return new Pkcs11ChildScanResponse(
                Loaded: true,
                FailureCode: null,
                Message: null,
                Tokens: tokens);
        }
        catch (Exception exception)
        {
            var failureCode = ClassifyLoadFailure(exception);
            return Failed(failureCode, GetFailureMessage(failureCode));
        }
    }

    private static TokenSlotInfo ReadSlot(
        ISlot slot,
        Pkcs11InteropFactories factories,
        string modulePath)
    {
        ITokenInfo tokenInfo;
        try
        {
            tokenInfo = slot.GetTokenInfo();
        }
        catch (Exception)
        {
            return new TokenSlotInfo(
                slot.SlotId,
                Label: null,
                Serial: null,
                Manufacturer: null,
                SourceLib: modulePath,
                Status: TokenSlotStatus.Error,
                ErrorCode: "TOKEN_INFO_UNAVAILABLE",
                Message: "PKCS#11 token information could not be queried.");
        }

        var label = NullIfEmpty(tokenInfo.Label);
        var serial = NullIfEmpty(tokenInfo.SerialNumber);
        var manufacturer = NullIfEmpty(tokenInfo.ManufacturerId);

        if (!tokenInfo.TokenFlags.TokenInitialized)
        {
            return new TokenSlotInfo(
                slot.SlotId,
                label,
                serial,
                manufacturer,
                modulePath,
                Status: TokenSlotStatus.Error,
                ErrorCode: "TOKEN_UNINITIALIZED",
                Message: "PKCS#11 token is not initialized.");
        }

        try
        {
            return new TokenSlotInfo(
                slot.SlotId,
                label,
                serial,
                manufacturer,
                modulePath,
                Status: TokenSlotStatus.Operable,
                Certificates: ReadCertificates(slot, factories));
        }
        catch (Pkcs11Exception)
        {
            var pinRequired = tokenInfo.TokenFlags.LoginRequired;
            return new TokenSlotInfo(
                slot.SlotId,
                label,
                serial,
                manufacturer,
                modulePath,
                Status: pinRequired ? TokenSlotStatus.PinRequired : TokenSlotStatus.Error,
                ErrorCode: pinRequired ? "PIN_REQUIRED" : "CERTIFICATE_METADATA_UNAVAILABLE",
                Message: pinRequired
                    ? "PKCS#11 token requires PIN authentication for certificate metadata."
                    : "PKCS#11 certificate metadata could not be queried.");
        }
        catch (CryptographicException)
        {
            return new TokenSlotInfo(
                slot.SlotId,
                label,
                serial,
                manufacturer,
                modulePath,
                Status: TokenSlotStatus.Error,
                ErrorCode: "CERTIFICATE_METADATA_UNAVAILABLE",
                Message: "PKCS#11 certificate metadata could not be read.");
        }
    }

    /// <summary>
    /// Inventories every readable certificate object on the token, including
    /// certificates that are not code-signing eligible (eligibility is decided
    /// by the caller, never by dropping inventory rows). Each entry carries the
    /// object's actual DER and CKA_ID; objects whose value cannot be read or
    /// parsed are listed with Error metadata instead of being skipped.
    /// </summary>
    private static IReadOnlyList<TokenCertificateInfo> ReadCertificates(
        ISlot slot,
        Pkcs11InteropFactories factories)
    {
        using var session = slot.OpenSession(SessionType.ReadOnly);
        var certificateHandles = FindCertificateObjects(session, factories);
        var certificates = new List<TokenCertificateInfo>(certificateHandles.Count);

        foreach (var certificateHandle in certificateHandles)
        {
            var label = ReadLabel(session, certificateHandle);
            var keyId = ToHex(TryReadAttribute(session, certificateHandle, CKA.CKA_ID));
            var value = TryReadAttribute(session, certificateHandle, CKA.CKA_VALUE);

            if (value is not { Length: > 0 })
            {
                AddCertificate(
                    certificates,
                    new TokenCertificateInfo(
                        Thumbprint: null,
                        label,
                        Der: null,
                        keyId,
                        Error: "CERTIFICATE_VALUE_UNAVAILABLE"));
                continue;
            }

            AddCertificate(
                certificates,
                new TokenCertificateInfo(
                    Convert.ToHexString(SHA1.HashData(value)),
                    label,
                    value,
                    keyId,
                    Error: IsReadableCertificate(value) ? null : "CERTIFICATE_MALFORMED"));
        }

        return certificates;
    }

    private static void AddCertificate(
        List<TokenCertificateInfo> certificates,
        TokenCertificateInfo certificate)
    {
        var duplicate = certificates.Any(existing =>
            string.Equals(existing.Thumbprint, certificate.Thumbprint, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(existing.Label, certificate.Label, StringComparison.Ordinal) &&
            string.Equals(existing.KeyId, certificate.KeyId, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(existing.Error, certificate.Error, StringComparison.Ordinal));

        if (!duplicate)
            certificates.Add(certificate);
    }

    private static bool IsReadableCertificate(byte[] der)
    {
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            return certificate is not null;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static List<IObjectHandle> FindCertificateObjects(
        Net.Pkcs11Interop.HighLevelAPI.ISession session,
        Pkcs11InteropFactories factories)
    {
        var certificateClass = new List<IObjectAttribute>
        {
            factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE)
        };

        try
        {
            return session.FindAllObjects(new List<IObjectAttribute>
            {
                factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE),
                factories.ObjectAttributeFactory.Create(CKA.CKA_CERTIFICATE_TYPE, CKC.CKC_X_509)
            });
        }
        catch (Pkcs11Exception)
        {
            // Some modules reject CKA_CERTIFICATE_TYPE in a search template.
            return session.FindAllObjects(certificateClass);
        }
    }

    private static byte[]? TryReadAttribute(
        Net.Pkcs11Interop.HighLevelAPI.ISession session,
        IObjectHandle handle,
        CKA attribute)
    {
        try
        {
            return session.GetAttributeValue(handle, new List<CKA> { attribute })[0]
                .GetValueAsByteArray();
        }
        catch (Pkcs11Exception)
        {
            // Attribute absent on this object; reported as unknown, never guessed.
            return null;
        }
    }

    private static string? ReadLabel(
        Net.Pkcs11Interop.HighLevelAPI.ISession session,
        IObjectHandle handle)
    {
        var bytes = TryReadAttribute(session, handle, CKA.CKA_LABEL);
        if (bytes is not { Length: > 0 })
            return null;

        return NullIfEmpty(Encoding.UTF8.GetString(bytes).TrimEnd('\0', ' '));
    }

    private static string? ToHex(byte[]? value)
        => value is { Length: > 0 } ? Convert.ToHexString(value) : null;

    private static Pkcs11ChildScanResponse Failed(
        Pkcs11ModuleFailureCode failureCode,
        string message)
        => new(
            Loaded: false,
            FailureCode: failureCode,
            Message: message,
            Tokens: Array.Empty<TokenSlotInfo>());

    private static Pkcs11ModuleFailureCode ClassifyLoadFailure(Exception exception)
    {
        if (exception is EntryPointNotFoundException ||
            ExceptionChainContains(exception, "C_GetFunctionList"))
        {
            return Pkcs11ModuleFailureCode.MissingPkcs11EntryPoint;
        }

        if (exception is BadImageFormatException ||
            ExceptionChainContains(exception, "invalid ELF") ||
            ExceptionChainContains(exception, "invalid native library"))
        {
            return Pkcs11ModuleFailureCode.InvalidBinary;
        }

        if (ExceptionChainContains(exception, "wrong ELF class") ||
            ExceptionChainContains(exception, "ELFCLASS"))
        {
            return Pkcs11ModuleFailureCode.ArchitectureMismatch;
        }

        if (exception is UnauthorizedAccessException ||
            ExceptionChainContains(exception, "permission denied"))
        {
            return Pkcs11ModuleFailureCode.PermissionDenied;
        }

        if (exception is DllNotFoundException ||
            ExceptionChainContains(exception, "cannot open shared object file") ||
            ExceptionChainContains(exception, "no such file or directory"))
        {
            return Pkcs11ModuleFailureCode.DependencyMissing;
        }

        if (exception is Pkcs11Exception)
            return Pkcs11ModuleFailureCode.InitializationFailed;

        return Pkcs11ModuleFailureCode.UnknownLoadFailure;
    }

    private static bool ExceptionChainContains(Exception exception, string value)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current.Message.Contains(value, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static string GetFailureMessage(Pkcs11ModuleFailureCode failureCode)
        => failureCode switch
        {
            Pkcs11ModuleFailureCode.FileNotFound
                => "Configured PKCS#11 module file was not found.",
            Pkcs11ModuleFailureCode.InvalidBinary
                => "Configured PKCS#11 module is not a valid native library.",
            Pkcs11ModuleFailureCode.ArchitectureMismatch
                => "PKCS#11 module architecture does not match worker architecture.",
            Pkcs11ModuleFailureCode.PermissionDenied
                => "Permission to load the PKCS#11 module was denied.",
            Pkcs11ModuleFailureCode.DependencyMissing
                => "A required PKCS#11 module dependency is unavailable.",
            Pkcs11ModuleFailureCode.MissingPkcs11EntryPoint
                => "Configured PKCS#11 module does not expose the required PKCS#11 entry point.",
            Pkcs11ModuleFailureCode.InitializationFailed
                => "PKCS#11 module initialization failed.",
            Pkcs11ModuleFailureCode.SlotQueryFailed
                => "PKCS#11 module slot information could not be queried.",
            _ => "PKCS#11 module could not be loaded."
        };

    private static string? NullIfEmpty(string? value)
    {
        var trimmed = value?.Trim();
        return string.IsNullOrWhiteSpace(trimmed) ? null : trimmed;
    }

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }
}
