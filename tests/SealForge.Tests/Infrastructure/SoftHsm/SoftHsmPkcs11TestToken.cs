using System.Diagnostics;
using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;

namespace SealForge.Tests.Infrastructure.SoftHsm;

// Test-only SoftHSM fixture (never shipped). libsofthsm2 reads SOFTHSM2_CONF from the
// process environment at C_Initialize time, so CreateAsync sets it process-wide and
// DisposeAsync restores the previous value; the owning xUnit collection serializes tests.
public sealed class SoftHsmPkcs11TestToken : IAsyncDisposable
{
    private const string UtilityPath = "/usr/bin/softhsm2-util";
    private const string LibraryPath = "/usr/lib/softhsm/libsofthsm2.so";

    private readonly string _directory;
    private readonly string? _previousConf;

    // Pkcs11Interop 5.x P/Invokes "libdl", but glibc >= 2.34 only ships libdl.so.2.
    private static readonly Lazy<bool> LibdlResolver = new(RegisterLibdlResolver);

    // On Unix, Environment.SetEnvironmentVariable never reaches the native environ (documented),
    // but libsofthsm2 reads SOFTHSM2_CONF with getenv() — so the native env needs setting too.
    private static readonly Lazy<(SetEnvDelegate Set, UnsetEnvDelegate Unset)> NativeEnv = new(() =>
    {
        var libc = NativeLibrary.Load("libc.so.6");
        return (
            Marshal.GetDelegateForFunctionPointer<SetEnvDelegate>(NativeLibrary.GetExport(libc, "setenv")),
            Marshal.GetDelegateForFunctionPointer<UnsetEnvDelegate>(NativeLibrary.GetExport(libc, "unsetenv")));
    });

    private SoftHsmPkcs11TestToken(string directory, string? previousConf, string tokenLabel, string tokenPin)
    {
        _directory = directory;
        _previousConf = previousConf;
        TokenLabel = tokenLabel;
        TokenPin = tokenPin;
    }

    public string ModulePath => LibraryPath;

    public string ConfigurationPath => Path.Combine(_directory, "softhsm2.conf");

    public string TokenLabel { get; }

    public string TokenPin { get; }

    public ulong SlotId { get; private set; }

    public string TokenSerial { get; private set; } = string.Empty;

    public string TokenManufacturer { get; private set; } = string.Empty;

    public static bool IsAvailable() => File.Exists(UtilityPath) && File.Exists(LibraryPath);

    // Initializes an isolated SoftHSM token in a fresh temp directory.
    public static async Task<SoftHsmPkcs11TestToken> CreateAsync(string? tokenLabel = null)
    {
        if (!IsAvailable())
            throw new InvalidOperationException("SoftHSM is not installed (softhsm2-util or libsofthsm2.so missing).");

        var directory = Path.Combine(Path.GetTempPath(), $"sealforge-softhsm-{Guid.NewGuid():N}");
        var label = tokenLabel ?? "sftk-" + Guid.NewGuid().ToString("N")[..12];
        var pin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var token = new SoftHsmPkcs11TestToken(
            directory, Environment.GetEnvironmentVariable("SOFTHSM2_CONF"), label, pin);

        try
        {
            Directory.CreateDirectory(Path.Combine(directory, "tokens"));
            await File.WriteAllTextAsync(token.ConfigurationPath,
                $"directories.tokendir = {Path.Combine(directory, "tokens")}\n" +
                "objectstore.backend = file\n" +
                "log.level = ERROR\n");

            var startInfo = new ProcessStartInfo
            {
                FileName = UtilityPath,
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
            };
            startInfo.ArgumentList.Add("--init-token");
            startInfo.ArgumentList.Add("--free");
            startInfo.ArgumentList.Add("--label");
            startInfo.ArgumentList.Add(label);
            startInfo.ArgumentList.Add("--so-pin");
            startInfo.ArgumentList.Add(pin);
            startInfo.ArgumentList.Add("--pin");
            startInfo.ArgumentList.Add(pin);
            startInfo.Environment["SOFTHSM2_CONF"] = token.ConfigurationPath;

            using (var process = Process.Start(startInfo)
                ?? throw new InvalidOperationException("Failed to start softhsm2-util."))
            {
                var stderr = await process.StandardError.ReadToEndAsync();
                await process.WaitForExitAsync();
                if (process.ExitCode != 0)
                    throw new InvalidOperationException(
                        $"softhsm2-util --init-token failed (exit {process.ExitCode}): {stderr.Trim()}");
            }

            Environment.SetEnvironmentVariable("SOFTHSM2_CONF", token.ConfigurationPath);
            SetNativeConf(token.ConfigurationPath);

            (token.SlotId, token.TokenSerial, token.TokenManufacturer) = token.ReadTokenInfo();
            return token;
        }
        catch
        {
            Environment.SetEnvironmentVariable("SOFTHSM2_CONF", token._previousConf);
            SetNativeConf(token._previousConf);
            DeleteDirectory(directory);
            throw;
        }
    }

    // Managed env is what child processes inherit (jsign); native env is what libsofthsm2 reads.
    private static void SetNativeConf(string? value)
    {
        var name = Marshal.StringToCoTaskMemUTF8("SOFTHSM2_CONF");
        try
        {
            if (value is null)
            {
                NativeEnv.Value.Unset(name);
                return;
            }

            var val = Marshal.StringToCoTaskMemUTF8(value);
            try
            {
                NativeEnv.Value.Set(name, val, 1);
            }
            finally
            {
                Marshal.FreeCoTaskMem(val);
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(name);
        }
    }

    // Generates a key pair inside the token and imports a matching self-signed X.509 certificate.
    public SoftHsmTestCertificate AddCertificate(
        string label,
        byte[] ckaId,
        string commonName,
        bool codeSigningEku = true,
        bool useEcKey = false)
    {
        var factories = new Pkcs11InteropFactories();
        using var library = LoadLibrary(factories);
        using var session = FindTokenSlot(library).OpenSession(SessionType.ReadWrite);
        session.Login(CKU.CKU_USER, TokenPin);
        try
        {
            var publicTemplate = new List<IObjectAttribute>
            {
                factories.ObjectAttributeFactory.Create(CKA.CKA_TOKEN, true),
                factories.ObjectAttributeFactory.Create(CKA.CKA_LABEL, label),
                factories.ObjectAttributeFactory.Create(CKA.CKA_ID, ckaId),
            };
            var privateTemplate = new List<IObjectAttribute>
            {
                factories.ObjectAttributeFactory.Create(CKA.CKA_TOKEN, true),
                factories.ObjectAttributeFactory.Create(CKA.CKA_LABEL, label),
                factories.ObjectAttributeFactory.Create(CKA.CKA_ID, ckaId),
                factories.ObjectAttributeFactory.Create(CKA.CKA_SIGN, true),
            };

            CKM keyPairMechanism;
            if (useEcKey)
            {
                // DER OID prime256v1 (1.2.840.10045.3.1.7).
                publicTemplate.Add(factories.ObjectAttributeFactory.Create(
                    CKA.CKA_EC_PARAMS, new byte[] { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 }));
                keyPairMechanism = CKM.CKM_EC_KEY_PAIR_GEN;
            }
            else
            {
                publicTemplate.Add(factories.ObjectAttributeFactory.Create(CKA.CKA_MODULUS_BITS, 2048UL));
                publicTemplate.Add(factories.ObjectAttributeFactory.Create(
                    CKA.CKA_PUBLIC_EXPONENT, new byte[] { 0x01, 0x00, 0x01 }));
                keyPairMechanism = CKM.CKM_RSA_PKCS_KEY_PAIR_GEN;
            }

            session.GenerateKeyPair(
                factories.MechanismFactory.Create(keyPairMechanism),
                publicTemplate,
                privateTemplate,
                out IObjectHandle publicKey,
                out IObjectHandle privateKey);

            using var dotnetKey = useEcKey
                ? CreateEcdsaPublicKey(session, publicKey)
                : (AsymmetricAlgorithm)CreateRsaPublicKey(session, publicKey);

            var signatureAlgorithm = useEcKey
                ? new byte[] { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 } // ecdsa-with-SHA256
                : new byte[] { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00 }; // sha256WithRSAEncryption

            // Self-signed: the certificate carries the in-token public key and the signature is
            // produced by the matching in-token private key.
            Func<byte[], byte[]> signInToken = useEcKey
                ? data => EcdsaRawSignatureToDer(session.Sign(
                    factories.MechanismFactory.Create(CKM.CKM_ECDSA), privateKey, SHA256.HashData(data)))
                : data => session.Sign(
                    factories.MechanismFactory.Create(CKM.CKM_SHA256_RSA_PKCS), privateKey, data);

            var request = new CertificateRequest(
                new X500DistinguishedName($"CN={commonName}"),
                new PublicKey(dotnetKey),
                HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid(codeSigningEku ? "1.3.6.1.5.5.7.3.3" : "1.3.6.1.5.5.7.3.1") },
                false));

            var serial = RandomNumberGenerator.GetBytes(8);
            serial[0] &= 0x7F;
            serial[^1] |= 0x01;

            using var certificate = request.Create(
                request.SubjectName,
                new TokenSignatureGenerator(new PublicKey(dotnetKey), signatureAlgorithm, signInToken),
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddYears(10),
                serial);

            var der = certificate.Export(X509ContentType.Cert);

            session.CreateObject(new List<IObjectAttribute>
            {
                factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE),
                factories.ObjectAttributeFactory.Create(CKA.CKA_TOKEN, true),
                factories.ObjectAttributeFactory.Create(CKA.CKA_PRIVATE, false),
                factories.ObjectAttributeFactory.Create(CKA.CKA_CERTIFICATE_TYPE, CKC.CKC_X_509),
                factories.ObjectAttributeFactory.Create(CKA.CKA_LABEL, label),
                factories.ObjectAttributeFactory.Create(CKA.CKA_ID, ckaId),
                factories.ObjectAttributeFactory.Create(CKA.CKA_VALUE, der),
                factories.ObjectAttributeFactory.Create(CKA.CKA_SUBJECT, certificate.SubjectName.RawData),
            });

            return new SoftHsmTestCertificate(
                label,
                Convert.ToHexString(ckaId),
                Convert.ToHexString(SHA1.HashData(der)),
                Convert.ToHexString(SHA256.HashData(der)),
                der,
                useEcKey ? "EC" : "RSA");
        }
        finally
        {
            try
            {
                session.Logout();
            }
            catch (Pkcs11Exception)
            {
                // Session disposal still closes it.
            }
        }
    }

    public ValueTask DisposeAsync()
    {
        Environment.SetEnvironmentVariable("SOFTHSM2_CONF", _previousConf);
        SetNativeConf(_previousConf);
        DeleteDirectory(_directory);
        return ValueTask.CompletedTask;
    }

    private (ulong SlotId, string Serial, string Manufacturer) ReadTokenInfo()
    {
        var factories = new Pkcs11InteropFactories();
        using var library = LoadLibrary(factories);
        var slot = FindTokenSlot(library);
        var info = slot.GetTokenInfo();
        return (slot.SlotId, info.SerialNumber, info.ManufacturerId);
    }

    private IPkcs11Library LoadLibrary(Pkcs11InteropFactories factories)
    {
        _ = LibdlResolver.Value;
        return factories.Pkcs11LibraryFactory.LoadPkcs11Library(factories, ModulePath, AppType.SingleThreaded);
    }

    private static bool RegisterLibdlResolver()
    {
        try
        {
            NativeLibrary.SetDllImportResolver(
                typeof(Pkcs11InteropFactories).Assembly,
                (name, _, _) => OperatingSystem.IsLinux() &&
                    string.Equals(name, "libdl", StringComparison.Ordinal) &&
                    NativeLibrary.TryLoad("libdl.so.2", out var handle)
                        ? handle
                        : IntPtr.Zero);
        }
        catch (InvalidOperationException)
        {
            // Another component registered a resolver for that assembly first.
        }

        return true;
    }

    private ISlot FindTokenSlot(IPkcs11Library library)
    {
        foreach (var slot in library.GetSlotList(SlotsType.WithTokenPresent))
        {
            if (slot.GetTokenInfo().Label == TokenLabel)
                return slot;
        }

        throw new InvalidOperationException(
            $"SoftHSM token '{TokenLabel}' was not found in the configured token directory.");
    }

    private static RSA CreateRsaPublicKey(ISession session, IObjectHandle publicKey)
    {
        var attributes = session.GetAttributeValue(
            publicKey, new List<CKA> { CKA.CKA_MODULUS, CKA.CKA_PUBLIC_EXPONENT });
        var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters
        {
            Modulus = attributes[0].GetValueAsByteArray(),
            Exponent = attributes[1].GetValueAsByteArray(),
        });
        return rsa;
    }

    private static ECDsa CreateEcdsaPublicKey(ISession session, IObjectHandle publicKey)
    {
        var attributes = session.GetAttributeValue(publicKey, new List<CKA> { CKA.CKA_EC_POINT });
        var encoded = attributes[0].GetValueAsByteArray();
        // SoftHSM returns CKA_EC_POINT as a DER OCTET STRING wrapping the uncompressed point (04 || X || Y).
        var point = encoded.Length >= 2 && encoded[0] == 0x04 && encoded.Length == encoded[1] + 2
            ? encoded.AsSpan(2)
            : encoded.AsSpan();
        var half = (point.Length - 1) / 2;
        return ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = point.Slice(1, half).ToArray(),
                Y = point.Slice(1 + half, half).ToArray(),
            },
        });
    }

    private static byte[] EcdsaRawSignatureToDer(byte[] raw)
    {
        // PKCS#11 returns ECDSA signatures as raw r || s; X.509 expects a DER SEQUENCE { r, s }.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        WriteDerInteger(writer, raw.AsSpan(0, raw.Length / 2));
        WriteDerInteger(writer, raw.AsSpan(raw.Length / 2));
        writer.PopSequence();
        return writer.Encode();
    }

    private static void WriteDerInteger(AsnWriter writer, ReadOnlySpan<byte> value)
    {
        var start = 0;
        while (start < value.Length - 1 && value[start] == 0)
            start++;
        writer.WriteIntegerUnsigned(value[start..]);
    }

    private static void DeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch (IOException)
        {
            // Best effort; entries live in the temp directory.
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort; entries live in the temp directory.
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int SetEnvDelegate(IntPtr name, IntPtr value, int overwrite);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int UnsetEnvDelegate(IntPtr name);

    // Signs the certificate's to-be-signed bytes with the in-token private key.
    private sealed class TokenSignatureGenerator : X509SignatureGenerator
    {
        private readonly PublicKey _publicKey;
        private readonly byte[] _algorithmIdentifier;
        private readonly Func<byte[], byte[]> _sign;

        public TokenSignatureGenerator(PublicKey publicKey, byte[] algorithmIdentifier, Func<byte[], byte[]> sign)
        {
            _publicKey = publicKey;
            _algorithmIdentifier = algorithmIdentifier;
            _sign = sign;
        }

        protected override PublicKey BuildPublicKey() => _publicKey;

        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) =>
            _algorithmIdentifier;

        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => _sign(data);
    }
}

public sealed record SoftHsmTestCertificate(
    string Label,
    string CkaIdHex,
    string Sha1Thumbprint,
    string Sha256Fingerprint,
    byte[] Der,
    string KeyAlgorithm);
