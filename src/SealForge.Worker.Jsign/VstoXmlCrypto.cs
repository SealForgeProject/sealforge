using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using SealForge.Application.Services;

namespace SealForge.Worker.Jsign;

internal static class VstoXmlCrypto
{
    public const string LegacyRsaSha256Uri = "http://www.w3.org/2000/09/xmldsig#rsa-sha256";
    public const string LegacySha256Uri = "http://www.w3.org/2000/09/xmldsig#sha256";
    public const string ExcC14NUri = "http://www.w3.org/2001/10/xml-exc-c14n#";
    public const string EnvelopedSignatureUri = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
    public const string IdentityHashTransformUri = "urn:schemas-microsoft-com:HashTransforms.Identity";

    private static readonly object DummyKeyLock = new();
    private static readonly RSA DummyKey = RSA.Create(2048);

    static VstoXmlCrypto()
    {
        // ClickOnce/Mage manifests use the legacy xmldsig algorithm URIs.
        // .NET's SignedXml only ships modern SHA-256 URI registrations.
        CryptoConfig.AddAlgorithm(typeof(VstoRsaSha256SignatureDescription), LegacyRsaSha256Uri);
        CryptoConfig.AddAlgorithm(typeof(VstoSha256HashAlgorithm), LegacySha256Uri);
    }

    public static byte[] CanonicalizeDocument(XmlDocument document)
    {
        var transform = new XmlDsigExcC14NTransform();
        transform.LoadInput(document);
        using var source = (Stream)transform.GetOutput(typeof(Stream));
        using var target = new MemoryStream();
        source.CopyTo(target);
        return target.ToArray();
    }

    public static byte[] CanonicalizeElement(XmlElement element)
    {
        ArgumentNullException.ThrowIfNull(element);
        var cloneDocument = new XmlDocument
        {
            PreserveWhitespace = true,
            XmlResolver = null
        };
        var clone = (XmlElement)cloneDocument.ImportNode(element, true);
        cloneDocument.AppendChild(clone);

        var declared = new HashSet<string>(StringComparer.Ordinal);
        foreach (XmlAttribute attribute in clone.Attributes)
        {
            if (attribute.Name == "xmlns" || attribute.Prefix == "xmlns")
                declared.Add(attribute.Name);
        }

        var parent = element.ParentNode;
        while (parent is XmlElement parentElement)
        {
            foreach (XmlAttribute attribute in parentElement.Attributes)
            {
                if (attribute.Name != "xmlns" && attribute.Prefix != "xmlns")
                    continue;
                if (!declared.Add(attribute.Name))
                    continue;
                clone.Attributes.Append((XmlAttribute)cloneDocument.ImportNode(attribute, deep: true));
            }

            parent = parent.ParentNode;
        }

        return CanonicalizeDocument(cloneDocument);
    }

    /// <summary>
    /// Builds a SignedXml signature over the supplied document and replaces the
    /// temporary in-memory key signature with the callback's signature over the
    /// canonical SignedInfo bytes. KeyInfo carries the authorized certificate
    /// public key; no private key leaves the callback.
    /// </summary>
    public static XmlElement CreateSignatureElement(
        XmlDocument document,
        X509Certificate2 certificate,
        XmlElement? extraKeyInfoNode,
        string signatureId,
        string? keyInfoId,
        bool includeCertificate,
        Func<byte[], byte[]> signer)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentNullException.ThrowIfNull(signer);

        using var publicRsa = certificate.GetRSAPublicKey()
            ?? throw new CryptographicException("The authorized certificate does not contain an RSA public key.");
        XmlElement signatureElement;
        byte[] canonicalSignedInfo;
        lock (DummyKeyLock)
        {
            var signedXml = new SignedXml(document)
            {
                SigningKey = DummyKey
            };
            signedXml.SignedInfo!.CanonicalizationMethod = ExcC14NUri;
            signedXml.SignedInfo.SignatureMethod = LegacyRsaSha256Uri;
            var reference = new Reference(string.Empty)
            {
                DigestMethod = LegacySha256Uri
            };
            reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
            reference.AddTransform(new XmlDsigExcC14NTransform());
            signedXml.AddReference(reference);
            signedXml.KeyInfo!.AddClause(new RSAKeyValue(publicRsa));
            if (includeCertificate)
                signedXml.KeyInfo.AddClause(new KeyInfoX509Data(certificate));
            if (extraKeyInfoNode is not null)
                signedXml.KeyInfo.AddClause(new KeyInfoNode(extraKeyInfoNode));
            if (!string.IsNullOrEmpty(keyInfoId))
                signedXml.KeyInfo.Id = keyInfoId;

            signedXml.ComputeSignature();
            signatureElement = (XmlElement)document.ImportNode(signedXml.GetXml(), deep: true);
        }

        signatureElement.SetAttribute("Id", signatureId);
        var signedInfo = signatureElement.SelectSingleNode("ds:SignedInfo", CreateNamespaceManager(signatureElement))
            as XmlElement ?? throw new CryptographicException("The generated XML signature has no SignedInfo.");
        canonicalSignedInfo = CanonicalizeElement(signedInfo);
        var signatureValueElement = signatureElement.SelectSingleNode(
            "ds:SignatureValue", CreateNamespaceManager(signatureElement)) as XmlElement
            ?? throw new CryptographicException("The generated XML signature has no SignatureValue.");
        var placeholderSignature = Convert.FromBase64String(signatureValueElement.InnerText);
        if (!DummyKey.VerifyData(
                canonicalSignedInfo,
                placeholderSignature,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1))
            throw new CryptographicException("XML signature canonicalization self-check failed.");
        var signature = signer(canonicalSignedInfo);
        if (signature.Length == 0)
            throw new CryptographicException("The signing callback returned an empty signature.");
        signatureValueElement.InnerText = Convert.ToBase64String(signature);
        return signatureElement;
    }

    public static XmlNamespaceManager CreateNamespaceManager(XmlNode node)
    {
        var document = node is XmlDocument xmlDocument ? xmlDocument : node.OwnerDocument
            ?? throw new ArgumentException("The node has no owner document.", nameof(node));
        var manager = new XmlNamespaceManager(document.NameTable);
        manager.AddNamespace("ds", VstoManifestXml.DsigNamespace);
        manager.AddNamespace("r", VstoManifestXml.RelNamespace);
        manager.AddNamespace("as", VstoManifestXml.AuthenticodeNamespace);
        manager.AddNamespace("msrel", VstoManifestXml.MsrelNamespace);
        manager.AddNamespace("asm", VstoManifestXml.Asm1Namespace);
        manager.AddNamespace("asmv2", VstoManifestXml.Asm2Namespace);
        return manager;
    }

    public static string ComputeSha256Hex(byte[] data) =>
        Convert.ToHexStringLower(SHA256.HashData(data));

    public static string ComputeSha256Base64(byte[] data) =>
        Convert.ToBase64String(SHA256.HashData(data));

    public static string ReverseHex(byte[] hash)
    {
        var output = new char[hash.Length * 2];
        for (var i = 0; i < hash.Length; i++)
        {
            var value = hash[hash.Length - 1 - i];
            output[i * 2] = "0123456789abcdef"[value >> 4];
            output[i * 2 + 1] = "0123456789abcdef"[value & 0x0F];
        }

        return new string(output);
    }

    public static string IssuerKeyHash(X509Certificate2 certificate)
    {
        using var rsa = certificate.GetRSAPublicKey()
            ?? throw new CryptographicException("The authorized certificate does not contain an RSA public key.");
        var pkcs1 = rsa.ExportRSAPublicKey();
        return Convert.ToHexStringLower(SHA1.HashData(pkcs1));
    }

    public static string PublicKeyToken(X509Certificate2 certificate)
    {
        using var rsa = certificate.GetRSAPublicKey()
            ?? throw new CryptographicException("The authorized certificate does not contain an RSA public key.");
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        var modulus = parameters.Modulus
            ?? throw new CryptographicException("The RSA public key has no modulus.");
        var exponent = parameters.Exponent
            ?? throw new CryptographicException("The RSA public key has no exponent.");

        uint exponentValue = 0;
        foreach (var value in exponent)
            exponentValue = (exponentValue << 8) | value;

        // PUBLICKEYBLOB: BLOBHEADER (type, version, reserved, aiKeyAlg),
        // RSAPUBKEY (magic, bit length, public exponent), little-endian modulus.
        var cspBlob = new byte[20 + modulus.Length];
        cspBlob[0] = 0x06;
        cspBlob[1] = 0x02;
        cspBlob[2] = 0x00;
        cspBlob[3] = 0x00;
        cspBlob[4] = 0x00;
        cspBlob[5] = 0x24;
        cspBlob[6] = 0x00;
        cspBlob[7] = 0x00;
        cspBlob[8] = (byte)'R';
        cspBlob[9] = (byte)'S';
        cspBlob[10] = (byte)'A';
        cspBlob[11] = (byte)'1';
        BinaryPrimitives.WriteUInt32LittleEndian(cspBlob.AsSpan(12, 4), (uint)(modulus.Length * 8));
        BinaryPrimitives.WriteUInt32LittleEndian(cspBlob.AsSpan(16, 4), exponentValue);
        for (var index = 0; index < modulus.Length; index++)
            cspBlob[20 + index] = modulus[modulus.Length - 1 - index];

        // Strong-name public key blob: SigAlgId, HashAlgId, cbPublicKey, blob.
        var blob = new byte[12 + cspBlob.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(0, 4), 0x2400u);
        BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(4, 4), 0x8004u);
        BinaryPrimitives.WriteUInt32LittleEndian(blob.AsSpan(8, 4), (uint)cspBlob.Length);
        Buffer.BlockCopy(cspBlob, 0, blob, 12, cspBlob.Length);
        var hash = SHA1.HashData(blob);
        var token = hash[^8..];
        Array.Reverse(token);
        return Convert.ToHexStringLower(token);
    }
}

public sealed class VstoRsaSha256SignatureDescription : SignatureDescription
{
    public VstoRsaSha256SignatureDescription()
    {
        KeyAlgorithm = typeof(RSA).FullName;
        DigestAlgorithm = typeof(SHA256).FullName;
        FormatterAlgorithm = typeof(RSAPKCS1SignatureFormatter).FullName;
        DeformatterAlgorithm = typeof(RSAPKCS1SignatureDeformatter).FullName;
    }

    public override HashAlgorithm CreateDigest() => SHA256.Create();

    public override AsymmetricSignatureFormatter CreateFormatter(AsymmetricAlgorithm key)
    {
        var formatter = new RSAPKCS1SignatureFormatter(key);
        formatter.SetHashAlgorithm("SHA256");
        return formatter;
    }

    public override AsymmetricSignatureDeformatter CreateDeformatter(AsymmetricAlgorithm key)
    {
        var deformatter = new RSAPKCS1SignatureDeformatter(key);
        deformatter.SetHashAlgorithm("SHA256");
        return deformatter;
    }
}

public sealed class VstoSha256HashAlgorithm : HashAlgorithm
{
    private readonly SHA256 _inner = SHA256.Create();

    public VstoSha256HashAlgorithm()
    {
        HashSizeValue = 256;
    }

    public override void Initialize() => _inner.Initialize();

    protected override void HashCore(byte[] array, int ibStart, int cbSize) =>
        _inner.TransformBlock(array, ibStart, cbSize, null, 0);

    protected override byte[] HashFinal()
    {
        _inner.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return _inner.Hash ?? Array.Empty<byte>();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            _inner.Dispose();
        base.Dispose(disposing);
    }
}
