using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using SealForge.Application.Services;

namespace SealForge.Worker.Jsign;

internal sealed record VstoPayloadFileInfo(long Size, string Sha256Base64);

internal sealed record VstoSignedManifest(
    byte[] Bytes,
    string ManifestSha256,
    string TimestampTokenSha256,
    DateTimeOffset TimestampedAt);

internal static class VstoManifestSigner
{
    private const string LicenseTemplate =
        "<r:license xmlns:r=\"urn:mpeg:mpeg21:2003:01-REL-R-NS\" xmlns:as=\"http://schemas.microsoft.com/windows/pki/2005/Authenticode\">" +
        "<r:grant><as:ManifestInformation Hash=\"\" Description=\"\" Url=\"\">" +
        "<as:assemblyIdentity /></as:ManifestInformation><as:SignedBy/>" +
        "<as:AuthenticodePublisher><as:X509SubjectName /></as:AuthenticodePublisher>" +
        "</r:grant><r:issuer /></r:license>";

    public static async Task<VstoSignedManifest> SignApplicationManifestAsync(
        XmlDocument manifest,
        X509Certificate2 certificate,
        IReadOnlyList<VstoPayloadFileInfo> payloads,
        Func<byte[], byte[]> signer,
        Func<byte[], CancellationToken, Task<(byte[] EncodedToken, DateTimeOffset TimestampedAt)>> timestamp,
        CancellationToken cancellationToken = default)
    {
        RemoveOuterSignatureAndPublisherIdentity(manifest);
        var identity = VstoManifestXml.FindRootAssemblyIdentity(manifest)
            ?? throw new CryptographicException("The application manifest has no assemblyIdentity.");
        identity.SetAttribute("publicKeyToken", VstoXmlCrypto.PublicKeyToken(certificate));
        UpdatePayloadInformation(manifest, payloads);
        AddPublisherIdentity(manifest, certificate);

        var manifestHash = SHA256.HashData(VstoXmlCrypto.CanonicalizeDocument(manifest));
        var signed = await CreateSignedLicenseAsync(
            manifest,
            manifestHash,
            certificate,
            signer,
            timestamp,
            cancellationToken);
        InsertLicenseIntoManifestSignature(manifest, signed.License, certificate, signer);
        var bytes = SerializeManifest(manifest);
        return new VstoSignedManifest(
            bytes,
            VstoXmlCrypto.ComputeSha256Hex(bytes),
            VstoXmlCrypto.ComputeSha256Hex(signed.TimestampToken),
            signed.TimestampedAt);
    }

    public static async Task<VstoSignedManifest> SignDeploymentManifestAsync(
        XmlDocument manifest,
        byte[] applicationManifestBytes,
        VstoApplicationIdentity applicationIdentity,
        X509Certificate2 certificate,
        Func<byte[], byte[]> signer,
        Func<byte[], CancellationToken, Task<(byte[] EncodedToken, DateTimeOffset TimestampedAt)>> timestamp,
        CancellationToken cancellationToken = default)
    {
        RemoveOuterSignatureAndPublisherIdentity(manifest);
        var identity = VstoManifestXml.FindRootAssemblyIdentity(manifest)
            ?? throw new CryptographicException("The deployment manifest has no assemblyIdentity.");
        identity.SetAttribute("publicKeyToken", VstoXmlCrypto.PublicKeyToken(certificate));

        var dependency = FindSingleDeploymentDependency(manifest);
        var dependencyIdentity = FindChildElement(dependency, "assemblyIdentity")
            ?? throw new CryptographicException("The deployment dependency has no assemblyIdentity.");
        foreach (var attribute in new[] { "name", "version", "publicKeyToken", "language", "processorArchitecture", "type" })
        {
            var value = applicationIdentity.Attributes.TryGetValue(attribute, out var found) ? found : null;
            if (value is null)
                dependencyIdentity.RemoveAttribute(attribute);
            else
                dependencyIdentity.SetAttribute(attribute, value);
        }

        dependency.SetAttribute("size", applicationManifestBytes.LongLength.ToString(CultureInfo.InvariantCulture));
        UpdateHashElement(manifest, dependency, VstoXmlCrypto.ComputeSha256Base64(applicationManifestBytes), addTransforms: true);
        AddPublisherIdentity(manifest, certificate);

        var manifestHash = SHA256.HashData(VstoXmlCrypto.CanonicalizeDocument(manifest));
        var signed = await CreateSignedLicenseAsync(
            manifest,
            manifestHash,
            certificate,
            signer,
            timestamp,
            cancellationToken);
        InsertLicenseIntoManifestSignature(manifest, signed.License, certificate, signer);
        var bytes = SerializeManifest(manifest);
        return new VstoSignedManifest(
            bytes,
            VstoXmlCrypto.ComputeSha256Hex(bytes),
            VstoXmlCrypto.ComputeSha256Hex(signed.TimestampToken),
            signed.TimestampedAt);
    }

    public static VstoApplicationIdentity ReadRootIdentity(byte[] manifestBytes, long maxCharactersInDocument)
    {
        var document = VstoManifestXml.Load(manifestBytes, maxCharactersInDocument);
        var identity = VstoManifestXml.FindRootAssemblyIdentity(document)
            ?? throw new CryptographicException("The manifest has no root assemblyIdentity.");
        var attributes = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var name in new[] { "name", "version", "publicKeyToken", "language", "processorArchitecture", "type" })
            attributes[name] = identity.HasAttribute(name) ? identity.GetAttribute(name) : null;
        return new VstoApplicationIdentity(attributes);
    }

    private sealed record SignedLicense(
        XmlElement License,
        byte[] TimestampToken,
        DateTimeOffset TimestampedAt);

    private static async Task<SignedLicense> CreateSignedLicenseAsync(
        XmlDocument manifest,
        byte[] manifestHash,
        X509Certificate2 certificate,
        Func<byte[], byte[]> signer,
        Func<byte[], CancellationToken, Task<(byte[] EncodedToken, DateTimeOffset TimestampedAt)>> timestamp,
        CancellationToken cancellationToken)
    {
        var licenseDocument = new XmlDocument
        {
            PreserveWhitespace = true,
            XmlResolver = null
        };
        licenseDocument.LoadXml(LicenseTemplate);
        var license = licenseDocument.DocumentElement
            ?? throw new CryptographicException("The license template is invalid.");
        var information = license.SelectSingleNode(
            "r:grant/as:ManifestInformation", VstoXmlCrypto.CreateNamespaceManager(license))
            as XmlElement ?? throw new CryptographicException("The license template has no ManifestInformation.");
        information.SetAttribute("Hash", VstoXmlCrypto.ReverseHex(manifestHash));
        information.SetAttribute("Description", string.Empty);
        information.SetAttribute("Url", string.Empty);

        var identity = VstoManifestXml.FindRootAssemblyIdentity(manifest)
            ?? throw new CryptographicException("The manifest has no assemblyIdentity.");
        var principal = information.SelectSingleNode(
            "as:assemblyIdentity", VstoXmlCrypto.CreateNamespaceManager(information))
            as XmlElement ?? throw new CryptographicException("The license template has no assemblyIdentity.");
        foreach (XmlAttribute attribute in identity.Attributes)
            principal.SetAttribute(attribute.LocalName, attribute.Value);

        var subject = license.SelectSingleNode(
            "r:grant/as:AuthenticodePublisher/as:X509SubjectName", VstoXmlCrypto.CreateNamespaceManager(license))
            as XmlElement ?? throw new CryptographicException("The license template has no X509SubjectName.");
        subject.InnerText = certificate.Subject;

        var signature = VstoXmlCrypto.CreateSignatureElement(
            licenseDocument,
            certificate,
            extraKeyInfoNode: null,
            signatureId: "AuthenticodeSignature",
            keyInfoId: null,
            includeCertificate: true,
            signer: signer);
        var issuer = license.SelectSingleNode(
            "r:issuer", VstoXmlCrypto.CreateNamespaceManager(license))
            as XmlElement ?? throw new CryptographicException("The license template has no issuer.");
        issuer.AppendChild(licenseDocument.ImportNode(signature, deep: true));

        var signatureValueElement = (XmlElement)issuer.SelectSingleNode(
            "ds:Signature/ds:SignatureValue", VstoXmlCrypto.CreateNamespaceManager(issuer))!;
        var signatureValue = Convert.FromBase64String(signatureValueElement.InnerText);
        var timestampResult = await timestamp(signatureValue, cancellationToken);

        var innerSignature = (XmlElement)issuer.SelectSingleNode(
            "ds:Signature", VstoXmlCrypto.CreateNamespaceManager(issuer))!;
        // The timestamp is a sibling Object of SignedInfo/SignatureValue/KeyInfo
        // inside the inner Authenticode signature, matching mage.
        var dsObject = licenseDocument.CreateElement("Object", VstoManifestXml.DsigNamespace);
        var asTimestamp = licenseDocument.CreateElement("Timestamp", VstoManifestXml.AuthenticodeNamespace);
        asTimestamp.InnerText = Convert.ToBase64String(timestampResult.EncodedToken);
        dsObject.AppendChild(asTimestamp);
        innerSignature.AppendChild(dsObject);
        return new SignedLicense(license, timestampResult.EncodedToken, timestampResult.TimestampedAt);
    }

    private static void InsertLicenseIntoManifestSignature(
        XmlDocument manifest,
        XmlElement license,
        X509Certificate2 certificate,
        Func<byte[], byte[]> signer)
    {
        var relData = manifest.CreateElement("msrel", "RelData", VstoManifestXml.MsrelNamespace);
        var namespaceAttribute = manifest.CreateAttribute(
            "xmlns", "msrel", "http://www.w3.org/2000/xmlns/");
        namespaceAttribute.Value = VstoManifestXml.MsrelNamespace;
        relData.Attributes.Append(namespaceAttribute);
        relData.AppendChild(manifest.ImportNode(license, deep: true));
        var signature = VstoXmlCrypto.CreateSignatureElement(
            manifest,
            certificate,
            extraKeyInfoNode: relData,
            signatureId: "StrongNameSignature",
            keyInfoId: "StrongNameKeyInfo",
            includeCertificate: false,
            signer: signer);
        manifest.DocumentElement!.AppendChild(manifest.ImportNode(signature, deep: true));
    }

    private static void UpdatePayloadInformation(
        XmlDocument manifest,
        IReadOnlyList<VstoPayloadFileInfo> payloads)
    {
        var references = VstoManifestXml.FindPayloadReferences(manifest);
        if (references.Count != payloads.Count)
            throw new CryptographicException(
                "The application manifest payload references changed during signing.");

        for (var index = 0; index < references.Count; index++)
        {
            var element = references[index].Element;
            var payload = payloads[index];
            element.SetAttribute("size", payload.Size.ToString(CultureInfo.InvariantCulture));
            UpdateHashElement(manifest, element, payload.Sha256Base64, addTransforms: false);
        }
    }

    private static void UpdateHashElement(
        XmlDocument document,
        XmlElement parent,
        string digestBase64,
        bool addTransforms)
    {
        var hash = FindChildElement(parent, "hash");
        if (hash is null)
        {
            hash = document.CreateElement("hash", parent.NamespaceURI.Length > 0
                ? parent.NamespaceURI
                : VstoManifestXml.Asm2Namespace);
            parent.AppendChild(hash);
            if (addTransforms)
            {
                var transforms = document.CreateElement("Transforms", VstoManifestXml.DsigNamespace);
                var transform = document.CreateElement("Transform", VstoManifestXml.DsigNamespace);
                transform.SetAttribute("Algorithm", VstoXmlCrypto.IdentityHashTransformUri);
                transforms.AppendChild(transform);
                hash.AppendChild(transforms);
            }
        }

        var digestMethod = FindChildElement(hash, "DigestMethod", VstoManifestXml.DsigNamespace);
        if (digestMethod is null)
        {
            digestMethod = document.CreateElement("DigestMethod", VstoManifestXml.DsigNamespace);
            hash.AppendChild(digestMethod);
        }
        digestMethod.SetAttribute("Algorithm", VstoXmlCrypto.LegacySha256Uri);
        var digestValue = FindChildElement(hash, "DigestValue", VstoManifestXml.DsigNamespace);
        if (digestValue is null)
        {
            digestValue = document.CreateElement("DigestValue", VstoManifestXml.DsigNamespace);
            hash.AppendChild(digestValue);
        }
        digestValue.InnerText = digestBase64;
    }

    private static XmlElement FindSingleDeploymentDependency(XmlDocument manifest)
    {
        var dependencies = new List<XmlElement>();
        FindElementsByLocalName(manifest.DocumentElement!, "dependentAssembly", dependencies);
        var withCodebase = dependencies.Where(element => element.HasAttribute("codebase")).ToList();
        if (withCodebase.Count != 1)
            throw new CryptographicException(
                "The deployment manifest must reference exactly one application manifest.");
        return withCodebase[0];
    }

    private static void FindElementsByLocalName(XmlElement parent, string localName, List<XmlElement> results)
    {
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is not XmlElement element)
                continue;
            if (string.Equals(element.LocalName, localName, StringComparison.Ordinal))
                results.Add(element);
            FindElementsByLocalName(element, localName, results);
        }
    }

    private static XmlElement? FindChildElement(XmlElement parent, string localName, string? namespaceUri = null)
    {
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement element &&
                string.Equals(element.LocalName, localName, StringComparison.Ordinal) &&
                (namespaceUri is null || string.Equals(element.NamespaceURI, namespaceUri, StringComparison.Ordinal)))
                return element;
        }

        return null;
    }

    private static void RemoveOuterSignatureAndPublisherIdentity(XmlDocument manifest)
    {
        var root = manifest.DocumentElement
            ?? throw new CryptographicException("The manifest has no root element.");
        var remove = new List<XmlNode>();
        foreach (XmlNode child in root.ChildNodes)
        {
            if (child is XmlElement element &&
                ((string.Equals(element.LocalName, "Signature", StringComparison.Ordinal) &&
                  string.Equals(element.NamespaceURI, VstoManifestXml.DsigNamespace, StringComparison.Ordinal)) ||
                 string.Equals(element.LocalName, "publisherIdentity", StringComparison.Ordinal)))
                remove.Add(child);
        }

        foreach (var node in remove)
            root.RemoveChild(node);
    }

    private static void AddPublisherIdentity(XmlDocument manifest, X509Certificate2 certificate)
    {
        var root = manifest.DocumentElement
            ?? throw new CryptographicException("The manifest has no root element.");
        var publisher = manifest.CreateElement("publisherIdentity", VstoManifestXml.Asm2Namespace);
        publisher.SetAttribute("name", certificate.Subject);
        publisher.SetAttribute("issuerKeyHash", VstoXmlCrypto.IssuerKeyHash(certificate));
        root.AppendChild(publisher);
    }

    private static byte[] SerializeManifest(XmlDocument document)
    {
        using var stream = new MemoryStream();
        var settings = new XmlWriterSettings
        {
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true),
            Indent = false,
            OmitXmlDeclaration = false,
            NewLineHandling = NewLineHandling.None
        };
        using (var writer = XmlWriter.Create(stream, settings))
            document.Save(writer);
        return stream.ToArray();
    }
}

internal sealed record VstoApplicationIdentity(IReadOnlyDictionary<string, string?> Attributes);
