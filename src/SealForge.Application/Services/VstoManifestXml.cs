using System.Xml;

namespace SealForge.Application.Services;

public sealed class VstoManifestFormatException : Exception
{
    public VstoManifestFormatException(string message) : base(message) { }
}

public sealed record VstoManifestPayloadReference(
    XmlElement Element,
    string Kind,
    string AttributeName,
    string TargetPath);

/// <summary>
/// Safe XML loading and ClickOnce manifest reference discovery shared by
/// bundle preflight, signing, and verification. DTDs and external resolvers
/// are always disabled before any manifest bytes are parsed.
/// </summary>
public static class VstoManifestXml
{
    public const string Asm1Namespace = "urn:schemas-microsoft-com:asm.v1";
    public const string Asm2Namespace = "urn:schemas-microsoft-com:asm.v2";
    public const string DsigNamespace = "http://www.w3.org/2000/09/xmldsig#";
    public const string RelNamespace = "urn:mpeg:mpeg21:2003:01-REL-R-NS";
    public const string AuthenticodeNamespace = "http://schemas.microsoft.com/windows/pki/2005/Authenticode";
    public const string MsrelNamespace = "http://schemas.microsoft.com/windows/rel/2005/reldata";
    public const string ClickOnceV1Namespace = "urn:schemas-microsoft-com:clickonce.v1";
    public const string ClickOnceV2Namespace = "urn:schemas-microsoft-com:clickonce.v2";

    public static XmlDocument Load(byte[] content, long maxCharactersInDocument)
    {
        if (content is null || content.Length == 0)
            throw new VstoManifestFormatException("Manifest is empty.");
        if (maxCharactersInDocument <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxCharactersInDocument));

        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                IgnoreComments = false,
                IgnoreWhitespace = false,
                IgnoreProcessingInstructions = false,
                MaxCharactersInDocument = maxCharactersInDocument,
                MaxCharactersFromEntities = 0,
                CheckCharacters = true
            };
            var document = new XmlDocument
            {
                PreserveWhitespace = true,
                XmlResolver = null
            };
            using var stream = new MemoryStream(content, writable: false);
            using var reader = XmlReader.Create(stream, settings);
            document.Load(reader);
            var root = document.DocumentElement;
            if (root is null ||
                !string.Equals(root.LocalName, "assembly", StringComparison.Ordinal) ||
                !string.Equals(root.NamespaceURI, Asm1Namespace, StringComparison.Ordinal))
            {
                throw new VstoManifestFormatException(
                    "The manifest root must be an asm.v1 assembly element.");
            }

            return document;
        }
        catch (VstoManifestFormatException)
        {
            throw;
        }
        catch (Exception exception) when (exception is XmlException or InvalidOperationException or NotSupportedException)
        {
            throw new VstoManifestFormatException(
                "The manifest is not well-formed XML or uses prohibited XML constructs.");
        }
    }

    public static IReadOnlyList<VstoManifestPayloadReference> FindPayloadReferences(XmlDocument manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var references = new List<VstoManifestPayloadReference>();
        if (manifest.DocumentElement is not null)
            FindPayloadReferences(manifest.DocumentElement, references);
        return references;
    }

    public static XmlElement? FindRootAssemblyIdentity(XmlDocument manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var root = manifest.DocumentElement;
        if (root is null)
            return null;
        foreach (XmlNode child in root.ChildNodes)
        {
            if (child is XmlElement element &&
                string.Equals(element.LocalName, "assemblyIdentity", StringComparison.Ordinal))
                return element;
        }

        return null;
    }

    public static XmlElement? FindDeploymentElement(XmlDocument manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var root = manifest.DocumentElement;
        if (root is null)
            return null;
        foreach (XmlNode child in root.ChildNodes)
        {
            if (child is XmlElement element &&
                string.Equals(element.LocalName, "deployment", StringComparison.Ordinal))
                return element;
        }

        return null;
    }

    public static string? FindRootElementText(XmlDocument manifest, string localName)
    {
        var root = manifest.DocumentElement;
        if (root is null)
            return null;
        foreach (XmlNode child in root.ChildNodes)
        {
            if (child is XmlElement element &&
                string.Equals(element.LocalName, localName, StringComparison.Ordinal))
                return element.InnerText;
        }

        return null;
    }

    private static void FindPayloadReferences(
        XmlElement element,
        List<VstoManifestPayloadReference> references)
    {
        if (string.Equals(element.LocalName, "dependentAssembly", StringComparison.Ordinal) &&
            element.HasAttribute("codebase"))
        {
            references.Add(new VstoManifestPayloadReference(
                element,
                "assembly",
                "codebase",
                element.GetAttribute("codebase")));
        }
        else if (string.Equals(element.LocalName, "file", StringComparison.Ordinal) &&
                 element.HasAttribute("name"))
        {
            references.Add(new VstoManifestPayloadReference(
                element,
                "file",
                "name",
                element.GetAttribute("name")));
        }

        foreach (XmlNode child in element.ChildNodes)
        {
            if (child is XmlElement childElement)
                FindPayloadReferences(childElement, references);
        }
    }
}
