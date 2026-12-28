using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Enums;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Independent fail-closed verification of a signed VSTO bundle. The signer
/// certificate is bound to the authorized permission fingerprint, both
/// ClickOnce signatures and their license bindings are verified, RFC 3161
/// timestamps are checked against the timestamp trust bundle and signer chain
/// against the code-signing trust bundle, and all manifest payload references
/// are recomputed from the bundle bytes.
/// </summary>
public sealed class VstoBundleVerifier : IVstoVerificationTool
{
    private const string RsaKeyValuePath = "ds:KeyValue/ds:RSAKeyValue";

    private readonly AuthenticodeVerificationOptions _options;
    private readonly VstoBundlePreflight _preflight;
    private readonly VstoBundleLimits _limits;

    public VstoBundleVerifier(
        AuthenticodeVerificationOptions options,
        VstoBundlePreflight? preflight = null,
        VstoBundleLimits? limits = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _preflight = preflight ?? new VstoBundlePreflight();
        _limits = limits ?? VstoBundleLimits.Default;
    }

    public async Task<VerificationResult> VerifyAsync(
        string filePath,
        string expectedCertificateFingerprint,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return Failure(
                filePath,
                SigningErrorCode.INPUT_ARTIFACT_NOT_FOUND,
                "VSTO bundle verification input file was not found.",
                "The artifact input path could not be resolved.");
        }

        if (string.IsNullOrWhiteSpace(expectedCertificateFingerprint) ||
            expectedCertificateFingerprint.Length != 64 ||
            !expectedCertificateFingerprint.All(Uri.IsHexDigit))
        {
            return Failure(
                filePath,
                SigningErrorCode.SIGNING_TARGET_MISMATCH,
                "The authorized signer fingerprint is invalid.",
                "A complete certificate SHA-256 fingerprint is required.");
        }

        X509Certificate2Collection codeSigningRoots;
        X509Certificate2Collection timestampRoots;
        try
        {
            codeSigningRoots = VstoTrust.LoadBundle(_options.TrustedCertificateBundlePath);
            timestampRoots = VstoTrust.LoadBundle(_options.TimestampCertificateBundlePath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidOperationException or CryptographicException)
        {
            return Failure(
                filePath,
                SigningErrorCode.TRUST_BUNDLE_UNAVAILABLE,
                "Artifact verification trust bundle is unavailable.",
                exception.Message);
        }

        var expectedFingerprint = expectedCertificateFingerprint.ToLowerInvariant();
        try
        {
            await using var stream = new FileStream(
                filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            var inspection = await _preflight.InspectAsync(stream, _limits, cancellationToken);
            if (!inspection.Success || inspection.Layout is null)
            {
                return Failure(
                    filePath,
                    inspection.Error == VstoBundleError.LimitExceeded
                        ? SigningErrorCode.VSTO_LIMIT_EXCEEDED
                        : SigningErrorCode.VSTO_BUNDLE_INVALID,
                    inspection.Message ?? "The VSTO bundle is invalid.",
                    inspection.Message);
            }

            var layout = inspection.Layout;
            stream.Position = 0;
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
            var entries = archive.Entries.ToDictionary(entry => entry.FullName, StringComparer.Ordinal);
            if (!entries.TryGetValue(layout.ApplicationManifestEntry, out var applicationEntry) ||
                !entries.TryGetValue(layout.DeploymentManifestEntry, out var deploymentEntry))
            {
                return Failure(
                    filePath,
                    SigningErrorCode.VSTO_BUNDLE_INVALID,
                    "A VSTO manifest is missing from the bundle.",
                    null);
            }

            var applicationBytes = await VstoBundlePreflight.ReadBoundedEntryAsync(
                applicationEntry, _limits.MaxManifestBytes, cancellationToken);
            var deploymentBytes = await VstoBundlePreflight.ReadBoundedEntryAsync(
                deploymentEntry, _limits.MaxManifestBytes, cancellationToken);
            var applicationDocument = VstoManifestXml.Load(applicationBytes, _limits.MaxManifestBytes);
            var deploymentDocument = VstoManifestXml.Load(deploymentBytes, _limits.MaxManifestBytes);

            var applicationFailure = await VerifyManifestAsync(
                applicationDocument,
                layout.ApplicationManifestEntry,
                "application",
                expectedFingerprint,
                codeSigningRoots,
                timestampRoots,
                cancellationToken);
            if (applicationFailure is not null)
                return ToFailure(filePath, applicationFailure);

            var deploymentFailure = await VerifyManifestAsync(
                deploymentDocument,
                layout.DeploymentManifestEntry,
                "deployment",
                expectedFingerprint,
                codeSigningRoots,
                timestampRoots,
                cancellationToken);
            if (deploymentFailure is not null)
                return ToFailure(filePath, deploymentFailure);

            var applicationIdentity = VstoManifestXml.FindRootAssemblyIdentity(applicationDocument)
                ?? throw new CryptographicException("The application manifest has no assemblyIdentity.");
            var dependencyFailure = VerifyDeploymentDependency(
                deploymentDocument,
                applicationBytes,
                applicationIdentity,
                layout.ApplicationManifestEntry);
            if (dependencyFailure is not null)
                return ToFailure(filePath, dependencyFailure);

            var payloadFailure = await VerifyPayloadReferencesAsync(
                applicationDocument,
                layout,
                entries,
                cancellationToken);
            if (payloadFailure is not null)
                return ToFailure(filePath, payloadFailure);

            return new VerificationResult(
                filePath,
                true,
                "VSTO bundle signatures, timestamps, and payload references are valid.");
        }
        catch (OperationCanceledException)
        {
            return Failure(
                filePath,
                SigningErrorCode.OPERATION_CANCELLED,
                "Artifact verification was cancelled.",
                "The verification operation was cancelled.");
        }
        catch (Exception exception)
        {
            return Failure(
                filePath,
                SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "VSTO bundle verification failed.",
                exception.Message);
        }
    }

    private sealed record FailureInfo(SigningErrorCode Code, string Message, string? Detail = null);

    private async Task<FailureInfo?> VerifyManifestAsync(
        XmlDocument document,
        string manifestName,
        string role,
        string expectedFingerprint,
        X509Certificate2Collection codeSigningRoots,
        X509Certificate2Collection timestampRoots,
        CancellationToken cancellationToken)
    {
        var root = document.DocumentElement
            ?? throw new CryptographicException($"{role} manifest has no root element.");
        var outerSignature = GetSingleDirectChild(root, "Signature", VstoManifestXml.DsigNamespace);
        if (outerSignature is null)
            return new FailureInfo(
                SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest has no StrongNameSignature.",
                manifestName);

        var outer = ParseSignature(outerSignature, "StrongNameSignature", document);
        if (outer.Failure is not null)
            return outer.Failure;

        var licenseElement = FindLicense(outerSignature);
        if (licenseElement is null)
            return new FailureInfo(
                SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest has no Authenticode license.",
                manifestName);

        var licenseDocument = CloneStandalone(licenseElement);
        var innerSignature = licenseDocument.SelectSingleNode(
            "//ds:Signature[@Id='AuthenticodeSignature']",
            VstoXmlCrypto.CreateNamespaceManager(licenseDocument)) as XmlElement;
        if (innerSignature is null)
            return new FailureInfo(
                SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest has no AuthenticodeSignature.",
                manifestName);
        var inner = ParseSignature(innerSignature, "AuthenticodeSignature", licenseDocument);
        if (inner.Failure is not null)
            return inner.Failure;

        var certificateFailure = TryReadAuthorizedCertificate(
            innerSignature, expectedFingerprint, out var certificate, out var certificateMessage);
        if (certificateFailure is not null)
            return certificateFailure;
        if (certificate is null)
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest signer certificate is missing.");

        using (certificate)
        {
            using var rsa = certificate.GetRSAPublicKey();
            if (rsa is null)
            {
                return new FailureInfo(
                    SigningErrorCode.VSTO_CERTIFICATE_NOT_RSA,
                    $"{role} manifest signer certificate is not RSA.",
                    manifestName);
            }

            var keyInfoFailure = VerifyRsaKeyValue(outerSignature, rsa, role);
            if (keyInfoFailure is not null)
                return keyInfoFailure;
            keyInfoFailure = VerifyRsaKeyValue(innerSignature, rsa, role);
            if (keyInfoFailure is not null)
                return keyInfoFailure;

            var manifestHash = ComputeRootReferenceDigest(document, "StrongNameSignature");
            if (!manifestHash.AsSpan().SequenceEqual(outer.DigestValue))
            {
                return new FailureInfo(
                    SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    $"{role} manifest reference digest is invalid.",
                    manifestName);
            }

            var licenseHash = ComputeNestedReferenceDigest(licenseDocument, "AuthenticodeSignature");
            if (!licenseHash.AsSpan().SequenceEqual(inner.DigestValue))
            {
                return new FailureInfo(
                    SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    $"{role} manifest license digest is invalid.",
                    manifestName);
            }

            var outerVerifyFailure = VerifySignatureValue(outerSignature, outer, rsa, role);
            if (outerVerifyFailure is not null)
                return outerVerifyFailure;
            var innerVerifyFailure = VerifySignatureValue(innerSignature, inner, rsa, role);
            if (innerVerifyFailure is not null)
                return innerVerifyFailure;

            var bindingFailure = VerifyLicenseBindings(
                licenseDocument,
                document,
                manifestHash,
                certificate,
                role);
            if (bindingFailure is not null)
                return bindingFailure;

            var timestampFailure = VerifyTimestamp(
                innerSignature,
                inner.SignatureValue,
                timestampRoots,
                role,
                out var timestampedAt);
            if (timestampFailure is not null)
                return timestampFailure;

            if (!VstoTrust.TryVerifySignerChain(
                    certificate, codeSigningRoots, timestampedAt, out var chainError))
            {
                return new FailureInfo(
                    SigningErrorCode.CHAIN_BROKEN,
                    $"{role} manifest signer certificate chain is not trusted.",
                    chainError);
            }

            var publisherFailure = VerifyPublisherIdentity(root, certificate, role);
            if (publisherFailure is not null)
                return publisherFailure;

            var identity = VstoManifestXml.FindRootAssemblyIdentity(document)
                ?? throw new CryptographicException("The manifest has no assemblyIdentity.");
            if (!string.Equals(
                    identity.GetAttribute("publicKeyToken"),
                    VstoXmlCrypto.PublicKeyToken(certificate),
                    StringComparison.OrdinalIgnoreCase))
            {
                return new FailureInfo(
                    SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    $"{role} manifest publicKeyToken does not match the authorized certificate.",
                    manifestName);
            }

            var signatureCount = CountElements(document, "Signature", VstoManifestXml.DsigNamespace);
            if (signatureCount != 2)
            {
                return new FailureInfo(
                    SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    $"{role} manifest contains unexpected XML signatures.",
                    manifestName);
            }
        }

        return null;
    }

    private sealed record ParsedSignature(
        XmlElement SignedInfo,
        byte[] SignatureValue,
        byte[] DigestValue,
        FailureInfo? Failure);

    private static ParsedSignature ParseSignature(
        XmlElement signature,
        string expectedId,
        XmlDocument ownerDocument)
    {
        var failure = (FailureInfo?)null;
        if (!string.Equals(signature.GetAttribute("Id"), expectedId, StringComparison.Ordinal))
            failure = new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"XML signature Id is not {expectedId}.");

        var signedInfo = GetSingleDirectChild(signature, "SignedInfo", VstoManifestXml.DsigNamespace);
        var signatureValueElement = GetSingleDirectChild(signature, "SignatureValue", VstoManifestXml.DsigNamespace);
        var keyInfo = GetSingleDirectChild(signature, "KeyInfo", VstoManifestXml.DsigNamespace);
        if (failure is null && (signedInfo is null || signatureValueElement is null || keyInfo is null))
            failure = new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "XML signature is missing a required child element.");
        if (failure is not null || signedInfo is null || signatureValueElement is null)
            return new ParsedSignature(signedInfo!, Array.Empty<byte>(), Array.Empty<byte>(), failure);

        var canonicalization = GetSingleDirectChild(signedInfo, "CanonicalizationMethod", VstoManifestXml.DsigNamespace);
        var signatureMethod = GetSingleDirectChild(signedInfo, "SignatureMethod", VstoManifestXml.DsigNamespace);
        if (failure is null &&
            (canonicalization is null ||
             !string.Equals(canonicalization.GetAttribute("Algorithm"), VstoXmlCrypto.ExcC14NUri, StringComparison.Ordinal) ||
             signatureMethod is null ||
             !string.Equals(signatureMethod.GetAttribute("Algorithm"), VstoXmlCrypto.LegacyRsaSha256Uri, StringComparison.Ordinal)))
        {
            failure = new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "XML signature uses an unsupported canonicalization or signature algorithm.");
        }

        var references = GetDirectChildren(signedInfo, "Reference", VstoManifestXml.DsigNamespace);
        if (failure is null &&
            (references.Count != 1 || references[0].GetAttribute("URI") != string.Empty))
        {
            failure = new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "XML signature reference is not the required empty-URI enveloped reference.");
        }

        byte[] digest = Array.Empty<byte>();
        if (failure is null)
        {
            var reference = references[0];
            var transforms = GetDirectChildren(reference, "Transforms", VstoManifestXml.DsigNamespace);
            var transformElements = transforms.Count == 1
                ? GetDirectChildren(transforms[0], "Transform", VstoManifestXml.DsigNamespace)
                : [];
            if (transformElements.Count != 2 ||
                !string.Equals(transformElements[0].GetAttribute("Algorithm"), VstoXmlCrypto.EnvelopedSignatureUri, StringComparison.Ordinal) ||
                !string.Equals(transformElements[1].GetAttribute("Algorithm"), VstoXmlCrypto.ExcC14NUri, StringComparison.Ordinal))
            {
                failure = new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    "XML signature transforms are not the required enveloped and exclusive-c14n transforms.");
            }

            var digestMethod = GetSingleDirectChild(reference, "DigestMethod", VstoManifestXml.DsigNamespace);
            var digestValue = GetSingleDirectChild(reference, "DigestValue", VstoManifestXml.DsigNamespace);
            if (failure is null &&
                (digestMethod is null ||
                 !string.Equals(digestMethod.GetAttribute("Algorithm"), VstoXmlCrypto.LegacySha256Uri, StringComparison.Ordinal) ||
                 digestValue is null))
            {
                failure = new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    "XML signature digest method is not SHA-256.");
            }

            if (failure is null)
            {
                try
                {
                    digest = Convert.FromBase64String(digestValue!.InnerText);
                    if (digest.Length != 32)
                        failure = new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                            "XML signature digest length is not SHA-256.");
                }
                catch (FormatException)
                {
                    failure = new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                        "XML signature digest is not valid base64.");
                }
            }
        }

        byte[] signatureValue = Array.Empty<byte>();
        try
        {
            signatureValue = Convert.FromBase64String(signatureValueElement.InnerText);
            if (signatureValue.Length == 0)
                failure ??= new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    "XML signature value is empty.");
        }
        catch (FormatException)
        {
            failure ??= new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "XML signature value is not valid base64.");
        }

        return new ParsedSignature(signedInfo, signatureValue, digest, failure);
    }

    private static FailureInfo? TryReadAuthorizedCertificate(
        XmlElement innerSignature,
        string expectedFingerprint,
        out X509Certificate2? certificate,
        out string? message)
    {
        certificate = null;
        message = null;
        var keyInfo = GetSingleDirectChild(innerSignature, "KeyInfo", VstoManifestXml.DsigNamespace);
        if (keyInfo is null)
        {
            message = "The manifest signer KeyInfo is missing.";
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED, message);
        }

        var x509Data = GetDirectChildren(keyInfo, "X509Data", VstoManifestXml.DsigNamespace);
        var certElements = x509Data.Count == 1
            ? GetDirectChildren(x509Data[0], "X509Certificate", VstoManifestXml.DsigNamespace)
            : [];
        if (certElements.Count != 1)
        {
            message = "The manifest must contain exactly one embedded signer certificate.";
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED, message);
        }

        byte[] der;
        try
        {
            der = Convert.FromBase64String(certElements[0].InnerText);
        }
        catch (FormatException)
        {
            message = "The embedded signer certificate is not valid base64.";
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED, message);
        }

        var fingerprint = Convert.ToHexStringLower(SHA256.HashData(der));
        if (!string.Equals(fingerprint, expectedFingerprint, StringComparison.Ordinal))
        {
            message = "The manifest signer certificate does not match the authorized fingerprint.";
            return new FailureInfo(SigningErrorCode.SIGNING_TARGET_MISMATCH, message);
        }

        try
        {
            certificate = X509CertificateLoader.LoadCertificate(der);
            return null;
        }
        catch (CryptographicException)
        {
            message = "The embedded signer certificate could not be loaded.";
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED, message);
        }
    }

    private static FailureInfo? VerifyRsaKeyValue(
        XmlElement signature, RSA publicKey, string role)
    {
        var keyInfo = GetSingleDirectChild(signature, "KeyInfo", VstoManifestXml.DsigNamespace);
        var rsaKeyValue = keyInfo?.SelectSingleNode(RsaKeyValuePath, VstoXmlCrypto.CreateNamespaceManager(keyInfo))
            as XmlElement;
        if (rsaKeyValue is null)
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest signature has no RSAKeyValue.");

        var modulusElement = GetSingleDirectChild(rsaKeyValue, "Modulus", VstoManifestXml.DsigNamespace);
        var exponentElement = GetSingleDirectChild(rsaKeyValue, "Exponent", VstoManifestXml.DsigNamespace);
        if (modulusElement is null || exponentElement is null)
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest RSAKeyValue is incomplete.");

        try
        {
            var modulus = Convert.FromBase64String(modulusElement.InnerText);
            var exponent = Convert.FromBase64String(exponentElement.InnerText);
            var parameters = publicKey.ExportParameters(false);
            if (!modulus.AsSpan().SequenceEqual(parameters.Modulus) ||
                !exponent.AsSpan().SequenceEqual(parameters.Exponent))
            {
                return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    $"{role} manifest RSAKeyValue does not match the authorized certificate.");
            }
        }
        catch (Exception exception) when (exception is FormatException or CryptographicException)
        {
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest RSAKeyValue is malformed.");
        }

        return null;
    }

    private static byte[] ComputeRootReferenceDigest(XmlDocument document, string signatureId)
    {
        var clone = (XmlDocument)document.CloneNode(deep: true);
        var root = clone.DocumentElement!;
        foreach (XmlNode child in root.ChildNodes)
        {
            if (child is XmlElement element &&
                string.Equals(element.LocalName, "Signature", StringComparison.Ordinal) &&
                string.Equals(element.NamespaceURI, VstoManifestXml.DsigNamespace, StringComparison.Ordinal) &&
                string.Equals(element.GetAttribute("Id"), signatureId, StringComparison.Ordinal))
            {
                root.RemoveChild(child);
                break;
            }
        }

        return SHA256.HashData(VstoXmlCrypto.CanonicalizeDocument(clone));
    }

    private static byte[] ComputeNestedReferenceDigest(XmlDocument document, string signatureId)
    {
        var clone = (XmlDocument)document.CloneNode(deep: true);
        var signature = FindSignatureById(clone, signatureId);
        if (signature is null)
            throw new CryptographicException("The nested XML signature is missing.");
        signature.ParentNode?.RemoveChild(signature);
        return SHA256.HashData(VstoXmlCrypto.CanonicalizeDocument(clone));
    }

    private static FailureInfo? VerifySignatureValue(
        XmlElement signature, ParsedSignature parsed, RSA publicKey, string role)
    {
        try
        {
            var canonicalSignedInfo = VstoXmlCrypto.CanonicalizeElement(parsed.SignedInfo);
            if (!publicKey.VerifyData(
                    canonicalSignedInfo,
                    parsed.SignatureValue,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1))
            {
                return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    $"{role} manifest XML signature is invalid.");
            }
        }
        catch (CryptographicException)
        {
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest XML signature could not be verified.");
        }

        return null;
    }

    private static FailureInfo? VerifyLicenseBindings(
        XmlDocument licenseDocument,
        XmlDocument manifestDocument,
        byte[] manifestHash,
        X509Certificate2 certificate,
        string role)
    {
        var manifestIdentity = licenseDocument.SelectSingleNode(
            "//as:ManifestInformation/as:assemblyIdentity",
            VstoXmlCrypto.CreateNamespaceManager(licenseDocument)) as XmlElement;
        var rootIdentity = VstoManifestXml.FindRootAssemblyIdentity(manifestDocument);
        if (manifestIdentity is null || rootIdentity is null ||
            !AttributesEqual(manifestIdentity, rootIdentity))
        {
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest license assemblyIdentity does not match the manifest.");
        }

        var information = licenseDocument.SelectSingleNode(
            "//as:ManifestInformation", VstoXmlCrypto.CreateNamespaceManager(licenseDocument)) as XmlElement;
        if (information is null)
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest license has no ManifestInformation.");
        if (!string.Equals(
                information.GetAttribute("Hash"),
                VstoXmlCrypto.ReverseHex(manifestHash),
                StringComparison.OrdinalIgnoreCase))
        {
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest ManifestInformation hash does not match the manifest.");
        }

        var subject = licenseDocument.SelectSingleNode(
            "//as:AuthenticodePublisher/as:X509SubjectName", VstoXmlCrypto.CreateNamespaceManager(licenseDocument));
        if (subject is null || !string.Equals(subject.InnerText, certificate.Subject, StringComparison.Ordinal))
        {
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest license publisher does not match the signer certificate.");
        }

        return null;
    }

    private static FailureInfo? VerifyPublisherIdentity(
        XmlElement manifestRoot, X509Certificate2 certificate, string role)
    {
        var publishers = GetDirectChildren(manifestRoot, "publisherIdentity", VstoManifestXml.Asm2Namespace);
        if (publishers.Count != 1)
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest must contain exactly one publisherIdentity.");
        var publisher = publishers[0];
        if (!string.Equals(publisher.GetAttribute("name"), certificate.Subject, StringComparison.Ordinal))
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest publisherIdentity name does not match the signer certificate.");
        if (!string.Equals(
                publisher.GetAttribute("issuerKeyHash"),
                VstoXmlCrypto.IssuerKeyHash(certificate),
                StringComparison.OrdinalIgnoreCase))
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                $"{role} manifest publisherIdentity issuerKeyHash does not match the signer certificate.");
        return null;
    }

    private static FailureInfo? VerifyTimestamp(
        XmlElement innerSignature,
        byte[] signatureValue,
        X509Certificate2Collection timestampRoots,
        string role,
        out DateTimeOffset timestampedAt)
    {
        timestampedAt = default;
        var timestamps = new List<XmlElement>();
        foreach (XmlNode child in innerSignature.ChildNodes)
        {
            if (child is not XmlElement element ||
                !string.Equals(element.LocalName, "Object", StringComparison.Ordinal) ||
                !string.Equals(element.NamespaceURI, VstoManifestXml.DsigNamespace, StringComparison.Ordinal))
                continue;
            foreach (XmlNode objectChild in element.ChildNodes)
            {
                if (objectChild is XmlElement timestampElement &&
                    string.Equals(timestampElement.LocalName, "Timestamp", StringComparison.Ordinal) &&
                    string.Equals(timestampElement.NamespaceURI, VstoManifestXml.AuthenticodeNamespace, StringComparison.Ordinal))
                    timestamps.Add(timestampElement);
            }
        }

        if (timestamps.Count != 1)
            return new FailureInfo(SigningErrorCode.TIMESTAMP_UNTRUSTED,
                $"{role} manifest must contain exactly one RFC 3161 timestamp.");

        byte[] tokenBytes;
        try
        {
            tokenBytes = Convert.FromBase64String(timestamps[0].InnerText);
        }
        catch (FormatException)
        {
            return new FailureInfo(SigningErrorCode.TIMESTAMP_UNTRUSTED,
                $"{role} manifest timestamp is not valid base64.");
        }

        if (!VstoTrust.TryVerifyTimestampToken(
                tokenBytes, signatureValue, timestampRoots, out timestampedAt, out var error))
        {
            return new FailureInfo(SigningErrorCode.TIMESTAMP_UNTRUSTED,
                $"{role} manifest timestamp is invalid.", error);
        }

        return null;
    }

    private static FailureInfo? VerifyDeploymentDependency(
        XmlDocument deploymentDocument,
        byte[] applicationManifestBytes,
        XmlElement applicationIdentity,
        string applicationManifestEntry)
    {
        var root = deploymentDocument.DocumentElement!;
        var dependencies = new List<XmlElement>();
        FindElements(root, "dependentAssembly", VstoManifestXml.Asm2Namespace, dependencies);
        var withCodebase = dependencies.Where(element => element.HasAttribute("codebase")).ToList();
        if (withCodebase.Count != 1)
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "The deployment manifest must reference exactly one application manifest.",
                applicationManifestEntry);

        var dependency = withCodebase[0];
        if (!string.Equals(
                dependency.GetAttribute("size"),
                applicationManifestBytes.LongLength.ToString(System.Globalization.CultureInfo.InvariantCulture),
                StringComparison.Ordinal))
        {
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "The deployment manifest application-manifest size does not match the signed manifest.",
                applicationManifestEntry);
        }

        var dependencyIdentity = GetSingleDirectChild(dependency, "assemblyIdentity", VstoManifestXml.Asm2Namespace)
            ?? GetSingleDirectChild(dependency, "assemblyIdentity", VstoManifestXml.Asm1Namespace);
        if (dependencyIdentity is null || !AttributesEqual(dependencyIdentity, applicationIdentity))
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "The deployment dependency assemblyIdentity does not match the application manifest.",
                applicationManifestEntry);

        var hash = GetSingleDirectChild(dependency, "hash", VstoManifestXml.Asm2Namespace);
        if (hash is null ||
            !string.Equals(
                GetSingleDirectChild(hash, "DigestMethod", VstoManifestXml.DsigNamespace)?.GetAttribute("Algorithm"),
                VstoXmlCrypto.LegacySha256Uri,
                StringComparison.Ordinal))
        {
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "The deployment dependency has no SHA-256 hash element.",
                applicationManifestEntry);
        }

        var digestValue = GetSingleDirectChild(hash, "DigestValue", VstoManifestXml.DsigNamespace);
        if (digestValue is null ||
            !string.Equals(
                digestValue.InnerText.Trim(),
                VstoXmlCrypto.ComputeSha256Base64(applicationManifestBytes),
                StringComparison.Ordinal))
        {
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "The deployment dependency hash does not match the signed application manifest.",
                applicationManifestEntry);
        }

        return null;
    }

    private async Task<FailureInfo?> VerifyPayloadReferencesAsync(
        XmlDocument applicationDocument,
        VstoBundleLayout layout,
        Dictionary<string, ZipArchiveEntry> entries,
        CancellationToken cancellationToken)
    {
        var references = VstoManifestXml.FindPayloadReferences(applicationDocument);
        if (references.Count != layout.PayloadReferences.Count)
            return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                "The application manifest payload references changed during verification.");

        for (var index = 0; index < references.Count; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var reference = references[index];
            var layoutReference = layout.PayloadReferences[index];
            if (!string.Equals(reference.Element.GetAttribute(reference.AttributeName), layoutReference.TargetPath, StringComparison.Ordinal) ||
                !entries.TryGetValue(layoutReference.EntryName, out var entry))
            {
                return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    "An application manifest payload reference is missing from the bundle.",
                    layoutReference.TargetPath);
            }

            var hash = GetSingleDirectChild(reference.Element, "hash", VstoManifestXml.Asm2Namespace);
            if (hash is null)
                return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    "An application manifest payload reference has no hash.",
                    layoutReference.TargetPath);
            var digestMethod = GetSingleDirectChild(hash, "DigestMethod", VstoManifestXml.DsigNamespace);
            var digestValue = GetSingleDirectChild(hash, "DigestValue", VstoManifestXml.DsigNamespace);
            if (digestMethod is null ||
                !string.Equals(digestMethod.GetAttribute("Algorithm"), VstoXmlCrypto.LegacySha256Uri, StringComparison.Ordinal) ||
                digestValue is null)
            {
                return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    "An application manifest payload reference uses an unsupported digest method.",
                    layoutReference.TargetPath);
            }

            var actual = await ComputeEntrySha256Base64Async(entry, cancellationToken);
            if (!string.Equals(actual, digestValue.InnerText.Trim(), StringComparison.Ordinal) ||
                !string.Equals(
                    reference.Element.GetAttribute("size"),
                    entry.Length.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    StringComparison.Ordinal))
            {
                return new FailureInfo(SigningErrorCode.VSTO_VERIFICATION_FAILED,
                    "An application manifest payload hash or size does not match the bundle file.",
                    layoutReference.TargetPath);
            }
        }

        return null;
    }

    private async Task<string> ComputeEntrySha256Base64Async(
        ZipArchiveEntry entry, CancellationToken cancellationToken)
    {
        if (entry.Length > _limits.MaxEntryBytes)
            throw new InvalidDataException("A referenced payload exceeds the size limit.");
        await using var stream = entry.Open();
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[81920];
        long total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken);
            if (read == 0)
                break;
            total += read;
            if (total > _limits.MaxEntryBytes)
                throw new InvalidDataException("A referenced payload exceeds the size limit.");
            hasher.AppendData(buffer, 0, read);
        }

        if (total != entry.Length)
            throw new InvalidDataException("A referenced payload has an inconsistent declared length.");
        return Convert.ToBase64String(hasher.GetHashAndReset());
    }

    private static XmlElement? FindLicense(XmlElement outerSignature)
    {
        var keyInfo = GetSingleDirectChild(outerSignature, "KeyInfo", VstoManifestXml.DsigNamespace);
        if (keyInfo is null)
            return null;
        var relData = GetSingleDirectChild(keyInfo, "RelData", VstoManifestXml.MsrelNamespace);
        if (relData is null)
            return null;
        return GetSingleDirectChild(relData, "license", VstoManifestXml.RelNamespace);
    }

    private static XmlDocument CloneStandalone(XmlElement element)
    {
        var document = new XmlDocument
        {
            PreserveWhitespace = true,
            XmlResolver = null
        };
        var clone = (XmlElement)document.ImportNode(element, deep: true);
        document.AppendChild(clone);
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
                clone.Attributes.Append((XmlAttribute)document.ImportNode(attribute, deep: true));
            }

            parent = parent.ParentNode;
        }

        return document;
    }

    private static XmlElement? FindSignatureById(XmlDocument document, string id)
    {
        var signatures = new List<XmlElement>();
        FindElements(document.DocumentElement!, "Signature", VstoManifestXml.DsigNamespace, signatures);
        return signatures.SingleOrDefault(element =>
            string.Equals(element.GetAttribute("Id"), id, StringComparison.Ordinal));
    }

    private static XmlElement? GetSingleDirectChild(XmlElement parent, string localName, string namespaceUri)
    {
        var children = GetDirectChildren(parent, localName, namespaceUri);
        return children.Count == 1 ? children[0] : null;
    }

    private static List<XmlElement> GetDirectChildren(XmlElement parent, string localName, string namespaceUri)
    {
        var result = new List<XmlElement>();
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is XmlElement element &&
                string.Equals(element.LocalName, localName, StringComparison.Ordinal) &&
                string.Equals(element.NamespaceURI, namespaceUri, StringComparison.Ordinal))
                result.Add(element);
        }

        return result;
    }

    private static void FindElements(
        XmlElement parent, string localName, string namespaceUri, List<XmlElement> result)
    {
        foreach (XmlNode child in parent.ChildNodes)
        {
            if (child is not XmlElement element)
                continue;
            if (string.Equals(element.LocalName, localName, StringComparison.Ordinal) &&
                string.Equals(element.NamespaceURI, namespaceUri, StringComparison.Ordinal))
                result.Add(element);
            FindElements(element, localName, namespaceUri, result);
        }
    }

    private static bool AttributesEqual(XmlElement left, XmlElement right)
    {
        var leftAttributes = ReadIdentityAttributes(left);
        var rightAttributes = ReadIdentityAttributes(right);
        if (leftAttributes.Count != rightAttributes.Count)
            return false;
        foreach (var pair in leftAttributes)
        {
            if (!rightAttributes.TryGetValue(pair.Key, out var value) ||
                !string.Equals(value, pair.Value, StringComparison.Ordinal))
                return false;
        }

        return true;
    }

    private static Dictionary<string, string> ReadIdentityAttributes(XmlElement element)
    {
        var attributes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (XmlAttribute attribute in element.Attributes)
        {
            if (attribute.Name == "xmlns" || attribute.Prefix == "xmlns")
                continue;
            attributes[attribute.LocalName] = attribute.Value;
        }

        return attributes;
    }

    private static int CountElements(XmlDocument document, string localName, string namespaceUri)
    {
        var elements = new List<XmlElement>();
        if (document.DocumentElement is not null)
            FindElements(document.DocumentElement, localName, namespaceUri, elements);
        return elements.Count;
    }

    private static VerificationResult ToFailure(string filePath, FailureInfo failure) =>
        Failure(filePath, failure.Code, failure.Message, failure.Detail);

    private static VerificationResult Failure(
        string filePath, SigningErrorCode code, string message, string? detail) =>
        new(filePath, false, message, code, detail);
}
