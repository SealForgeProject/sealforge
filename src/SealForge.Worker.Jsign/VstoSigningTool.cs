using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using Net.Pkcs11Interop.Common;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Enums;

namespace SealForge.Worker.Jsign;

internal sealed record VstoKeyOpenOutcome(
    bool Success,
    string? Message,
    VstoKeyHandle? Key)
{
    public static VstoKeyOpenOutcome Ok(VstoKeyHandle key) => new(true, null, key);
    public static VstoKeyOpenOutcome Fail(string message) => new(false, message, null);
}

internal sealed class VstoKeyHandle : IAsyncDisposable
{
    private readonly Func<byte[], byte[]> _sign;
    private readonly Func<ValueTask> _dispose;

    public VstoKeyHandle(
        byte[] certificateDer,
        string certificateLabel,
        ulong slotId,
        Func<byte[], byte[]> sign,
        Func<ValueTask> dispose)
    {
        CertificateDer = certificateDer;
        CertificateLabel = certificateLabel;
        SlotId = slotId;
        _sign = sign;
        _dispose = dispose;
    }

    public byte[] CertificateDer { get; }
    public string CertificateLabel { get; }
    public ulong SlotId { get; }

    public byte[] Sign(byte[] data) => _sign(data);

    public ValueTask DisposeAsync() => _dispose();
}

internal interface IVstoKeyOpener
{
    Task<VstoKeyOpenOutcome> OpenAsync(SigningTarget target, CancellationToken cancellationToken);
}

internal sealed class Pkcs11VstoKeyOpener(Pkcs11KeyAccessProvider provider) : IVstoKeyOpener
{
    public async Task<VstoKeyOpenOutcome> OpenAsync(
        SigningTarget target, CancellationToken cancellationToken)
    {
        var result = await provider.OpenSigningSessionAsync(target, cancellationToken);
        if (!result.Success || result.Session is null)
            return VstoKeyOpenOutcome.Fail(result.Message ?? "PKCS#11 signing session could not be opened.");

        var session = result.Session;
        return VstoKeyOpenOutcome.Ok(new VstoKeyHandle(
            session.CertificateDer,
            session.CertificateLabel,
            session.SlotId,
            signatureBytes => session.SignSha256RsaPkcs(signatureBytes),
            () => session.DisposeAsync()));
    }
}

/// <summary>
/// Signs the two ClickOnce manifests of a VSTO bundle in place. Payload files
/// are hashed from the bundle, the application manifest is signed and
/// timestamped first, then the deployment manifest is updated from the exact
/// signed application manifest bytes and signed/timestamped with the same key.
/// </summary>
public sealed class VstoSigningTool : IVstoSigningTool
{
    private sealed class VstoTimestampStageException : Exception
    {
        public VstoTimestampStageException(string message) : base(message) { }
    }

    private readonly IVstoKeyOpener _keyOpener;
    private readonly VstoTimestampClient _timestampClient;
    private readonly VstoBundlePreflight _preflight;
    private readonly VstoBundleLimits _limits;

    public VstoSigningTool(
        Pkcs11KeyAccessProvider keyAccessProvider,
        VstoTimestampClient timestampClient,
        VstoBundlePreflight? preflight = null,
        VstoBundleLimits? limits = null)
        : this(new Pkcs11VstoKeyOpener(keyAccessProvider), timestampClient, preflight, limits)
    {
    }

    internal VstoSigningTool(
        IVstoKeyOpener keyOpener,
        VstoTimestampClient timestampClient,
        VstoBundlePreflight? preflight = null,
        VstoBundleLimits? limits = null)
    {
        _keyOpener = keyOpener ?? throw new ArgumentNullException(nameof(keyOpener));
        _timestampClient = timestampClient ?? throw new ArgumentNullException(nameof(timestampClient));
        _preflight = preflight ?? new VstoBundlePreflight();
        _limits = limits ?? VstoBundleLimits.Default;
    }

    public async Task<VstoSigningResult> SignAsync(
        string filePath,
        SigningTarget target,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return Failure(
                filePath, VstoSigningStage.Preflight, "Input artifact not found.",
                SigningErrorCode.INPUT_ARTIFACT_NOT_FOUND, "The VSTO bundle path is unavailable.");
        }

        if (target is null)
        {
            return Failure(
                filePath, VstoSigningStage.Preflight, "Signing target is missing.",
                SigningErrorCode.SIGNING_CONFIGURATION_INVALID, "The authorized signing target is missing.");
        }

        if (!TimestampAuthorityUrl.TryNormalize(target.TimestampUrl, out _, out _) ||
            string.IsNullOrWhiteSpace(target.TimestampUrl))
        {
            return Failure(
                filePath, VstoSigningStage.Timestamp, "Timestamp URL is not configured.",
                SigningErrorCode.SIGNING_CONFIGURATION_INVALID,
                "Timestamping is mandatory and requires a configured timestamp URL.");
        }

        VstoBundleLayout layout;
        IReadOnlyList<VstoPayloadFileInfo> payloads;
        byte[] applicationBytes;
        byte[] deploymentBytes;
        var deploymentManifestCopies = new List<string>();
        try
        {
            using var inputStream = new FileStream(
                filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            var inspection = await _preflight.InspectAsync(inputStream, _limits, cancellationToken);
            if (!inspection.Success || inspection.Layout is null)
            {
                var errorCode = inspection.Error == VstoBundleError.LimitExceeded ||
                                inspection.Error == VstoBundleError.InvalidArchive &&
                                inspection.Message?.Contains("limit", StringComparison.OrdinalIgnoreCase) == true
                    ? SigningErrorCode.VSTO_LIMIT_EXCEEDED
                    : SigningErrorCode.VSTO_BUNDLE_INVALID;
                return Failure(
                    filePath, VstoSigningStage.Preflight,
                    inspection.Message ?? "The VSTO bundle could not be prepared for signing.",
                    errorCode, inspection.Message);
            }

            layout = inspection.Layout;
            inputStream.Position = 0;
            using var archive = new ZipArchive(inputStream, ZipArchiveMode.Read, leaveOpen: true);
            var entries = archive.Entries.ToDictionary(entry => entry.FullName, StringComparer.Ordinal);
            var payloadList = new List<VstoPayloadFileInfo>(layout.PayloadReferences.Count);
            foreach (var reference in layout.PayloadReferences)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var entry = entries[reference.EntryName];
                var hash = await ComputeEntrySha256Async(entry, _limits, cancellationToken);
                payloadList.Add(new VstoPayloadFileInfo(entry.Length, hash));
            }

            payloads = payloadList;
            applicationBytes = await VstoBundlePreflight.ReadBoundedEntryAsync(
                entries[layout.ApplicationManifestEntry], _limits.MaxManifestBytes, cancellationToken);
            deploymentBytes = await VstoBundlePreflight.ReadBoundedEntryAsync(
                entries[layout.DeploymentManifestEntry], _limits.MaxManifestBytes, cancellationToken);
            foreach (var candidate in entries.Values)
            {
                if (string.Equals(candidate.FullName, layout.DeploymentManifestEntry, StringComparison.Ordinal) ||
                    candidate.FullName.EndsWith('/') ||
                    !candidate.FullName.EndsWith(".vsto", StringComparison.OrdinalIgnoreCase) ||
                    candidate.Length != deploymentBytes.LongLength)
                    continue;
                var candidateBytes = await VstoBundlePreflight.ReadBoundedEntryAsync(
                    candidate, _limits.MaxManifestBytes, cancellationToken);
                if (candidateBytes.AsSpan().SequenceEqual(deploymentBytes))
                    deploymentManifestCopies.Add(candidate.FullName);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is InvalidDataException or VstoBundlePreflight.BundleEntryException or IOException or UnauthorizedAccessException)
        {
            return Failure(
                filePath, VstoSigningStage.Preflight,
                "The VSTO bundle could not be prepared for signing.",
                SigningErrorCode.VSTO_BUNDLE_INVALID, exception.Message);
        }

        var open = await _keyOpener.OpenAsync(target, cancellationToken);
        if (!open.Success || open.Key is null)
        {
            return Failure(
                filePath, VstoSigningStage.Sign,
                "Signing key validation failed.",
                SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE,
                open.Message);
        }

        await using var key = open.Key;
        VstoSignedManifest signedApplication;
        VstoSignedManifest signedDeployment;
        {
            X509Certificate2 certificate;
            try
            {
                certificate = X509CertificateLoader.LoadCertificate(key.CertificateDer);
            }
            catch (CryptographicException)
            {
                return Failure(
                    filePath, VstoSigningStage.Sign,
                    "The authorized certificate could not be loaded.",
                    SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE);
            }

            using (certificate)
            {
                using var publicRsa = certificate.GetRSAPublicKey();
                if (publicRsa is null)
                {
                    return Failure(
                        filePath, VstoSigningStage.Sign,
                        "VSTO signing requires an RSA certificate.",
                        SigningErrorCode.VSTO_CERTIFICATE_NOT_RSA);
                }

                var applicationDocument = VstoManifestXml.Load(applicationBytes, _limits.MaxManifestBytes);
                var deploymentDocument = VstoManifestXml.Load(deploymentBytes, _limits.MaxManifestBytes);

                long payloadCount;
                try
                {
                    payloadCount = VstoManifestXml.FindPayloadReferences(applicationDocument).Count;
                }
                catch (Exception exception) when (exception is XmlException or InvalidOperationException)
                {
                    return Failure(
                        filePath, VstoSigningStage.Preflight,
                        "The application manifest could not be read.",
                        SigningErrorCode.VSTO_BUNDLE_INVALID, exception.Message);
                }

                if (payloadCount != payloads.Count)
                {
                    return Failure(
                        filePath, VstoSigningStage.Preflight,
                        "The application manifest payload references changed during signing.",
                        SigningErrorCode.VSTO_BUNDLE_INVALID);
                }

                Func<byte[], CancellationToken, Task<(byte[] EncodedToken, DateTimeOffset TimestampedAt)>> timestamp =
                    async (signatureBytes, ct) =>
                    {
                        try
                        {
                            return await _timestampClient.RequestTimestampAsync(signatureBytes, target, ct);
                        }
                        catch (VstoTimestampException exception)
                        {
                            throw new VstoTimestampStageException(exception.Message);
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested)
                        {
                            throw;
                        }
                        catch (Exception exception)
                        {
                            throw new VstoTimestampStageException(
                                "The RFC 3161 timestamp request failed: " + exception.GetType().Name);
                        }
                    };

                try
                {
                    signedApplication = await VstoManifestSigner.SignApplicationManifestAsync(
                        applicationDocument,
                        certificate,
                        payloads,
                        key.Sign,
                        timestamp,
                        cancellationToken);

                    var applicationIdentity = VstoManifestSigner.ReadRootIdentity(
                        signedApplication.Bytes, _limits.MaxManifestBytes);
                    signedDeployment = await VstoManifestSigner.SignDeploymentManifestAsync(
                        deploymentDocument,
                        signedApplication.Bytes,
                        applicationIdentity,
                        certificate,
                        key.Sign,
                        timestamp,
                        cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (VstoTimestampStageException exception)
                {
                    return Failure(
                        filePath, VstoSigningStage.Timestamp,
                        "Timestamping failed.",
                        SigningErrorCode.VSTO_TIMESTAMP_FAILED, exception.Message);
                }
                catch (Pkcs11Exception exception)
                {
                    return Failure(
                        filePath, VstoSigningStage.Sign,
                        "PKCS#11 signing failed.",
                        SigningErrorCode.SIGNING_COMMAND_FAILED, exception.Message);
                }
                catch (CryptographicException exception)
                {
                    return Failure(
                        filePath, VstoSigningStage.Sign,
                        "VSTO manifest signing failed.",
                        SigningErrorCode.VSTO_MANIFEST_SIGN_FAILED, exception.Message);
                }
                catch (VstoManifestFormatException exception)
                {
                    return Failure(
                        filePath, VstoSigningStage.Preflight,
                        "The VSTO manifest could not be read.",
                        SigningErrorCode.VSTO_BUNDLE_INVALID, exception.Message);
                }
            }
        }

        var tempPath = filePath + ".vsto.tmp";
        TryDelete(tempPath);
        try
        {
            await using (var inputStream = new FileStream(
                             filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var sourceArchive = new ZipArchive(inputStream, ZipArchiveMode.Read, leaveOpen: true))
            await using (var outputStream = new FileStream(
                             tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var targetArchive = new ZipArchive(outputStream, ZipArchiveMode.Create, leaveOpen: true))
            {
                long copiedTotalBytes = 0;
                foreach (var entry in sourceArchive.Entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (string.Equals(entry.FullName, layout.ApplicationManifestEntry, StringComparison.Ordinal))
                    {
                        await WriteEntryAsync(targetArchive, entry, signedApplication.Bytes, cancellationToken);
                        copiedTotalBytes += signedApplication.Bytes.Length;
                    }
                    else if (string.Equals(entry.FullName, layout.DeploymentManifestEntry, StringComparison.Ordinal) ||
                             deploymentManifestCopies.Contains(entry.FullName, StringComparer.Ordinal))
                    {
                        await WriteEntryAsync(targetArchive, entry, signedDeployment.Bytes, cancellationToken);
                        copiedTotalBytes += signedDeployment.Bytes.Length;
                    }
                    else
                    {
                        var outputEntry = targetArchive.CreateEntry(entry.FullName, CompressionLevel.Optimal);
                        if (entry.FullName.EndsWith('/'))
                        {
                            // Directory entries carry no payload.
                        }
                        else
                        {
                            outputEntry.LastWriteTime = entry.LastWriteTime;
                        }
                        await using var destination = outputEntry.Open();
                        await using var source = entry.Open();
                        var buffer = new byte[81920];
                        long entryBytes = 0;
                        while (true)
                        {
                            var read = await source.ReadAsync(buffer, cancellationToken);
                            if (read == 0)
                                break;
                            entryBytes += read;
                            copiedTotalBytes += read;
                            if (entryBytes > _limits.MaxEntryBytes ||
                                copiedTotalBytes > _limits.MaxTotalUncompressedBytes)
                                throw new InvalidDataException("The VSTO bundle exceeds the uncompressed size limit.");
                            await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                        }
                    }
                }
            }

            File.Move(tempPath, filePath, overwrite: true);
        }
        catch (OperationCanceledException)
        {
            TryDelete(tempPath);
            throw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            TryDelete(tempPath);
            return Failure(
                filePath, VstoSigningStage.Preflight,
                "The signed VSTO bundle could not be written.",
                SigningErrorCode.VSTO_BUNDLE_INVALID, exception.Message);
        }

        var evidence = new[]
        {
            new VstoManifestEvidence(
                "application",
                layout.ApplicationManifestEntry,
                signedApplication.ManifestSha256,
                signedApplication.TimestampTokenSha256,
                signedApplication.TimestampedAt),
            new VstoManifestEvidence(
                "deployment",
                layout.DeploymentManifestEntry,
                signedDeployment.ManifestSha256,
                signedDeployment.TimestampTokenSha256,
                signedDeployment.TimestampedAt)
        };

        return new VstoSigningResult(
            filePath,
            true,
            FailedStage: VstoSigningStage.Sign,
            CertificateThumbprint: target.CertificateThumbprint,
            CertificateFingerprint: target.CertificateFingerprint,
            KeyId: target.KeyId,
            TimestampUrl: target.TimestampUrl,
            Manifests: evidence);
    }

    private async Task<string> ComputeEntrySha256Async(
        ZipArchiveEntry entry, VstoBundleLimits limits, CancellationToken cancellationToken)
    {
        if (entry.Length > limits.MaxEntryBytes)
            throw new InvalidDataException("A referenced payload exceeds the size limit.");
        using var stream = entry.Open();
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[81920];
        long total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken);
            if (read == 0)
                break;
            total += read;
            if (total > limits.MaxEntryBytes)
                throw new InvalidDataException("A referenced payload exceeds the size limit.");
            hasher.AppendData(buffer, 0, read);
        }

        if (total != entry.Length)
            throw new InvalidDataException("A referenced payload has an inconsistent declared length.");
        return Convert.ToBase64String(hasher.GetHashAndReset());
    }

    private static async Task WriteEntryAsync(
        ZipArchive archive,
        ZipArchiveEntry source,
        byte[] bytes,
        CancellationToken cancellationToken)
    {
        var outputEntry = archive.CreateEntry(source.FullName, CompressionLevel.Optimal);
        outputEntry.LastWriteTime = source.LastWriteTime;
        await using var stream = outputEntry.Open();
        await stream.WriteAsync(bytes, cancellationToken);
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static VstoSigningResult Failure(
        string filePath,
        VstoSigningStage stage,
        string message,
        SigningErrorCode errorCode,
        string? detail = null) =>
        new(filePath, false, stage, message, errorCode, detail);
}
