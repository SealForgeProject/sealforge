using System.IO.Compression;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Enums;

namespace SealForge.Infrastructure.Services;

/// <summary>
/// Server-side artifact type detector that validates both file extension and content structure.
/// Rejects unsupported types, ambiguous/missing extensions, and extension/content mismatches.
/// </summary>
public class ArtifactTypeDetector : IArtifactTypeDetector
{
    private static readonly byte[] MzSignature = "MZ"u8.ToArray();
    private static readonly byte[] OleSignature = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    private static readonly byte[] ZipSignature1 = [0x50, 0x4B, 0x03, 0x04]; // PK\x03\x04
    private static readonly byte[] ZipSignature2 = [0x50, 0x4B, 0x05, 0x06]; // PK\x05\x06
    private static readonly byte[] ZipSignature3 = [0x50, 0x4B, 0x07, 0x08]; // PK\x07\x08

    private const string VstoCompoundExtension = ".vsto.zip";

    private static readonly Dictionary<string, ArtifactType> ExtensionMap = new(StringComparer.OrdinalIgnoreCase)
    {
        { ".exe", ArtifactType.Exe },
        { ".dll", ArtifactType.Dll },
        { ".msi", ArtifactType.Msi },
        { ".nupkg", ArtifactType.Nupkg },
    };

    public async Task<ArtifactTypeDetectionResult> DetectAsync(string fileName, Stream contentStream, CancellationToken cancellationToken = default)
    {
        // 1. Extract extension — must have a supported extension. The VSTO
        // bundle uses a compound suffix because its container is a ZIP file.
        ArtifactType expectedType;
        if (!string.IsNullOrEmpty(fileName) &&
            fileName.EndsWith(VstoCompoundExtension, StringComparison.OrdinalIgnoreCase))
        {
            expectedType = ArtifactType.Vsto;
        }
        else
        {
            var ext = Path.GetExtension(fileName);
            if (string.IsNullOrEmpty(ext) || !ExtensionMap.TryGetValue(ext, out expectedType))
            {
                return ArtifactTypeDetectionResult.Unsupported(
                    $"Unsupported artifact type: '{ext}'. Supported extensions: .exe, .dll, .msi, .nupkg, .vsto.zip.");
            }
        }

        // 2. Validate content structure against the expected type
        var contentResult = await ValidateContentAsync(expectedType, contentStream, cancellationToken);
        if (!contentResult.IsSuccess)
        {
            return contentResult;
        }

        return ArtifactTypeDetectionResult.Success(expectedType);
    }

    private static async Task<ArtifactTypeDetectionResult> ValidateContentAsync(ArtifactType expectedType, Stream stream, CancellationToken ct)
    {
        // Read enough bytes for the most demanding check (OLE = 8 bytes)
        var buffer = new byte[8];
        var bytesRead = await ReadExactAsync(stream, buffer, 0, 8, ct);

        return expectedType switch
        {
            ArtifactType.Exe => ValidateExeDll(buffer, bytesRead, ".exe"),
            ArtifactType.Dll => ValidateExeDll(buffer, bytesRead, ".dll"),
            ArtifactType.Msi => ValidateMsi(buffer, bytesRead, stream, ct),
            ArtifactType.Nupkg => ValidateNupkg(buffer, bytesRead, stream, ct),
            ArtifactType.Vsto => await ValidateVstoAsync(buffer, bytesRead, stream, ct),
            _ => ArtifactTypeDetectionResult.Unsupported("Unknown artifact type.")
        };
    }

    private static async Task<ArtifactTypeDetectionResult> ValidateVstoAsync(
        byte[] buffer, int bytesRead, Stream stream, CancellationToken ct)
    {
        if (bytesRead < 4 || !IsZipSignature(buffer))
        {
            return ArtifactTypeDetectionResult.ContentMismatch(
                "File with '.vsto.zip' extension does not contain a valid ZIP archive structure.");
        }

        Stream zipStream = stream;
        MemoryStream? copy = null;
        if (!stream.CanSeek)
        {
            copy = new MemoryStream();
            copy.Write(buffer, 0, bytesRead);
            await stream.CopyToAsync(copy, ct);
            copy.Position = 0;
            zipStream = copy;
        }
        else
        {
            stream.Position = 0;
        }

        try
        {
            var inspection = await new VstoBundlePreflight().InspectAsync(
                zipStream, VstoBundleLimits.Default, ct);
            if (!inspection.Success)
            {
                return ArtifactTypeDetectionResult.ContentMismatch(
                    $"File with '.vsto.zip' extension is not an accepted VSTO bundle: {inspection.Message}");
            }

            return ArtifactTypeDetectionResult.Success(ArtifactType.Vsto);
        }
        finally
        {
            if (copy is not null)
                copy.Dispose();
        }
    }

    private static ArtifactTypeDetectionResult ValidateExeDll(byte[] buffer, int bytesRead, string extension)
    {
        if (bytesRead < 2 || buffer[0] != MzSignature[0] || buffer[1] != MzSignature[1])
        {
            return ArtifactTypeDetectionResult.ContentMismatch(
                $"File with '{extension}' extension does not contain a valid PE (MZ) header.");
        }
        return ArtifactTypeDetectionResult.Success(extension == ".exe" ? ArtifactType.Exe : ArtifactType.Dll);
    }

    private static ArtifactTypeDetectionResult ValidateMsi(byte[] buffer, int bytesRead, Stream stream, CancellationToken ct)
    {
        // Must NOT be MZ (PE executable disguised as .msi)
        if (bytesRead >= 2 && buffer[0] == MzSignature[0] && buffer[1] == MzSignature[1])
        {
            return ArtifactTypeDetectionResult.ContentMismatch(
                "File with '.msi' extension contains PE (MZ) executable content instead of MSI/OLE structure.");
        }

        // Must NOT be ZIP (e.g., renamed .nupkg)
        if (bytesRead >= 4 && IsZipSignature(buffer))
        {
            return ArtifactTypeDetectionResult.ContentMismatch(
                "File with '.msi' extension contains ZIP archive content instead of MSI/OLE structure.");
        }

        // Must have OLE Compound File signature
        if (bytesRead < 8 || !buffer.AsSpan(0, 8).SequenceEqual(OleSignature))
        {
            return ArtifactTypeDetectionResult.ContentMismatch(
                "File with '.msi' extension does not contain a valid OLE Compound File (MSI) structure.");
        }

        return ArtifactTypeDetectionResult.Success(ArtifactType.Msi);
    }

    private static ArtifactTypeDetectionResult ValidateNupkg(byte[] buffer, int bytesRead, Stream stream, CancellationToken ct)
    {
        // Must have a ZIP signature
        if (bytesRead < 4 || !IsZipSignature(buffer))
        {
            return ArtifactTypeDetectionResult.ContentMismatch(
                "File with '.nupkg' extension does not contain a valid ZIP archive structure.");
        }

        // Ensure a seekable stream for ZipArchive (needs to read central directory)
        // If the caller's stream is non-seekable, copy to a temporary MemoryStream.
        Stream zipStream = stream;
        if (!stream.CanSeek)
        {
            var ms = new MemoryStream();
            // Prepend the bytes already read (ZIP signature header from ValidateContentAsync)
            ms.Write(buffer, 0, bytesRead);
            // Copy the rest of the stream from its current position
            stream.CopyTo(ms);
            ms.Position = 0;
            zipStream = ms;
        }
        else
        {
            stream.Position = 0;
        }

        try
        {
            if (!ZipCentralDirectoryGuard.TryValidate(
                    zipStream,
                    ZipCentralDirectoryGuard.DefaultMaxEntries,
                    ZipCentralDirectoryGuard.DefaultMaxCentralDirectoryBytes,
                    out var zipError))
            {
                return ArtifactTypeDetectionResult.ContentMismatch(
                    $"File with '.nupkg' extension is not accepted: {zipError}");
            }

            using var archive = new ZipArchive(zipStream, ZipArchiveMode.Read, leaveOpen: true);
            // Check .nuspec entries (case-insensitive, root or subdirectory)
            foreach (var entry in archive.Entries)
            {
                if (entry.Name.EndsWith(".nuspec", StringComparison.OrdinalIgnoreCase))
                {
                    return ArtifactTypeDetectionResult.Success(ArtifactType.Nupkg);
                }
            }
            return ArtifactTypeDetectionResult.ContentMismatch(
                "File with '.nupkg' extension is a valid ZIP but does not contain a '.nuspec' manifest entry.");
        }
        catch (InvalidDataException)
        {
            return ArtifactTypeDetectionResult.ContentMismatch(
                "File with '.nupkg' extension is not a valid ZIP archive or is corrupt.");
        }
        finally
        {
            // Dispose the temporary copy if we created one; leave caller's stream alone
            if (!ReferenceEquals(zipStream, stream))
            {
                zipStream.Dispose();
            }
        }
    }

    private static bool IsZipSignature(byte[] buffer)
    {
        return buffer.AsSpan(0, 4).SequenceEqual(ZipSignature1)
            || buffer.AsSpan(0, 4).SequenceEqual(ZipSignature2)
            || buffer.AsSpan(0, 4).SequenceEqual(ZipSignature3);
    }

    /// <summary>
    /// Read exactly the requested number of bytes, or fewer if stream ends early.
    /// </summary>
    private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, int offset, int count, CancellationToken ct)
    {
        var totalRead = 0;
        while (totalRead < count)
        {
            var read = await stream.ReadAsync(buffer, offset + totalRead, count - totalRead, ct);
            if (read == 0) break;
            totalRead += read;
        }
        return totalRead;
    }
}
