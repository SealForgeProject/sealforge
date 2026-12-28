using System.Security.Cryptography;
using System.Text;
using SealForge.Domain.Enums;

namespace SealForge.Application.Services;

/// <summary>
/// Versioned canonical digest for a keyed job submission. It covers the file
/// bytes, accepted file name, assignment and selection, but not MIME
/// multipart boundaries, field order, or clientCorrelationId.
/// </summary>
public static class JobRequestDigest
{
    public static async Task<string> ComputeAsync(
        Stream fileStream,
        string fileName,
        Guid assignmentId,
        ArtifactType innerExtensions,
        IReadOnlyList<string> innerEntries,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(fileStream);
        ArgumentNullException.ThrowIfNull(fileName);
        ArgumentNullException.ThrowIfNull(innerEntries);

        var fileHashBytes = await SHA256.HashDataAsync(fileStream, cancellationToken);
        var fileHash = Convert.ToHexStringLower(fileHashBytes);
        var canonical = new StringBuilder();
        Append(canonical, "version", "v1");
        Append(canonical, "fileSha256", fileHash);
        Append(canonical, "fileName", fileName);
        Append(canonical, "assignmentId", assignmentId.ToString("D"));

        if (innerEntries.Count > 0)
        {
            Append(canonical, "selectionMode", "exact");
            foreach (var entry in innerEntries
                         .Distinct(StringComparer.Ordinal)
                         .OrderBy(entry => entry, StringComparer.Ordinal))
                Append(canonical, "selection", entry);
        }
        else if (innerExtensions != 0)
        {
            Append(canonical, "selectionMode", "extensions");
            var extensions = new List<string>(2);
            if ((innerExtensions & ArtifactType.Dll) != 0)
                extensions.Add(".dll");
            if ((innerExtensions & ArtifactType.Exe) != 0)
                extensions.Add(".exe");
            extensions.Sort(StringComparer.Ordinal);
            foreach (var extension in extensions)
                Append(canonical, "selection", extension);
        }
        else
        {
            Append(canonical, "selectionMode", "package");
        }

        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString()));
        return Convert.ToHexStringLower(digest);
    }

    private static void Append(StringBuilder builder, string field, string value)
    {
        builder.Append(field)
            .Append(':')
            .Append(value.Length)
            .Append(':')
            .Append(value)
            .Append('\n');
    }
}
