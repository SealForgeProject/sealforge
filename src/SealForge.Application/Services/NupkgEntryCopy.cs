namespace SealForge.Application.Services;

/// <summary>
/// Copies an entry payload while enforcing a byte limit on the bytes actually
/// read, not on the size the ZIP header declares.
/// </summary>
internal static class NupkgEntryCopy
{
    public static async Task<long> CopyLimitedAsync(
        Stream source, Stream destination, long maxBytes, CancellationToken cancellationToken)
    {
        var chunk = new byte[81920];
        long total = 0;

        while (true)
        {
            var read = await source.ReadAsync(chunk, cancellationToken);
            if (read == 0)
                return total;

            total += read;
            if (total > maxBytes)
                throw new NupkgEntryLimitException();

            await destination.WriteAsync(chunk.AsMemory(0, read), cancellationToken);
        }
    }
}

/// <summary>Raised when an entry expands past the configured byte budget.</summary>
internal sealed class NupkgEntryLimitException : Exception;
