using System.Buffers.Binary;
using System.IO.Compression;

namespace SealForge.Application.Services;

/// <summary>
/// Bounds a ZIP's central directory before <see cref="ZipArchive.Entries"/> is
/// touched. ZipArchive materializes every central-directory entry on first
/// access, so an attacker-controlled entry count or directory size must be
/// rejected from the EOCD record first.
/// </summary>
public static class ZipCentralDirectoryGuard
{
    // The non-ZIP64 end-of-central-directory record stores the entry count as
    // a 16-bit value, so 65,534 is the largest archive this guard can count
    // without accepting ZIP64. Keep it equal to the NUPKG hard ceiling.
    public const int DefaultMaxEntries = 65_534;
    public const long DefaultMaxCentralDirectoryBytes = 64L * 1024 * 1024;

    private const uint EndOfCentralDirectorySignature = 0x06054b50;
    private const uint CentralDirectoryHeaderSignature = 0x02014b50;
    private const int EndOfCentralDirectorySize = 22;
    private const int CentralDirectoryHeaderSize = 46;
    private const int MaxCommentLength = 65_535;
    private const ushort Zip64ExtraFieldId = 0x0001;

    public static bool TryValidate(
        Stream stream,
        int maxEntries,
        long maxCentralDirectoryBytes,
        out string? error)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (maxEntries < 1)
            throw new ArgumentOutOfRangeException(nameof(maxEntries));
        if (maxCentralDirectoryBytes < 1)
            throw new ArgumentOutOfRangeException(nameof(maxCentralDirectoryBytes));

        error = null;
        if (!stream.CanSeek)
        {
            error = "The ZIP archive is not seekable.";
            return false;
        }

        var originalPosition = stream.Position;
        try
        {
            var length = stream.Length;
            if (length < EndOfCentralDirectorySize)
            {
                error = "The ZIP archive is too short.";
                return false;
            }

            var tailLength = (int)Math.Min(length, EndOfCentralDirectorySize + MaxCommentLength);
            var tail = new byte[tailLength];
            stream.Position = length - tailLength;
            stream.ReadExactly(tail);

            var eocdOffset = FindEndOfCentralDirectory(tail);
            if (eocdOffset < 0 || eocdOffset + EndOfCentralDirectorySize > tail.Length)
            {
                error = "The ZIP end-of-central-directory record is missing.";
                return false;
            }

            var eocd = tail.AsSpan(eocdOffset, EndOfCentralDirectorySize);
            var diskNumber = BinaryPrimitives.ReadUInt16LittleEndian(eocd[4..6]);
            var directoryStartDisk = BinaryPrimitives.ReadUInt16LittleEndian(eocd[6..8]);
            var entriesOnDisk = BinaryPrimitives.ReadUInt16LittleEndian(eocd[8..10]);
            var entryCount = BinaryPrimitives.ReadUInt16LittleEndian(eocd[10..12]);
            var directorySize = BinaryPrimitives.ReadUInt32LittleEndian(eocd[12..16]);
            var directoryOffset = BinaryPrimitives.ReadUInt32LittleEndian(eocd[16..20]);
            var commentLength = BinaryPrimitives.ReadUInt16LittleEndian(eocd[20..22]);

            if (diskNumber != 0 || directoryStartDisk != 0 || entriesOnDisk != entryCount)
            {
                error = "Multi-disk ZIP archives are not accepted.";
                return false;
            }

            if (entryCount == ushort.MaxValue ||
                directorySize == uint.MaxValue ||
                directoryOffset == uint.MaxValue)
            {
                error = "The ZIP64 central directory is not accepted.";
                return false;
            }

            if (entryCount > maxEntries)
            {
                error = $"The ZIP archive contains {entryCount} entries; the limit is {maxEntries}.";
                return false;
            }

            if (directorySize > maxCentralDirectoryBytes)
            {
                error = "The ZIP central directory exceeds the size limit.";
                return false;
            }

            var eocdAbsoluteOffset = length - tailLength + eocdOffset;
            // The end record must be the last thing in the file and the
            // directory must end exactly where it starts. A gap could hide
            // records the runtime parser still reads.
            if (commentLength != length - eocdAbsoluteOffset - EndOfCentralDirectorySize)
            {
                error = "The ZIP end record is not at the end of the file.";
                return false;
            }

            if ((long)directoryOffset + directorySize != eocdAbsoluteOffset)
            {
                error = "The ZIP central directory does not end at the end record.";
                return false;
            }

            // The counts above are attacker-supplied declarations. Walk the
            // actual records now, bounded by the same byte and entry budgets,
            // so the runtime parser cannot be handed more work than was
            // validated.
            return TryWalkCentralDirectory(
                stream,
                directoryOffset,
                directorySize,
                entryCount,
                maxEntries,
                out error);
        }
        catch (EndOfStreamException)
        {
            error = "The ZIP end-of-central-directory record is truncated.";
            return false;
        }
        finally
        {
            stream.Position = originalPosition;
        }
    }


    private static bool TryWalkCentralDirectory(
        Stream stream,
        uint directoryOffset,
        uint directorySize,
        ushort declaredEntryCount,
        int maxEntries,
        out string? error)
    {
        error = null;
        if (directorySize == 0 && declaredEntryCount == 0)
            return true;

        if (declaredEntryCount > maxEntries)
        {
            error = $"The ZIP archive contains {declaredEntryCount} entries; the limit is {maxEntries}.";
            return false;
        }

        stream.Position = directoryOffset;
        long consumed = 0;
        var counted = 0;
        var header = new byte[CentralDirectoryHeaderSize];

        while (consumed < directorySize)
        {
            if (directorySize - consumed < CentralDirectoryHeaderSize)
            {
                error = "The ZIP central directory is truncated.";
                return false;
            }

            ReadExactly(stream, header);
            consumed += CentralDirectoryHeaderSize;

            if (BinaryPrimitives.ReadUInt32LittleEndian(header) != CentralDirectoryHeaderSignature)
            {
                error = "The ZIP central directory contains an invalid record.";
                return false;
            }

            var compressedSize = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(20, 4));
            var uncompressedSize = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(24, 4));
            var nameLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(28, 2));
            var extraLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(30, 2));
            var commentLength = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(32, 2));
            var diskStart = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(34, 2));
            var localHeaderOffset = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(42, 4));

            // ZIP64 markers in any of these fields mean the non-ZIP64 end
            // record cannot describe the archive; reject instead of guessing.
            if (compressedSize == uint.MaxValue || uncompressedSize == uint.MaxValue ||
                diskStart == ushort.MaxValue || localHeaderOffset == uint.MaxValue)
            {
                error = "The ZIP64 central directory is not accepted.";
                return false;
            }

            if (diskStart != 0)
            {
                error = "Multi-disk ZIP archives are not accepted.";
                return false;
            }

            var variableLength = (long)nameLength + extraLength + commentLength;
            if (directorySize - consumed < variableLength)
            {
                error = "The ZIP central directory record exceeds the directory size.";
                return false;
            }

            if (extraLength > 0)
            {
                var extra = new byte[extraLength];
                // Skip the name so the extra field can be inspected.
                Skip(stream, nameLength);
                ReadExactly(stream, extra);
                if (ContainsZip64ExtraField(extra))
                {
                    error = "The ZIP64 central directory is not accepted.";
                    return false;
                }
                Skip(stream, commentLength);
            }
            else
            {
                Skip(stream, nameLength + commentLength);
            }

            consumed += variableLength;
            counted++;

            if (counted > declaredEntryCount)
            {
                error = "The ZIP central directory contains more entries than its end record declares.";
                return false;
            }
        }

        if (counted != declaredEntryCount)
        {
            error = "The ZIP central directory contains fewer entries than its end record declares.";
            return false;
        }

        return true;
    }

    private static bool ContainsZip64ExtraField(ReadOnlySpan<byte> extra)
    {
        var offset = 0;
        while (offset + 4 <= extra.Length)
        {
            var headerId = BinaryPrimitives.ReadUInt16LittleEndian(extra[offset..]);
            var dataSize = BinaryPrimitives.ReadUInt16LittleEndian(extra[(offset + 2)..]);
            if (offset + 4 + dataSize > extra.Length)
                return true; // malformed extra field: treat as unsupported
            if (headerId == Zip64ExtraFieldId)
                return true;
            offset += 4 + dataSize;
        }

        return offset != extra.Length; // trailing partial field is malformed
    }

    private static void ReadExactly(Stream stream, Span<byte> buffer)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = stream.Read(buffer[offset..]);
            if (read == 0)
                throw new EndOfStreamException();
            offset += read;
        }
    }

    private static void Skip(Stream stream, int count)
    {
        if (count <= 0)
            return;
        if (stream.CanSeek)
        {
            stream.Seek(count, SeekOrigin.Current);
            return;
        }
        var buffer = new byte[Math.Min(count, 4096)];
        var remaining = count;
        while (remaining > 0)
        {
            var read = stream.Read(buffer, 0, Math.Min(buffer.Length, remaining));
            if (read == 0)
                throw new EndOfStreamException();
            remaining -= read;
        }
    }

    private static int FindEndOfCentralDirectory(ReadOnlySpan<byte> tail)
    {
        for (var index = tail.Length - EndOfCentralDirectorySize; index >= 0; index--)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(tail[index..(index + 4)]) ==
                EndOfCentralDirectorySignature)
            {
                return index;
            }
        }

        return -1;
    }
}
