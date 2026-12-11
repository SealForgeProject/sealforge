using System.Buffers.Binary;
using System.IO.Compression;
using SealForge.Application.Services;

namespace SealForge.Tests;

public sealed class ZipCentralDirectoryGuardTests
{
    [Fact]
    public void TryValidate_AcceptsBoundedArchive()
    {
        using var stream = CreateZip(2);

        Assert.True(ZipCentralDirectoryGuard.TryValidate(stream, 2, 1024 * 1024, out var error), error);
    }

    [Fact]
    public void TryValidate_RejectsEntryCountAboveLimit()
    {
        using var stream = CreateZip(3);

        var accepted = ZipCentralDirectoryGuard.TryValidate(stream, 2, 1024 * 1024, out var error);

        Assert.False(accepted);
        Assert.Contains("entries", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryValidate_RejectsCentralDirectoryAboveSizeLimit()
    {
        using var stream = CreateZip(1);
        var length = (int)stream.Length;
        var eocdOffset = FindEocd(stream);
        var centralSizeOffset = eocdOffset + 12;
        stream.Position = centralSizeOffset;
        Span<byte> size = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(size, 17 * 1024 * 1024);
        stream.Write(size);
        stream.Position = 0;

        var accepted = ZipCentralDirectoryGuard.TryValidate(
            stream, 20_000, 16L * 1024 * 1024, out var error);

        Assert.False(accepted);
        Assert.Contains("central directory", error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(length, stream.Length);
    }

    [Fact]
    public void TryValidate_RestoresStreamPosition()
    {
        using var stream = CreateZip(1);
        stream.Position = 7;

        _ = ZipCentralDirectoryGuard.TryValidate(stream, 20_000, 1024 * 1024, out _);

        Assert.Equal(7, stream.Position);
    }

    [Fact]
    public void TryValidate_RejectsUnderstatedCentralDirectorySize()
    {
        using var stream = CreateZip(2);
        var eocdOffset = FindEocd(stream);
        // Claim a directory two bytes shorter than the real one. The declared
        // entry count still matches, so only the record walk can catch this.
        stream.Position = eocdOffset + 12;
        Span<byte> size = stackalloc byte[4];
        var actual = BinaryPrimitives.ReadUInt32LittleEndian(
            ReadAt(stream, eocdOffset + 12, 4));
        BinaryPrimitives.WriteUInt32LittleEndian(size, actual - 2);
        stream.Position = eocdOffset + 12;
        stream.Write(size);
        stream.Position = 0;

        var accepted = ZipCentralDirectoryGuard.TryValidate(
            stream, 20_000, 1024 * 1024, out var error);

        Assert.False(accepted);
        Assert.Contains("central directory", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryValidate_RejectsZip64ExtraField()
    {
        using var stream = BuildSingleRecordZip(withZip64Extra: true);

        var accepted = ZipCentralDirectoryGuard.TryValidate(
            stream, 20_000, 1024 * 1024, out var error);

        Assert.False(accepted);
        Assert.Contains("ZIP64", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryValidate_AcceptsTheSameArchiveWithoutTheZip64ExtraField()
    {
        using var stream = BuildSingleRecordZip(withZip64Extra: false);

        Assert.True(
            ZipCentralDirectoryGuard.TryValidate(stream, 20_000, 1024 * 1024, out var error), error);
    }

    [Fact]
    public void TryValidate_RejectsGapBetweenDirectoryAndEndRecord()
    {
        using var stream = BuildSingleRecordZip(withZip64Extra: false, gapBytes: 1);

        var accepted = ZipCentralDirectoryGuard.TryValidate(
            stream, 20_000, 1024 * 1024, out var error);

        Assert.False(accepted);
        Assert.Contains("end record", error, StringComparison.OrdinalIgnoreCase);
    }

    private static MemoryStream BuildSingleRecordZip(bool withZip64Extra, int gapBytes = 0)
    {
        const int headerSize = 46;
        const int nameLength = 1;
        var extraLength = withZip64Extra ? 8 : 0;
        var recordSize = headerSize + nameLength + extraLength;
        var bytes = new byte[recordSize + gapBytes + 22];

        var record = bytes.AsSpan(0, recordSize);
        BinaryPrimitives.WriteUInt32LittleEndian(record, 0x02014b50);
        BinaryPrimitives.WriteUInt16LittleEndian(record[4..], 20);   // version made by
        BinaryPrimitives.WriteUInt16LittleEndian(record[6..], 20);   // version needed
        BinaryPrimitives.WriteUInt32LittleEndian(record[20..], 1);   // compressed size
        BinaryPrimitives.WriteUInt32LittleEndian(record[24..], 1);   // uncompressed size
        BinaryPrimitives.WriteUInt16LittleEndian(record[28..], nameLength);
        BinaryPrimitives.WriteUInt16LittleEndian(record[30..], (ushort)extraLength);
        record[headerSize] = (byte)'a';
        if (withZip64Extra)
        {
            var extra = record[(headerSize + nameLength)..];
            BinaryPrimitives.WriteUInt16LittleEndian(extra, 0x0001);
            BinaryPrimitives.WriteUInt16LittleEndian(extra[2..], 4);
        }

        var eocd = bytes.AsSpan(recordSize + gapBytes, 22);
        BinaryPrimitives.WriteUInt32LittleEndian(eocd, 0x06054b50);
        BinaryPrimitives.WriteUInt16LittleEndian(eocd[8..], 1);       // entries on this disk
        BinaryPrimitives.WriteUInt16LittleEndian(eocd[10..], 1);      // total entries
        BinaryPrimitives.WriteUInt32LittleEndian(eocd[12..], (uint)recordSize);
        BinaryPrimitives.WriteUInt32LittleEndian(eocd[16..], 0);      // directory offset

        return new MemoryStream(bytes);
    }

    private static byte[] ReadAt(Stream stream, int offset, int count)
    {
        var original = stream.Position;
        stream.Position = offset;
        var buffer = new byte[count];
        stream.ReadExactly(buffer);
        stream.Position = original;
        return buffer;
    }

    private static MemoryStream CreateZip(int entryCount)
    {
        var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            for (var index = 0; index < entryCount; index++)
            {
                using var entry = archive.CreateEntry($"file-{index}.txt").Open();
                entry.WriteByte((byte)index);
            }
        }
        stream.Position = 0;
        return stream;
    }

    private static int FindEocd(Stream stream)
    {
        stream.Position = 0;
        using var copy = new MemoryStream();
        stream.CopyTo(copy);
        var bytes = copy.ToArray();
        for (var index = bytes.Length - 22; index >= 0; index--)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(index, 4)) == 0x06054b50)
                return index;
        }

        throw new InvalidOperationException("EOCD not found.");
    }
}
