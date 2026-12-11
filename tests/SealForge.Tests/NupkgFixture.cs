using System.IO.Compression;
using System.Text;

namespace SealForge.Tests;

/// <summary>
/// Fixture builders for NuGet inner-file preflight tests. The PE builder emits a
/// minimal PE32+ image that <c>PEReader</c> accepts, with an optional
/// WIN_CERTIFICATE table so an already-signed file can be simulated without a
/// code-signing key.
/// </summary>
internal static class NupkgFixture
{
    private const int PeHeaderOffset = 0x80;
    private const int OptionalHeaderSize = 0xF0;
    private const int RawDataOffset = 0x200;
    private const int CertificateTableOffset = 0x400;

    public static byte[] PortableExecutable(bool withSignature)
    {
        var buffer = new byte[CertificateTableOffset + 16];

        // DOS header: "MZ" + e_lfanew at 0x3C.
        buffer[0] = (byte)'M';
        buffer[1] = (byte)'Z';
        BitConverter.GetBytes(PeHeaderOffset).CopyTo(buffer, 0x3C);

        // PE signature + COFF header.
        "PE\0\0"u8.CopyTo(buffer.AsSpan(PeHeaderOffset));
        var coff = PeHeaderOffset + 4;
        BitConverter.GetBytes((ushort)0x8664).CopyTo(buffer, coff);          // Machine = AMD64
        BitConverter.GetBytes((ushort)1).CopyTo(buffer, coff + 2);           // NumberOfSections
        BitConverter.GetBytes((ushort)OptionalHeaderSize).CopyTo(buffer, coff + 16);
        BitConverter.GetBytes((ushort)0x0022).CopyTo(buffer, coff + 18);     // Executable | LargeAddressAware

        // PE32+ optional header.
        var opt = coff + 20;
        BitConverter.GetBytes((ushort)0x20B).CopyTo(buffer, opt);            // Magic
        BitConverter.GetBytes(0x200).CopyTo(buffer, opt + 4);                // SizeOfCode
        BitConverter.GetBytes(0x1000).CopyTo(buffer, opt + 16);              // AddressOfEntryPoint
        BitConverter.GetBytes(0x1000).CopyTo(buffer, opt + 20);              // BaseOfCode
        BitConverter.GetBytes(0x140000000L).CopyTo(buffer, opt + 24);        // ImageBase
        BitConverter.GetBytes(0x1000).CopyTo(buffer, opt + 32);              // SectionAlignment
        BitConverter.GetBytes(0x200).CopyTo(buffer, opt + 36);               // FileAlignment
        BitConverter.GetBytes((ushort)6).CopyTo(buffer, opt + 48);           // MajorSubsystemVersion
        BitConverter.GetBytes(0x2000).CopyTo(buffer, opt + 56);              // SizeOfImage
        BitConverter.GetBytes(0x200).CopyTo(buffer, opt + 60);               // SizeOfHeaders
        BitConverter.GetBytes((ushort)3).CopyTo(buffer, opt + 68);           // Subsystem = Console
        BitConverter.GetBytes(0x100000L).CopyTo(buffer, opt + 72);           // SizeOfStackReserve
        BitConverter.GetBytes(0x100000L).CopyTo(buffer, opt + 88);           // SizeOfHeapReserve
        BitConverter.GetBytes(16).CopyTo(buffer, opt + 108);                 // NumberOfRvaAndSizes

        // Data directory 4 = certificate table (file offset + size).
        var certDirectory = opt + 112 + (4 * 8);
        if (withSignature)
        {
            BitConverter.GetBytes(CertificateTableOffset).CopyTo(buffer, certDirectory);
            BitConverter.GetBytes(12).CopyTo(buffer, certDirectory + 4);

            BitConverter.GetBytes(12).CopyTo(buffer, CertificateTableOffset); // dwLength
            BitConverter.GetBytes((ushort)0x0200).CopyTo(buffer, CertificateTableOffset + 4);
            BitConverter.GetBytes((ushort)0x0002).CopyTo(buffer, CertificateTableOffset + 6);
        }

        // One ".text" section header.
        var section = opt + OptionalHeaderSize;
        Encoding.ASCII.GetBytes(".text").CopyTo(buffer, section);
        BitConverter.GetBytes(0x10).CopyTo(buffer, section + 8);             // VirtualSize
        BitConverter.GetBytes(0x1000).CopyTo(buffer, section + 12);          // VirtualAddress
        BitConverter.GetBytes(0x200).CopyTo(buffer, section + 16);           // SizeOfRawData
        BitConverter.GetBytes(RawDataOffset).CopyTo(buffer, section + 20);   // PointerToRawData
        BitConverter.GetBytes(0x60000020).CopyTo(buffer, section + 36);      // Code | Execute | Read

        for (var i = 0; i < 16; i++)
            buffer[RawDataOffset + i] = 0x90;                                // nop padding

        return buffer;
    }

    public static string WritePackage(string directory, params (string Name, byte[] Content)[] entries)
    {
        var path = Path.Combine(directory, $"package-{Guid.NewGuid():N}.nupkg");
        using var archive = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var (name, content) in entries)
        {
            var entry = archive.CreateEntry(name, CompressionLevel.NoCompression);
            using var stream = entry.Open();
            stream.Write(content);
        }

        return path;
    }

    public static (string Name, byte[] Content) Nuspec() =>
        ("Package.nuspec", Encoding.UTF8.GetBytes(
            "<?xml version=\"1.0\"?><package><metadata><id>Fixture</id><version>1.0.0</version>" +
            "<authors>SealForge</authors><description>fixture</description></metadata></package>"));

    public static (string Name, byte[] Content) ContentTypes() =>
        ("[Content_Types].xml", Encoding.UTF8.GetBytes(
            "<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">" +
            "<Default Extension=\"nuspec\" ContentType=\"application/octet\" />" +
            "<Default Extension=\"dll\" ContentType=\"application/octet\" />" +
            "<Default Extension=\"exe\" ContentType=\"application/octet\" /></Types>"));
}
