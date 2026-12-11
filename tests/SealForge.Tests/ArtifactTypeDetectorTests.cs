using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Services;

namespace SealForge.Tests;

// ──────────────────────────────────────────────────────────────
// 1. Interface and result DTO contracts
// ──────────────────────────────────────────────────────────────

public class ArtifactTypeDetectorContractTests
{
    [Fact]
    public void IArtifactTypeDetector_IsDefined()
    {
        Assert.NotNull(typeof(IArtifactTypeDetector));
    }

    [Fact]
    public void IArtifactTypeDetector_HasDetectMethod()
    {
        var methods = typeof(IArtifactTypeDetector).GetMethods(BindingFlags.Public | BindingFlags.Instance);
        Assert.Contains(methods, m => m.Name == "DetectAsync");
    }

    [Fact]
    public void ArtifactTypeDetectionResult_HasRequiredProperties()
    {
        var props = typeof(ArtifactTypeDetectionResult).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name)
            .ToHashSet();
        Assert.Contains("IsSuccess", props);
        Assert.Contains("DetectedType", props);
        Assert.Contains("ErrorKind", props);
        Assert.Contains("ErrorDetail", props);
    }
}

// ──────────────────────────────────────────────────────────────
// 2. Extension-based detection (no content check)
// ──────────────────────────────────────────────────────────────

public class ArtifactTypeDetectorExtensionTests
{
    private readonly IArtifactTypeDetector _detector = new ArtifactTypeDetector();

    [Fact]
    public async Task Detect_ExeByExtension()
    {
        // Must have valid MZ content for extension+content validation
        var stream = new MemoryStream("MZ\x00\x00\x00\x00\x00\x00\x00\x00"u8.ToArray());
        var result = await _detector.DetectAsync("installer.exe", stream, CancellationToken.None);
        Assert.True(result.IsSuccess);
        Assert.Equal(ArtifactType.Exe, result.DetectedType);
    }

    [Fact]
    public async Task Detect_DllByExtension()
    {
        var stream = new MemoryStream("MZ\x00\x00\x00\x00\x00\x00\x00\x00"u8.ToArray());
        var result = await _detector.DetectAsync("library.dll", stream, CancellationToken.None);
        Assert.True(result.IsSuccess);
        Assert.Equal(ArtifactType.Dll, result.DetectedType);
    }

    [Fact]
    public async Task Detect_MsiByExtension()
    {
        // Must have valid OLE CF content
        var stream = new MemoryStream(new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 });
        var result = await _detector.DetectAsync("setup.msi", stream, CancellationToken.None);
        Assert.True(result.IsSuccess);
        Assert.Equal(ArtifactType.Msi, result.DetectedType);
    }

    [Fact]
    public async Task Detect_NupkgByExtension()
    {
        // Must have valid ZIP with .nuspec
        var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("package.nuspec");
            await using var writer = entry.Open();
            await writer.WriteAsync("<package/>"u8.ToArray());
        }
        stream.Position = 0;

        var result = await _detector.DetectAsync("package.nupkg", stream, CancellationToken.None);
        Assert.True(result.IsSuccess);
        Assert.Equal(ArtifactType.Nupkg, result.DetectedType);
    }

    [Fact]
    public async Task Detect_RejectsUnsupportedExtension()
    {
        var result = await _detector.DetectAsync("readme.txt", new MemoryStream(), CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.UnsupportedType, result.ErrorKind);
    }

    [Fact]
    public async Task Detect_RejectsNoExtension()
    {
        var result = await _detector.DetectAsync("Makefile", new MemoryStream(), CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.UnsupportedType, result.ErrorKind);
    }

    [Fact]
    public async Task Detect_RejectsDotFiles()
    {
        var result = await _detector.DetectAsync(".hidden", new MemoryStream(), CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.UnsupportedType, result.ErrorKind);
    }
}

// ──────────────────────────────────────────────────────────────
// 3. Content-based validation — valid content signatures
// ──────────────────────────────────────────────────────────────

public class ArtifactTypeDetectorContentValidationTests
{
    private readonly IArtifactTypeDetector _detector = new ArtifactTypeDetector();

    [Fact]
    public async Task Detect_ExeWithMZHeader_Succeeds()
    {
        var stream = new MemoryStream("MZ\x00\x00\x00\x00\x00\x00\x00\x00"u8.ToArray());
        var result = await _detector.DetectAsync("app.exe", stream, CancellationToken.None);
        Assert.True(result.IsSuccess);
        Assert.Equal(ArtifactType.Exe, result.DetectedType);
    }

    [Fact]
    public async Task Detect_DllWithMZHeader_Succeeds()
    {
        var stream = new MemoryStream("MZ\x00\x00\x00\x00\x00\x00\x00\x00"u8.ToArray());
        var result = await _detector.DetectAsync("lib.dll", stream, CancellationToken.None);
        Assert.True(result.IsSuccess);
        Assert.Equal(ArtifactType.Dll, result.DetectedType);
    }

    [Fact]
    public async Task Detect_MsiWithOleHeader_Succeeds()
    {
        // OLE Compound File signature: D0 CF 11 E0 A1 B1 1A E1
        var stream = new MemoryStream(new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 });
        var result = await _detector.DetectAsync("setup.msi", stream, CancellationToken.None);
        Assert.True(result.IsSuccess);
        Assert.Equal(ArtifactType.Msi, result.DetectedType);
    }

    [Fact]
    public async Task Detect_NupkgWithZipHeaderAndNuspec_Succeeds()
    {
        // Create a minimal ZIP containing a .nuspec file
        var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("package.nuspec");
            await using var writer = entry.Open();
            await writer.WriteAsync("<package/>"u8.ToArray());
        }
        stream.Position = 0;

        var result = await _detector.DetectAsync("package.nupkg", stream, CancellationToken.None);
        Assert.True(result.IsSuccess);
        Assert.Equal(ArtifactType.Nupkg, result.DetectedType);
    }
}

// ──────────────────────────────────────────────────────────────
// 4. Content-mismatch rejection
// ──────────────────────────────────────────────────────────────

public class ArtifactTypeDetectorMismatchTests
{
    private readonly IArtifactTypeDetector _detector = new ArtifactTypeDetector();

    [Fact]
    public async Task Detect_ExeWithNoMZHeader_RejectsMismatch()
    {
        // .exe extension but content is not MZ
        var stream = new MemoryStream("ABCDEFGH"u8.ToArray());
        var result = await _detector.DetectAsync("app.exe", stream, CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, result.ErrorKind);
    }

    [Fact]
    public async Task Detect_DllWithNoMZHeader_RejectsMismatch()
    {
        var stream = new MemoryStream("ABCDEFGH"u8.ToArray());
        var result = await _detector.DetectAsync("lib.dll", stream, CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, result.ErrorKind);
    }

    [Fact]
    public async Task Detect_MsiWithMZHeader_RejectsMismatch()
    {
        // setup.msi but content is MZ (PE executable)
        var stream = new MemoryStream("MZ\x00\x00\x00\x00\x00\x00\x00\x00"u8.ToArray());
        var result = await _detector.DetectAsync("setup.msi", stream, CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, result.ErrorKind);
    }

    [Fact]
    public async Task Detect_MsiWithZipHeader_RejectsMismatch()
    {
        // setup.msi but content is ZIP
        var stream = new MemoryStream("PK\x03\x04\x00\x00\x00\x00"u8.ToArray());
        var result = await _detector.DetectAsync("setup.msi", stream, CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, result.ErrorKind);
    }

    [Fact]
    public async Task Detect_NupkgWithZIP64EntryCount_RejectsBeforeMaterializing()
    {
        var bytes = new byte[8 + 4 + 22];
        bytes[0] = 0x50; bytes[1] = 0x4B; bytes[2] = 0x03; bytes[3] = 0x04;
        var eocd = bytes.AsSpan(bytes.Length - 22);
        eocd[0] = 0x50; eocd[1] = 0x4B; eocd[2] = 0x05; eocd[3] = 0x06;
        eocd[8] = 0xFF; eocd[9] = 0xFF;   // entries on this disk
        eocd[10] = 0xFF; eocd[11] = 0xFF; // 0xFFFF is the ZIP64 entry-count sentinel
        using var stream = new MemoryStream(bytes);

        var result = await _detector.DetectAsync("package.nupkg", stream, CancellationToken.None);

        Assert.False(result.IsSuccess);
        Assert.Contains("ZIP64", result.ErrorDetail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Detect_NupkgWithNoZipHeader_RejectsMismatch()
    {
        var stream = new MemoryStream("NotAZipFileContentHere"u8.ToArray());
        var result = await _detector.DetectAsync("package.nupkg", stream, CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, result.ErrorKind);
    }

    [Fact]
    public async Task Detect_NupkgZipButNoNuspec_RejectsMismatch()
    {
        // ZIP with no .nuspec entry
        var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("some.dll");
            await using var writer = entry.Open();
            await writer.WriteAsync("content"u8.ToArray());
        }
        stream.Position = 0;

        var result = await _detector.DetectAsync("package.nupkg", stream, CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, result.ErrorKind);
    }

    [Fact]
    public async Task Detect_ShortFile_ExeRejectsMismatch()
    {
        // File too short to contain MZ signature
        var stream = new MemoryStream(new byte[] { 0x4D }); // just 'M'
        var result = await _detector.DetectAsync("app.exe", stream, CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, result.ErrorKind);
    }

    [Fact]
    public async Task Detect_EmptyStreamForExe_RejectsMismatch()
    {
        var stream = new MemoryStream(Array.Empty<byte>());
        var result = await _detector.DetectAsync("app.exe", stream, CancellationToken.None);
        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, result.ErrorKind);
    }
}

// ──────────────────────────────────────────────────────────────
// 6. Non-seekable stream support for nupkg detection
// ──────────────────────────────────────────────────────────────

public class ArtifactTypeDetectorNonSeekableStreamTests
{
    private readonly IArtifactTypeDetector _detector = new ArtifactTypeDetector();

    /// <summary>
    /// Wraps a stream to be non-seekable by throwing NotSupportedException on Seek/Length/Position.
    /// </summary>
    private sealed class NonSeekableStream : Stream
    {
        private readonly Stream _inner;
        public NonSeekableStream(Stream inner) => _inner = inner;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }
        public override void Flush() => _inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) _inner.Dispose(); }
    }

    [Fact]
    public async Task Detect_NupkgWithNonSeekableStream_Succeeds()
    {
        // Create a minimal ZIP with .nuspec in a MemoryStream, then wrap it as non-seekable
        var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("package.nuspec");
            await using var writer = entry.Open();
            await writer.WriteAsync("<package/>"u8.ToArray());
        }
        ms.Position = 0;

        using var nonSeekable = new NonSeekableStream(ms);
        var result = await _detector.DetectAsync("package.nupkg", nonSeekable, CancellationToken.None);

        Assert.True(result.IsSuccess, $"Expected success but got: {result.ErrorKind} - {result.ErrorDetail}");
        Assert.Equal(ArtifactType.Nupkg, result.DetectedType);
    }

    [Fact]
    public async Task Detect_NupkgWithNonSeekableStreamNoNuspec_RejectsMismatch()
    {
        var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var entry = archive.CreateEntry("some.dll");
            await using var writer = entry.Open();
            await writer.WriteAsync("content"u8.ToArray());
        }
        ms.Position = 0;

        using var nonSeekable = new NonSeekableStream(ms);
        var result = await _detector.DetectAsync("package.nupkg", nonSeekable, CancellationToken.None);

        Assert.False(result.IsSuccess);
        Assert.Equal(DetectionErrorKind.ContentMismatch, result.ErrorKind);
        Assert.Contains("nuspec", result.ErrorDetail, StringComparison.OrdinalIgnoreCase);
    }
}
