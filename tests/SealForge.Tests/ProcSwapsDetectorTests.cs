using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>
/// Unit tests for ProcSwapsDetector — verifies swap detection
/// using injectable fake /proc/swaps files.
/// </summary>
public sealed class ProcSwapsDetectorTests
{
    [Fact]
    public void HasActiveSwap_NoSwapFile_ReturnsFalse()
    {
        var detector = new ProcSwapsDetector("/nonexistent/proc/swaps");
        Assert.False(detector.HasActiveSwap());
    }

    [Fact]
    public void HasActiveSwap_HeaderOnly_ReturnsFalse()
    {
        using var tmp = new TempFile("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
        var detector = new ProcSwapsDetector(tmp.Path);
        Assert.False(detector.HasActiveSwap());
    }

    [Fact]
    public void HasActiveSwap_HeaderOnlyWithTrailingNewline_ReturnsFalse()
    {
        using var tmp = new TempFile("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\n");
        var detector = new ProcSwapsDetector(tmp.Path);
        Assert.False(detector.HasActiveSwap());
    }

    [Fact]
    public void HasActiveSwap_OneActiveSwap_ReturnsTrue()
    {
        using var tmp = new TempFile(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n" +
            "/dev/sda2                               partition\t2097148\t0\t-2\n");
        var detector = new ProcSwapsDetector(tmp.Path);
        Assert.True(detector.HasActiveSwap());
    }

    [Fact]
    public void HasActiveSwap_MultipleSwapDevices_ReturnsTrue()
    {
        using var tmp = new TempFile(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n" +
            "/dev/sda2                               partition\t2097148\t0\t-2\n" +
            "/swapfile                               file\t\t1048576\t0\t-3\n");
        var detector = new ProcSwapsDetector(tmp.Path);
        Assert.True(detector.HasActiveSwap());
    }

    [Fact]
    public void HasActiveSwap_ZRamSwap_ReturnsTrue()
    {
        using var tmp = new TempFile(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n" +
            "/dev/zram0                              partition\t4194304\t512\t100\n");
        var detector = new ProcSwapsDetector(tmp.Path);
        Assert.True(detector.HasActiveSwap());
    }

    [Fact]
    public void HasActiveSwap_EmptyFile_ReturnsFalse()
    {
        using var tmp = new TempFile("");
        var detector = new ProcSwapsDetector(tmp.Path);
        Assert.False(detector.HasActiveSwap());
    }

    [Fact]
    public void Constructor_NullPath_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => new ProcSwapsDetector(null!));
    }

    /// <summary>
    /// Creates a temporary file with the given content and deletes it on dispose.
    /// </summary>
    private sealed class TempFile : IDisposable
    {
        public string Path { get; }

        public TempFile(string content)
        {
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                $"sealforge-test-swaps-{Guid.NewGuid():N}.txt");
            File.WriteAllText(Path, content);
        }

        public void Dispose()
        {
            try { File.Delete(Path); } catch { /* best effort */ }
        }
    }
}
