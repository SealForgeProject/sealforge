using SealForge.Infrastructure.Storage;
using SealForge.Web.Services;

namespace SealForge.Tests;

public class UploadSizeParserTests
{
    [Theory]
    [InlineData("1024", 1024)]
    [InlineData("1k", 1024)]
    [InlineData("1m", 1024 * 1024)]
    [InlineData("1g", 1024L * 1024 * 1024)]
    [InlineData("1024m", 1024L * 1024 * 1024)]
    [InlineData("2048m", 2048L * 1024 * 1024)]
    [InlineData("4096m", 4096L * 1024 * 1024)]
    [InlineData("2g", 2L * 1024 * 1024 * 1024)]
    [InlineData("512k", 512L * 1024)]
    public void ParseToBytes_ValidValue_ReturnsBytes(string input, long expected)
    {
        var result = UploadSizeParser.ParseToBytes(input);
        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("abc")]
    [InlineData("12.5m")]
    [InlineData("-1m")]
    public void ParseToBytes_InvalidValue_Throws(string input)
    {
        Assert.Throws<InvalidOperationException>(() => UploadSizeParser.ParseToBytes(input));
    }

    [Theory]
    [InlineData("8192m")]  // 8 GiB > 4 GiB cap
    [InlineData("5g")]     // 5 GiB > 4 GiB cap
    [InlineData("4097m")]  // 4097 MiB > 4096 MiB cap
    public void ParseToBytes_OverCap_Throws(string input)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => UploadSizeParser.ParseToBytes(input));
        Assert.Contains("hard cap", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ParseToBytes_DefaultBytes_Equals1024MiB()
    {
        Assert.Equal(1024L * 1024 * 1024, UploadSizeParser.DefaultBytes);
    }

    [Fact]
    public void ParseToBytes_HardCapBytes_Equals4096MiB()
    {
        Assert.Equal(4096L * 1024 * 1024, UploadSizeParser.HardCapBytes);
    }

    [Fact]
    public void ParseToBytes_HardCapBytes_IsLargerThanDefault()
    {
        Assert.True(UploadSizeParser.HardCapBytes > UploadSizeParser.DefaultBytes);
    }
}

public class ArtifactStorageCapacityTests
{
    [Fact]
    public async Task LocalArtifactStorage_GetAvailableFreeSpaceAsync_ReturnsPositiveValue()
    {
        var storage = new LocalArtifactStorage(Path.GetTempPath());
        var freeSpace = await storage.GetAvailableFreeSpaceAsync();
        Assert.True(freeSpace > 0 || freeSpace == long.MaxValue,
            $"Expected positive free space or fallback, got {freeSpace}");
    }
}
