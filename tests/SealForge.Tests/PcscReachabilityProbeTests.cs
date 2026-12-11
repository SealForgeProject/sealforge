using SealForge.Application.Dtos;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>
/// Child-output parsing for the PC/SC reachability probe. The old status-only
/// format must keep working so a mixed-version deployment never regresses
/// reachability to Unknown.
/// </summary>
public sealed class PcscReachabilityProbeTests
{
    [Theory]
    [InlineData("Reachable readers=1", PcscDiagnosticStatus.Reachable, 1)]
    [InlineData("Reachable readers=0", PcscDiagnosticStatus.Reachable, 0)]
    [InlineData("Reachable", PcscDiagnosticStatus.Reachable, null)]
    [InlineData("ConnectionFailed readers=-1", PcscDiagnosticStatus.ConnectionFailed, null)]
    [InlineData("SocketMissing readers=-1", PcscDiagnosticStatus.SocketMissing, null)]
    [InlineData("Unknown readers=-1", PcscDiagnosticStatus.Unknown, null)]
    [InlineData("NotConfigured", PcscDiagnosticStatus.NotConfigured, null)]
    [InlineData("Reachable readers=abc", PcscDiagnosticStatus.Reachable, null)]
    public void ParseChildResult_AcceptsCurrentAndLegacyFormats(
        string output,
        PcscDiagnosticStatus expectedStatus,
        int? expectedReaderCount)
    {
        var result = LibPcscReachabilityProbe.ParseChildResult(output);

        Assert.NotNull(result);
        Assert.Equal(expectedStatus, result!.Status);
        Assert.Equal(expectedReaderCount, result.ReaderCount);
    }

    [Theory]
    [InlineData("")]
    [InlineData("garbage")]
    public void ParseChildResult_RejectsUnknownOutput(string output)
    {
        Assert.Null(LibPcscReachabilityProbe.ParseChildResult(output));
    }

    [Fact]
    public void ParseChildResult_InvalidReaderSuffix_KeepsStatusWithoutCount()
    {
        var result = LibPcscReachabilityProbe.ParseChildResult("Reachable readers=1 extra");

        Assert.NotNull(result);
        Assert.Equal(PcscDiagnosticStatus.Reachable, result!.Status);
        Assert.Null(result.ReaderCount);
    }
}
