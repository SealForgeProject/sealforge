using SealForge.Application.Interfaces;
using SealForge.Domain.Enums;

namespace SealForge.Infrastructure.Scanners;

public class NoOpScanner : IArtifactScanner
{
    /// <summary>
    /// NoOpScanner MUST return Skipped, never Clean.
    /// This is a deliberate design constraint: a no-op scanner cannot
    /// declare an artifact clean because it performed no actual scan.
    /// </summary>
    public Task<ScannerResult> ScanAsync(string filePath, CancellationToken cancellationToken = default)
    {
        return Task.FromResult(new ScannerResult(
            filePath,
            ScannerStatus.Skipped,
            "NoOp scanner skipped the file — no scan was performed."));
    }
}
