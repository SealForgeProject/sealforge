using SealForge.Domain.Enums;

namespace SealForge.Application.Interfaces;

public interface IArtifactScanner
{
    Task<ScannerResult> ScanAsync(string filePath, CancellationToken cancellationToken = default);
}

public record ScannerResult(string FilePath, ScannerStatus Status, string? Message = null);
