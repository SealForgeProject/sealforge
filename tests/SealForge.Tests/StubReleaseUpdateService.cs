using SealForge.Web.Services;

namespace SealForge.Tests;

internal sealed class StubReleaseUpdateService : IReleaseUpdateService
{
    public ReleaseUpdateStatus Current { get; set; } =
        new(SealForge.Web.Services.ProductVersion.Value, null, null, null);

    public event Action? Changed { add { } remove { } }

    public Task RefreshAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
