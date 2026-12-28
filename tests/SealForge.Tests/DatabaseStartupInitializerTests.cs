using Microsoft.EntityFrameworkCore;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Infrastructure;

namespace SealForge.Tests;

public sealed class DatabaseStartupInitializerTests
{
    [Theory]
    [InlineData("migration")]
    [InlineData("realm")]
    [InlineData("worker-role")]
    public async Task InitializeAsync_PropagatesEveryBootstrapFailure(string stage)
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"StartupInitializer-{Guid.NewGuid()}")
            .Options;
        await using var db = new SealForgeDbContext(options);

        Task Succeed(CancellationToken _) => Task.CompletedTask;
        Task Fail(CancellationToken _) =>
            Task.FromException(new InvalidOperationException($"failed {stage}"));

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DatabaseStartupInitializer.InitializeAsync(
                db,
                "worker-password",
                migrate: stage == "migration" ? Fail : Succeed,
                ensureRealm: stage == "realm" ? Fail : Succeed,
                ensureWorkerRole: stage == "worker-role" ? Fail : Succeed));

        Assert.Contains(stage, exception.Message, StringComparison.Ordinal);
    }
}
