using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Tests;

public sealed class DashboardPerUserStatisticsTests
{
    [Fact]
    public void SigningJob_AssignToUserRejectsEmptyIdAndStoresOwner()
    {
        var job = new SigningJob("sample.exe", ArtifactType.Exe);
        var userId = Guid.NewGuid();

        job.AssignToUser(userId);

        Assert.Equal(userId, job.UserId);
        Assert.Throws<ArgumentException>(() => job.AssignToUser(Guid.Empty));
    }
}
