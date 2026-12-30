using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class SetupStatusCommandTests
{
    [Fact]
    public async Task IsComplete_IsFalseBeforeTheAdminAndMarkerExist()
    {
        await using var db = CreateDatabase();
        db.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
        await db.SaveChangesAsync();

        Assert.False(await SetupStatusCommand.IsCompleteAsync(db));
    }

    [Fact]
    public async Task IsComplete_IsTrueAfterTheFirstAdminExists()
    {
        await using var db = CreateDatabase();
        db.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
        await db.SaveChangesAsync();

        var result = await FirstAdminService.CreateAsync(db, "Admin", "admin", "SecureP@ssw0rd!");
        Assert.True(result.Succeeded, result.ErrorMessage);

        Assert.True(await SetupStatusCommand.IsCompleteAsync(db));
    }

    [Fact]
    public async Task IsComplete_IsTrueForADisabledAdminAndForTheSetupMarker()
    {
        await using var db = CreateDatabase();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        db.AuthRealms.Add(realm);
        var user = new User("Existing", isAdmin: true);
        user.AddIdentity(new UserIdentity("existing", realm, "hash"));
        db.Users.Add(user);
        await db.SaveChangesAsync();
        user.Disable();
        await db.SaveChangesAsync();

        Assert.True(await SetupStatusCommand.IsCompleteAsync(db));

        await using var markerDb = CreateDatabase();
        markerDb.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
        markerDb.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "true"));
        await markerDb.SaveChangesAsync();

        Assert.True(await SetupStatusCommand.IsCompleteAsync(markerDb));
    }

    [Fact]
    public async Task Run_ReportsRequiredWithoutWritingState()
    {
        using var provider = CreateProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
            await db.SaveChangesAsync();
        }
        using var output = new StringWriter();
        using var error = new StringWriter();

        var exit = await SetupStatusCommand.RunAsync(
            provider, NullLogger.Instance, output, error);

        Assert.Equal(0, exit);
        Assert.Equal(SetupStatusCommand.RequiredOutput, output.ToString().Trim());
        Assert.Equal(string.Empty, error.ToString());
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            Assert.Empty(await db.Users.ToListAsync());
            Assert.Empty(await db.RuntimeConfigurations.ToListAsync());
        }
    }

    [Fact]
    public async Task Run_ReportsCompleteAfterTheAdminExists()
    {
        using var provider = CreateProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.AuthRealms.Add(new AuthRealm("Local", AuthRealmProviderType.Local));
            await db.SaveChangesAsync();
            var result = await FirstAdminService.CreateAsync(db, "Admin", "admin", "SecureP@ssw0rd!");
            Assert.True(result.Succeeded, result.ErrorMessage);
        }
        using var output = new StringWriter();
        using var error = new StringWriter();

        var exit = await SetupStatusCommand.RunAsync(
            provider, NullLogger.Instance, output, error);

        Assert.Equal(0, exit);
        Assert.Equal(SetupStatusCommand.CompleteOutput, output.ToString().Trim());
        Assert.Equal(string.Empty, error.ToString());
    }

    [Fact]
    public async Task Run_FailsWhenTheLocalRealmIsMissing()
    {
        using var provider = CreateProvider();
        using var output = new StringWriter();
        using var error = new StringWriter();

        var exit = await SetupStatusCommand.RunAsync(
            provider, NullLogger.Instance, output, error);

        Assert.Equal(1, exit);
        Assert.Equal(string.Empty, output.ToString());
        Assert.Contains("Local authentication realm", error.ToString());
    }

    private static ServiceProvider CreateProvider()
    {
        var databaseName = $"setup-status-{Guid.NewGuid():N}";
        var services = new ServiceCollection();
        services.AddDbContext<SealForgeDbContext>(options =>
            options.UseSealForgeInMemoryDatabase(databaseName));
        return services.BuildServiceProvider();
    }

    private static SealForgeDbContext CreateDatabase()
    {
        var options = new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseSealForgeInMemoryDatabase($"setup-status-{Guid.NewGuid():N}")
            .Options;
        return new SealForgeDbContext(options);
    }
}
