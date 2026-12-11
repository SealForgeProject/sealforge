using Microsoft.EntityFrameworkCore;
using SealForge.Infrastructure.Persistence;
using Testcontainers.PostgreSql;

namespace SealForge.Tests;

/// <summary>
/// Shared PostgreSQL container fixture for tests that require a real
/// relational database (EF migrations, entity persistence, concurrency,
/// audit/access events, signing jobs, retention, auth, etc.).
///
/// Usage with xUnit IAsyncLifetime:
/// <code>
/// public class MyDbContextTests : IAsyncLifetime
/// {
///     private readonly PostgreSqlContainer _container;
///     private SealForgeDbContext _db = null!;
///
///     public MyDbContextTests()
///     {
///         _container = PostgreSqlFixture.CreateContainer();
///     }
///
///     public async Task InitializeAsync()
///     {
///         await _container.StartAsync();
///         var options = PostgreSqlFixture.CreateOptions(_container.GetConnectionString());
///         _db = new SealForgeDbContext(options);
///         await _db.Database.MigrateAsync();
///     }
///
///     public async Task DisposeAsync()
///     {
///         await _db.DisposeAsync();
///         await _container.DisposeAsync();
///     }
/// }
/// </code>
/// </summary>
public static class PostgreSqlFixture
{
    /// <summary>
    /// Creates a PostgreSql container with reasonable defaults for test use.
    /// Uses PostgreSQL 18 (current stable) with a temporary database.
    /// </summary>
    public static PostgreSqlContainer CreateContainer()
    {
        return new PostgreSqlBuilder("postgres:18-alpine")
            .WithImage("postgres:18-alpine")
            .WithDatabase("sealforge_test")
            .WithUsername("sealforge")
            .WithPassword("test_password")
            .WithCleanUp(true)
            .WithAutoRemove(true)
            .Build();
    }

    /// <summary>
    /// Creates DbContextOptions for PostgreSQL with the given connection string.
    /// </summary>
    public static DbContextOptions<SealForgeDbContext> CreateOptions(string connectionString)
    {
        return new DbContextOptionsBuilder<SealForgeDbContext>()
            .UseNpgsql(connectionString)
            .Options;
    }
}
