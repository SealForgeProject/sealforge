using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace SealForge.Tests;

internal static class TestInMemoryDatabaseExtensions
{
    public static DbContextOptionsBuilder UseSealForgeInMemoryDatabase(
        this DbContextOptionsBuilder builder,
        string databaseName)
    {
        builder.UseInMemoryDatabase(databaseName);
        builder.ConfigureWarnings(warnings => warnings.Ignore(InMemoryEventId.TransactionIgnoredWarning));
        return builder;
    }

    public static DbContextOptionsBuilder<TContext> UseSealForgeInMemoryDatabase<TContext>(
        this DbContextOptionsBuilder<TContext> builder,
        string databaseName)
        where TContext : DbContext
    {
        builder.UseInMemoryDatabase(databaseName);
        builder.ConfigureWarnings(warnings => warnings.Ignore(InMemoryEventId.TransactionIgnoredWarning));
        return builder;
    }
}
