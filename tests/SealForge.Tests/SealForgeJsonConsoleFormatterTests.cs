using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;
using SealForge.Infrastructure.Logging;
using SealForge.Web.Middleware;

namespace SealForge.Tests;

public sealed class SealForgeJsonConsoleFormatterTests
{
    [Fact]
    public void Formatter_WritesStableJsonContractWithStructuredProperties()
    {
        var formatter = new SealForgeJsonConsoleFormatter(
            new StaticOptionsMonitor<ConsoleFormatterOptions>(new ConsoleFormatterOptions
            {
                IncludeScopes = true
            }));
        var scopeProvider = new LoggerExternalScopeProvider();
        using var scope = scopeProvider.Push(new Dictionary<string, object?>
        {
            ["correlationId"] = "request-123"
        });

        var exception = new InvalidOperationException("boom");
        var state = new[]
        {
            new KeyValuePair<string, object?>("JobId", 42),
            new KeyValuePair<string, object?>("{OriginalFormat}", "Job {JobId} failed")
        };
        var entry = new LogEntry<KeyValuePair<string, object?>[]>(
            LogLevel.Error,
            "SealForge.Tests.Sample",
            new EventId(42, "Sample"),
            state,
            exception,
            (values, _) => $"Job {values[0].Value} failed");
        var writer = new StringWriter();

        formatter.Write(in entry, scopeProvider, writer);

        using var document = JsonDocument.Parse(writer.ToString());
        var root = document.RootElement;
        Assert.Equal("Error", root.GetProperty("level").GetString());
        Assert.Equal("request-123", root.GetProperty("correlationId").GetString());
        Assert.Equal("SealForge.Tests.Sample", root.GetProperty("sourceContext").GetString());
        Assert.Equal("Job 42 failed", root.GetProperty("message").GetString());
        Assert.Contains("InvalidOperationException", root.GetProperty("exception").GetString());
        Assert.True(DateTimeOffset.TryParse(root.GetProperty("timestamp").GetString(), out _));
        Assert.False(root.TryGetProperty("properties", out _));
    }

    [Fact]
    public void Formatter_ExtractsJobIdFromScopeAsTopLevelField()
    {
        var formatter = new SealForgeJsonConsoleFormatter(
            new StaticOptionsMonitor<ConsoleFormatterOptions>(new ConsoleFormatterOptions
            {
                IncludeScopes = true
            }));
        var scopeProvider = new LoggerExternalScopeProvider();
        using var scope = scopeProvider.Push(new Dictionary<string, object?>
        {
            ["jobId"] = 789
        });

        var state = new[]
        {
            new KeyValuePair<string, object?>("FileName", "app.exe"),
            new KeyValuePair<string, object?>("{OriginalFormat}", "Processing {FileName}")
        };
        var entry = new LogEntry<KeyValuePair<string, object?>[]>(
            LogLevel.Information,
            "SealForge.Worker.Jsign.Worker",
            new EventId(1, "JobProcessing"),
            state,
            null,
            (values, _) => $"Processing {values[0].Value}");
        var writer = new StringWriter();

        formatter.Write(in entry, scopeProvider, writer);

        using var document = JsonDocument.Parse(writer.ToString());
        var root = document.RootElement;
        Assert.Equal("789", root.GetProperty("jobId").GetString());
        Assert.Equal("Information", root.GetProperty("level").GetString());
        Assert.Equal("Processing app.exe", root.GetProperty("message").GetString());
    }

    [Fact]
    public void Formatter_JobIdIsNullWhenScopeDoesNotContainJobId()
    {
        var formatter = new SealForgeJsonConsoleFormatter(
            new StaticOptionsMonitor<ConsoleFormatterOptions>(new ConsoleFormatterOptions
            {
                IncludeScopes = true
            }));
        var scopeProvider = new LoggerExternalScopeProvider();
        // No scope at all

        var state = new[]
        {
            new KeyValuePair<string, object?>("WorkerId", "worker-test-001"),
            new KeyValuePair<string, object?>("{OriginalFormat}", "Worker {WorkerId} starting")
        };
        var entry = new LogEntry<KeyValuePair<string, object?>[]>(
            LogLevel.Information,
            "SealForge.Worker.Jsign.Worker",
            new EventId(0, "Startup"),
            state,
            null,
            (values, _) => $"Worker {values[0].Value} starting");
        var writer = new StringWriter();

        formatter.Write(in entry, scopeProvider, writer);

        using var document = JsonDocument.Parse(writer.ToString());
        var root = document.RootElement;
        Assert.Equal(JsonValueKind.Null, root.GetProperty("jobId").ValueKind);
        Assert.Equal("Worker worker-test-001 starting", root.GetProperty("message").GetString());
    }

    [Fact]
    public async Task CorrelationMiddleware_AssignsFreshIdAndScopesRequestLogs()
    {
        var logger = new CapturingLogger<CorrelationIdMiddleware>();
        string? observedItem = null;
        var middleware = new CorrelationIdMiddleware(
            context =>
            {
                observedItem = context.Items[CorrelationIdMiddleware.ItemKey]?.ToString();
                return Task.CompletedTask;
            },
            logger);
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Path = "/login";

        await middleware.InvokeAsync(context);

        var responseCorrelationId = context.Response.Headers[CorrelationIdMiddleware.HeaderName].ToString();
        Assert.True(Guid.TryParseExact(responseCorrelationId, "N", out _));
        Assert.Equal(responseCorrelationId, observedItem);
        Assert.Contains(logger.Scopes, scope =>
            scope is IEnumerable<KeyValuePair<string, object?>> values &&
            values.Any(pair => pair.Key == "correlationId" &&
                               string.Equals(pair.Value?.ToString(), responseCorrelationId, StringComparison.Ordinal)));
        Assert.Contains(LogLevel.Information, logger.LogLevels);
    }

    [Fact]
    public async Task CorrelationMiddleware_StripsLineBreaksFromLoggedRequestValues()
    {
        var logger = new CapturingLogger<CorrelationIdMiddleware>();
        var middleware = new CorrelationIdMiddleware(_ => Task.CompletedTask, logger);
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Path = "/login\r\nforged";

        await middleware.InvokeAsync(context);

        var message = Assert.Single(logger.Messages);
        Assert.DoesNotContain("\r", message);
        Assert.DoesNotContain("\n", message);
        Assert.Contains("/login  forged", message);
    }

    private static string FindRepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory != null)
        {
            if (Directory.Exists(Path.Combine(directory.FullName, "src", "SealForge.Web")))
                return directory.FullName;
            directory = directory.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate SealForge repository root.");
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<object?> Scopes { get; } = new();
        public List<LogLevel> LogLevels { get; } = new();
        public List<string> Messages { get; } = new();

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull
        {
            Scopes.Add(state);
            return NoopDisposable.Instance;
        }

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            LogLevels.Add(logLevel);
            Messages.Add(formatter(state, exception));
        }
    }

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;

        public T Get(string? name) => value;

        public IDisposable OnChange(Action<T, string?> listener) => NoopDisposable.Instance;
    }

    private sealed class NoopDisposable : IDisposable
    {
        public static NoopDisposable Instance { get; } = new();

        public void Dispose()
        {
        }
    }
}
