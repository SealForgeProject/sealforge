using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;

namespace SealForge.Infrastructure.Logging;

/// <summary>
/// Renders every application log entry as one JSON object on stdout.
/// The field names are intentionally stable so container log collectors can
/// ingest Web and Worker output without provider-specific parsing.
/// </summary>
public sealed class SealForgeJsonConsoleFormatter : ConsoleFormatter
{
    public const string FormatterName = "SealForgeJson";
    public const string CorrelationIdPropertyName = "correlationId";
    public const string JobIdPropertyName = "jobId";

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = false
    };

    private readonly IOptionsMonitor<ConsoleFormatterOptions> _options;

    public SealForgeJsonConsoleFormatter(IOptionsMonitor<ConsoleFormatterOptions> options)
        : base(FormatterName)
    {
        _options = options;
    }

    public override void Write<TState>(
        in LogEntry<TState> logEntry,
        IExternalScopeProvider? scopeProvider,
        TextWriter textWriter)
    {
        if (textWriter is null)
            throw new ArgumentNullException(nameof(textWriter));

        var message = logEntry.Formatter?.Invoke(logEntry.State, logEntry.Exception)
            ?? (logEntry.State is null ? string.Empty : logEntry.State.ToString() ?? string.Empty);
        var correlationId = _options.CurrentValue.IncludeScopes
            ? FindCorrelationId(scopeProvider)
            : null;
        var jobId = _options.CurrentValue.IncludeScopes
            ? FindJobId(scopeProvider)
            : null;

        var payload = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["timestamp"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["level"] = logEntry.LogLevel.ToString(),
            [CorrelationIdPropertyName] = correlationId,
            [JobIdPropertyName] = jobId,
            ["sourceContext"] = logEntry.Category,
            ["message"] = message,
            ["exception"] = logEntry.Exception?.ToString()
        };

        try
        {
            textWriter.Write(JsonSerializer.Serialize(payload, SerializerOptions));
        }
        catch (Exception)
        {
            // A malformed structured state must never take down the logging
            // pipeline. Fall back to the stable scalar contract.
            var fallback = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["timestamp"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                ["level"] = logEntry.LogLevel.ToString(),
                [CorrelationIdPropertyName] = correlationId,
                [JobIdPropertyName] = jobId,
                ["sourceContext"] = logEntry.Category,
                ["message"] = message,
                ["exception"] = logEntry.Exception?.ToString()
            };
            textWriter.Write(JsonSerializer.Serialize(fallback, SerializerOptions));
        }

        textWriter.WriteLine();
    }

    private static string? FindCorrelationId(IExternalScopeProvider? scopeProvider)
    {
        string? correlationId = null;

        scopeProvider?.ForEachScope((scope, _) =>
        {
            if (scope is not IEnumerable<KeyValuePair<string, object?>> values)
                return;

            foreach (var pair in values)
            {
                if (!string.Equals(pair.Key, CorrelationIdPropertyName, StringComparison.OrdinalIgnoreCase))
                    continue;

                correlationId = pair.Value?.ToString();
                if (!string.IsNullOrWhiteSpace(correlationId))
                    return;
            }
        }, state: 0);

        return correlationId ?? Activity.Current?.TraceId.ToString();
    }

    private static string? FindJobId(IExternalScopeProvider? scopeProvider)
    {
        string? jobId = null;

        scopeProvider?.ForEachScope((scope, _) =>
        {
            if (scope is not IEnumerable<KeyValuePair<string, object?>> values)
                return;

            foreach (var pair in values)
            {
                if (!string.Equals(pair.Key, JobIdPropertyName, StringComparison.OrdinalIgnoreCase))
                    continue;

                jobId = pair.Value?.ToString();
                if (!string.IsNullOrWhiteSpace(jobId))
                    return;
            }
        }, state: 0);

        return jobId;
    }
}

/// <summary>
/// Registers the same JSON console provider for both the Web and Worker hosts.
/// </summary>
public static class SealForgeLoggingExtensions
{
    public static ILoggingBuilder AddSealForgeJsonConsole(this ILoggingBuilder logging)
    {
        logging.ClearProviders();
        logging.AddConsole(options =>
        {
            options.FormatterName = SealForgeJsonConsoleFormatter.FormatterName;
        });
        logging.AddConsoleFormatter<SealForgeJsonConsoleFormatter, ConsoleFormatterOptions>(options =>
        {
            options.IncludeScopes = true;
            options.UseUtcTimestamp = true;
        });

        return logging;
    }
}
