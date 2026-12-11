using System.Collections;
using System.Text.Json;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;

namespace SealForge.Web.Services;

/// <summary>
/// Fixed polling intervals for page-scoped token refreshes.
/// </summary>
public static class TokenPollingIntervals
{
    public const int TokenAddScanInterval = 3;
    public const int TokensHealthRefreshInterval = 25;
}

public interface IPagePollingTimerFactory
{
    IPagePollingTimer Create(TimeSpan interval);
}

public interface IPagePollingTimer : IAsyncDisposable
{
    Task<bool> WaitForNextTickAsync(CancellationToken cancellationToken);
}

public sealed class PeriodicPagePollingTimerFactory : IPagePollingTimerFactory
{
    public IPagePollingTimer Create(TimeSpan interval) => new PeriodicPagePollingTimer(interval);
}

internal sealed class PeriodicPagePollingTimer : IPagePollingTimer
{
    private readonly PeriodicTimer _timer;

    public PeriodicPagePollingTimer(TimeSpan interval)
    {
        _timer = new PeriodicTimer(interval);
    }

    public ValueTask DisposeAsync()
    {
        _timer.Dispose();
        return ValueTask.CompletedTask;
    }

    public Task<bool> WaitForNextTickAsync(CancellationToken cancellationToken) =>
        _timer.WaitForNextTickAsync(cancellationToken).AsTask();
}

/// <summary>
/// Compares polling payloads without considering transport timestamps.
/// </summary>
public static class PagePollingSemanticComparer
{
    public static bool TokenSlotsEqual(TokenSlotsResponse? left, TokenSlotsResponse? right)
    {
        if (left is null || right is null)
            return left is null && right is null;

        var leftKey = JsonSerializer.Serialize(left with
        {
            CheckedAtUtc = default,
            Tokens = left.Tokens
                .OrderBy(TokenKey, StringComparer.Ordinal)
                .Select(token => token with
                {
                    Certificates = token.Certificates?
                        .OrderBy(certificate => certificate.Thumbprint ?? string.Empty, StringComparer.Ordinal)
                        .ThenBy(certificate => certificate.Label ?? string.Empty, StringComparer.Ordinal)
                        .ToArray()
                })
                .ToArray(),
            LoadedLibraries = left.LoadedLibraries
                .OrderBy(library => library.SourceLib, StringComparer.Ordinal)
                .ThenBy(library => library.Status)
                .ToArray()
        });
        var rightKey = JsonSerializer.Serialize(right with
        {
            CheckedAtUtc = default,
            Tokens = right.Tokens
                .OrderBy(TokenKey, StringComparer.Ordinal)
                .Select(token => token with
                {
                    Certificates = token.Certificates?
                        .OrderBy(certificate => certificate.Thumbprint ?? string.Empty, StringComparer.Ordinal)
                        .ThenBy(certificate => certificate.Label ?? string.Empty, StringComparer.Ordinal)
                        .ToArray()
                })
                .ToArray(),
            LoadedLibraries = right.LoadedLibraries
                .OrderBy(library => library.SourceLib, StringComparer.Ordinal)
                .ThenBy(library => library.Status)
                .ToArray()
        });

        return string.Equals(leftKey, rightKey, StringComparison.Ordinal);
    }

    public static bool HardwareTokenStatusEqual(
        HardwareTokenStatusResponse? left,
        HardwareTokenStatusResponse? right)
    {
        if (left is null || right is null)
            return left is null && right is null;

        var leftKey = HardwareTokenStatusKey(left);
        var rightKey = HardwareTokenStatusKey(right);
        return string.Equals(leftKey, rightKey, StringComparison.Ordinal);
    }

    public static bool HealthReportsEqual(HealthReport? left, HealthReport? right)
    {
        if (left is null || right is null)
            return left is null && right is null;
        if (left.Status != right.Status || left.Entries.Count != right.Entries.Count)
            return false;

        foreach (var (name, leftEntry) in left.Entries)
        {
            if (!right.Entries.TryGetValue(name, out var rightEntry) ||
                leftEntry.Status != rightEntry.Status ||
                !string.Equals(leftEntry.Description, rightEntry.Description, StringComparison.Ordinal) ||
                !string.Equals(leftEntry.Exception?.GetType().FullName, rightEntry.Exception?.GetType().FullName, StringComparison.Ordinal) ||
                !string.Equals(leftEntry.Exception?.Message, rightEntry.Exception?.Message, StringComparison.Ordinal) ||
                !string.Equals(HealthDataKey(leftEntry.Data), HealthDataKey(rightEntry.Data), StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    public static bool HealthWarningsEqual(
        IReadOnlyList<HealthWarning>? left,
        IReadOnlyList<HealthWarning>? right)
    {
        if (left is null || right is null)
            return left is null && right is null;

        var leftKey = string.Join(
            "\n",
            left.Select(WarningKey).OrderBy(value => value, StringComparer.Ordinal));
        var rightKey = string.Join(
            "\n",
            right.Select(WarningKey).OrderBy(value => value, StringComparer.Ordinal));
        return string.Equals(leftKey, rightKey, StringComparison.Ordinal);
    }

    private static string TokenKey(TokenSlotInfo token) => string.Join(
        "|",
        token.SourceLib,
        token.SlotId,
        token.Serial,
        token.Label);

    private static string HardwareTokenStatusKey(HardwareTokenStatusResponse status)
    {
        var normalized = status with
        {
            CheckedAtUtc = default,
            TokenCertificateThumbprints = status.TokenCertificateThumbprints
                .Order(StringComparer.OrdinalIgnoreCase)
                .ToArray(),
            LockedInstances = status.LockedInstances?
                .OrderBy(instance => instance.KeyInstanceId, StringComparer.Ordinal)
                .ThenBy(instance => instance.DisplayName, StringComparer.Ordinal)
                .ToArray()
        };
        return $"{status.IsTransportFailure}:{JsonSerializer.Serialize(normalized)}";
    }

    private static string HealthDataKey(IReadOnlyDictionary<string, object>? data)
    {
        if (data is null)
            return string.Empty;

        return string.Join(
            "\n",
            data.Where(item => !IsVolatileHealthKey(item.Key))
                .OrderBy(item => item.Key, StringComparer.Ordinal)
                .Select(item => $"{item.Key}:{SerializeHealthValue(item.Value)}"));
    }

    private static bool IsVolatileHealthKey(string key) =>
        key.Equals("duration", StringComparison.OrdinalIgnoreCase) ||
        key.Equals("timestamp", StringComparison.OrdinalIgnoreCase) ||
        key.Equals("checkedAt", StringComparison.OrdinalIgnoreCase) ||
        key.Equals("checkedAtUtc", StringComparison.OrdinalIgnoreCase) ||
        key.Equals("lastChecked", StringComparison.OrdinalIgnoreCase);

    private static string SerializeHealthValue(object? value)
    {
        if (value is JsonElement element)
            return element.GetRawText();
        if (value is IEnumerable values and not string)
        {
            return "[" + string.Join(",", values.Cast<object?>().Select(SerializeHealthValue)) + "]";
        }

        try
        {
            return JsonSerializer.Serialize(value);
        }
        catch
        {
            return Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty;
        }
    }

    private static string WarningKey(HealthWarning warning) =>
        $"{warning.Code}|{warning.Severity}|{warning.Message}";
}
