using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SealForge.Application;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Infrastructure.Services;

/// <summary>
/// Database-backed runtime configuration provider with safe in-process fallbacks.
/// The latest valid snapshot is shared by request, circuit, and worker consumers.
/// </summary>
public sealed class RuntimeConfigurationService : IRuntimeConfigurationService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<RuntimeConfigurationService> _logger;
    private RuntimeConfigurationSnapshot _current = RuntimeConfigurationDefaults.DefaultSnapshot;

    public RuntimeConfigurationService(
        IServiceScopeFactory scopeFactory,
        ILogger<RuntimeConfigurationService> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    public RuntimeConfigurationSnapshot Current => Volatile.Read(ref _current);

    public async Task<RuntimeConfigurationSnapshot> RefreshAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetService<SealForgeDbContext>();
            if (db is null)
            {
                _logger.LogDebug("Runtime configuration database context is not registered; using the current snapshot.");
                return Current;
            }

            var rows = await db.RuntimeConfigurations
                .AsNoTracking()
                .ToListAsync(cancellationToken);
            var snapshot = BuildSnapshot(rows);
            Volatile.Write(ref _current, snapshot);
            return snapshot;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            _logger.LogWarning(exception, "Runtime configuration refresh failed; retaining the last valid snapshot.");
            return Current;
        }
    }

    public async Task<RuntimeConfigurationChange> SetValueAsync(
        string key,
        string value,
        CancellationToken cancellationToken = default)
    {
        var definition = RuntimeConfigurationDefaults.GetDefinition(key);
        var normalizedValue = NormalizeValue(definition, value);

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var row = await db.RuntimeConfigurations
            .FirstOrDefaultAsync(configuration => configuration.Key == definition.Key, cancellationToken);

        var oldValue = row?.Value ?? definition.DefaultValue;
        if (row is null)
        {
            row = new RuntimeConfiguration(
                definition.Key,
                normalizedValue,
                definition.Description,
                isRuntimeModifiable: true);
            db.RuntimeConfigurations.Add(row);
        }
        else
        {
            if (!row.IsRuntimeModifiable)
            {
                throw new InvalidOperationException($"Runtime configuration '{definition.Key}' is not modifiable.");
            }

            row.SetValue(normalizedValue);
        }

        await db.SaveChangesAsync(cancellationToken);
        await RefreshAsync(cancellationToken);

        return new RuntimeConfigurationChange(
            definition.Key,
            oldValue,
            normalizedValue,
            !string.Equals(oldValue, normalizedValue, StringComparison.Ordinal));
    }

    public async Task<RuntimeConfigurationBatchSaveResult> SetValuesAsync(
        IReadOnlyList<RuntimeConfigurationValueEdit> edits,
        Guid? actorUserId,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(edits);
        if (edits.Count == 0)
            return new RuntimeConfigurationBatchSaveResult(true, false, [], null);

        var uniqueKeys = new HashSet<string>(StringComparer.Ordinal);
        var normalized = new List<(RuntimeConfigurationDefinition Definition, string Key, string Expected, string Value)>();
        foreach (var edit in edits)
        {
            if (!uniqueKeys.Add(edit.Key))
                throw new ArgumentException($"Duplicate runtime configuration key '{edit.Key}'.");
            var definition = RuntimeConfigurationDefaults.GetDefinition(edit.Key);
            normalized.Add((
                definition,
                definition.Key,
                edit.ExpectedValue,
                NormalizeValue(definition, edit.Value)));
        }

        using var scope = _scopeFactory.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        await using var transaction = db.Database.IsRelational()
            ? await db.Database.BeginTransactionAsync(cancellationToken)
            : null;
        try
        {
            if (db.Database.ProviderName == "Npgsql.EntityFrameworkCore.PostgreSQL" && transaction is not null)
            {
                // Serialize config mutations even when a key row does not exist yet.
                await db.Database.ExecuteSqlRawAsync(
                    "SELECT pg_advisory_xact_lock(1836412520)",
                    cancellationToken);
            }

            var rows = await db.RuntimeConfigurations.ToListAsync(cancellationToken);
            var current = BuildSnapshot(rows);
            var changes = new List<RuntimeConfigurationChange>();

            foreach (var edit in normalized)
            {
                if (!string.Equals(
                        RuntimeConfigurationSnapshotValues.Format(current, edit.Key),
                        edit.Expected,
                        StringComparison.Ordinal))
                {
                    if (transaction is not null)
                        await transaction.RollbackAsync(CancellationToken.None);
                    Volatile.Write(ref _current, current);
                    return new RuntimeConfigurationBatchSaveResult(
                        false,
                        true,
                        [],
                        "Runtime configuration changed since it was loaded. Reload settings and try again.");
                }

                var oldValue = RuntimeConfigurationSnapshotValues.Format(current, edit.Key);
                if (string.Equals(oldValue, edit.Value, StringComparison.Ordinal))
                    continue;

                var row = rows.FirstOrDefault(configuration => configuration.Key == edit.Key);
                if (row is null)
                {
                    row = new RuntimeConfiguration(
                        edit.Key,
                        edit.Value,
                        edit.Definition.Description,
                        isRuntimeModifiable: true);
                    db.RuntimeConfigurations.Add(row);
                    rows.Add(row);
                }
                else
                {
                    if (!row.IsRuntimeModifiable)
                    {
                        throw new InvalidOperationException(
                            $"Runtime configuration '{edit.Key}' is not modifiable.");
                    }

                    row.SetValue(edit.Value);
                }

                changes.Add(new RuntimeConfigurationChange(edit.Key, oldValue, edit.Value, true));
                db.AuditEvents.Add(AuditEventFactory.Create(new AuditRecord(
                    "RuntimeConfiguration",
                    AuditEventTypes.RuntimeConfigurationChanged,
                    AuditOutcomes.Success,
                    AuditActorTypes.AdminUser,
                    ActorUserId: actorUserId,
                    Metadata: new Dictionary<string, object?>
                    {
                        ["key"] = edit.Key,
                        ["oldValue"] = oldValue,
                        ["newValue"] = edit.Value
                    })));
            }

            await db.SaveChangesAsync(cancellationToken);
            if (transaction is not null)
                await transaction.CommitAsync(cancellationToken);

            Volatile.Write(ref _current, BuildSnapshot(rows));
            return new RuntimeConfigurationBatchSaveResult(true, false, changes, null);
        }
        catch
        {
            if (transaction is not null)
                await transaction.RollbackAsync(CancellationToken.None);
            db.ChangeTracker.Clear();
            throw;
        }
    }

    private static RuntimeConfigurationSnapshot BuildSnapshot(
        IReadOnlyCollection<RuntimeConfiguration> rows)
    {
        var values = rows
            .GroupBy(row => row.Key, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.First().Value, StringComparer.Ordinal);

        // Canonical keys only: legacy alias rows are ignored rather than read.
        string? Read(string canonicalKey)
            => values.TryGetValue(canonicalKey, out var value) ? value : null;

        var defaults = RuntimeConfigurationDefaults.DefaultSnapshot;
        return new RuntimeConfigurationSnapshot(
            DebugRetention: ParseBoolean(Read(RuntimeConfigurationDefaults.DebugRetentionKey), defaults.DebugRetention),
            NeverDownloadedTtl: ParseMinutes(
                Read(RuntimeConfigurationDefaults.NeverDownloadedTtlKey),
                defaults.NeverDownloadedTtl,
                RuntimeConfigurationDefaults.NeverDownloadedTtlMinimumMinutes,
                RuntimeConfigurationDefaults.NeverDownloadedTtlMaximumMinutes),
            PostDownloadTtl: ParseMinutes(
                Read(RuntimeConfigurationDefaults.PostDownloadTtlKey),
                defaults.PostDownloadTtl,
                RuntimeConfigurationDefaults.PostDownloadTtlMinimumMinutes,
                RuntimeConfigurationDefaults.PostDownloadTtlMaximumMinutes),
            FailedInputTtl: ParseMinutes(
                Read(RuntimeConfigurationDefaults.FailedInputTtlKey),
                defaults.FailedInputTtl,
                RuntimeConfigurationDefaults.FailedInputTtlMinimumMinutes,
                RuntimeConfigurationDefaults.FailedInputTtlMaximumMinutes),
            PerJobPostDownloadExpiry: ParseMinutes(
                Read(RuntimeConfigurationDefaults.PerJobPostDownloadExpiryKey),
                defaults.PerJobPostDownloadExpiry,
                RuntimeConfigurationDefaults.PerJobPostDownloadExpiryMinimumMinutes,
                RuntimeConfigurationDefaults.PerJobPostDownloadExpiryMaximumMinutes),
            SweepInterval: ParseMinutes(
                Read(RuntimeConfigurationDefaults.SweepIntervalKey),
                defaults.SweepInterval,
                RuntimeConfigurationDefaults.SweepIntervalMinimumMinutes,
                RuntimeConfigurationDefaults.SweepIntervalMaximumMinutes),
            SessionIdleTimeout: ParseMinutes(
                Read(RuntimeConfigurationDefaults.SessionIdleTimeoutKey),
                defaults.SessionIdleTimeout,
                RuntimeConfigurationDefaults.SessionIdleTimeoutMinimumMinutes,
                RuntimeConfigurationDefaults.SessionIdleTimeoutMaximumMinutes),
            SessionAbsoluteLifetime: ParseMinutes(
                Read(RuntimeConfigurationDefaults.SessionAbsoluteLifetimeKey),
                defaults.SessionAbsoluteLifetime,
                RuntimeConfigurationDefaults.SessionAbsoluteLifetimeMinimumMinutes,
                RuntimeConfigurationDefaults.SessionAbsoluteLifetimeMaximumMinutes),
            MfaFreshnessWindow: ParseMinutes(
                Read(RuntimeConfigurationDefaults.MfaFreshnessWindowKey),
                defaults.MfaFreshnessWindow,
                RuntimeConfigurationDefaults.MfaFreshnessWindowMinimumMinutes,
                RuntimeConfigurationDefaults.MfaFreshnessWindowMaximumMinutes),
            Pkcs11Modules: Read(RuntimeConfigurationDefaults.Pkcs11ModulesKey) ?? defaults.Pkcs11Modules,
            IncludeOpenSc: ParseBoolean(Read(RuntimeConfigurationDefaults.IncludeOpenScKey), defaults.IncludeOpenSc),
            DisplayTimeZone: TimeZoneConversion.TryFind(
                Read(RuntimeConfigurationDefaults.DisplayTimeZoneKey),
                out var displayTimeZone)
                    ? displayTimeZone.Id
                    : defaults.DisplayTimeZone,
            NupkgInnerMaxEntries: ParseInt(
                Read(RuntimeConfigurationDefaults.NupkgInnerMaxEntriesKey),
                defaults.NupkgInnerMaxEntries,
                RuntimeConfigurationDefaults.NupkgInnerMaxEntriesMinimum,
                RuntimeConfigurationDefaults.NupkgInnerMaxEntriesMaximum),
            NupkgInnerMaxTargets: ParseInt(
                Read(RuntimeConfigurationDefaults.NupkgInnerMaxTargetsKey),
                defaults.NupkgInnerMaxTargets,
                RuntimeConfigurationDefaults.NupkgInnerMaxTargetsMinimum,
                RuntimeConfigurationDefaults.NupkgInnerMaxTargetsMaximum),
            NupkgInnerMaxEntryMiB: ParseInt(
                Read(RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBKey),
                defaults.NupkgInnerMaxEntryMiB,
                RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBMinimum,
                RuntimeConfigurationDefaults.NupkgInnerMaxEntryMiBMaximum),
            NupkgInnerMaxTotalMiB: ParseInt(
                Read(RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBKey),
                defaults.NupkgInnerMaxTotalMiB,
                RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBMinimum,
                RuntimeConfigurationDefaults.NupkgInnerMaxTotalMiBMaximum),
            ApiRateLimitRequestsPerMinute: ParseInt(
                Read(RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteKey),
                defaults.ApiRateLimitRequestsPerMinute,
                RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteMinimum,
                RuntimeConfigurationDefaults.ApiRateLimitRequestsPerMinuteMaximum));
    }

    private static string NormalizeValue(RuntimeConfigurationDefinition definition, string value)
    {
        if (definition.IsBoolean)
        {
            if (!bool.TryParse(value.Trim(), out var booleanValue))
            {
                throw new ArgumentException($"'{definition.Key}' must be a boolean.", nameof(value));
            }

            return booleanValue ? "true" : "false";
        }

        if (definition.IsText)
        {
            return NormalizeTextValue(definition, value);
        }

        if (!int.TryParse(value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var minutes) ||
            definition.Minimum is null ||
            definition.Maximum is null ||
            minutes < definition.Minimum.Value ||
            minutes > definition.Maximum.Value)
        {
            throw new ArgumentOutOfRangeException(
                nameof(value),
                value,
                $"'{definition.Key}' must be between {definition.Minimum} and {definition.Maximum} ({definition.Unit}).");
        }

        return minutes.ToString(CultureInfo.InvariantCulture);
    }

    private static string NormalizeTextValue(RuntimeConfigurationDefinition definition, string value)
    {
        var text = definition.Key == RuntimeConfigurationDefaults.Pkcs11ModulesKey
            ? value.Replace("\r\n", "\n", StringComparison.Ordinal).Trim()
            : value.Trim();

        if (definition.MaximumLength is not null && text.Length > definition.MaximumLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(value),
                value,
                $"'{definition.Key}' must be at most {definition.MaximumLength} characters.");
        }

        return definition.Key switch
        {
            RuntimeConfigurationDefaults.Pkcs11ModulesKey => NormalizePkcs11Modules(text),
            RuntimeConfigurationDefaults.DisplayTimeZoneKey => TimeZoneConversion.NormalizeId(text),
            _ => text
        };
    }

    private static string NormalizePkcs11Modules(string text)
    {
        var modules = new List<string>();
        foreach (var line in text.Split('\n'))
        {
            var module = line.Trim();
            if (module.Length == 0)
            {
                continue;
            }

            if (!module.StartsWith('/') ||
                !module.EndsWith(".so", StringComparison.Ordinal) ||
                module.Any(character => character is '\'' or '"' || char.IsControl(character)))
            {
                throw new ArgumentException(
                    $"'{RuntimeConfigurationDefaults.Pkcs11ModulesKey}' entries must be absolute Linux .so paths without quotes or control characters.",
                    nameof(text));
            }

            var root = RuntimeConfigurationDefaults.Pkcs11ModuleDirectory;
            var fullPath = Path.GetFullPath(module);
            if (!fullPath.StartsWith(root + "/", StringComparison.Ordinal))
            {
                throw new ArgumentException(
                    $"'{RuntimeConfigurationDefaults.Pkcs11ModulesKey}' entries must be under {root}.",
                    nameof(text));
            }

            modules.Add(fullPath);
        }

        return string.Join('\n', modules);
    }

    private static bool ParseBoolean(string? value, bool fallback)
        => bool.TryParse(value, out var parsed) ? parsed : fallback;

    private static TimeSpan ParseMinutes(
        string? value,
        TimeSpan fallback,
        int minimumMinutes,
        int maximumMinutes)
        => int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var minutes) &&
           minutes >= minimumMinutes &&
           minutes <= maximumMinutes
            ? TimeSpan.FromMinutes(minutes)
            : fallback;

    private static int ParseInt(string? value, int fallback, int minimum, int maximum)
        => int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) &&
           parsed >= minimum &&
           parsed <= maximum
            ? parsed
            : fallback;
}
