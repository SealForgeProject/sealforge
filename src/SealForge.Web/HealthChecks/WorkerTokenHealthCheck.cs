using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using SealForge.Application.Dtos;
using SealForge.Web.Localization;
using SealForge.Web.Services;

namespace SealForge.Web.HealthChecks;

/// <summary>
/// Fetches token health data from the worker status API and derives
/// a composite health status. Independent token and signing-tool faults can
/// degrade the system (the web app itself remains up).
///
/// Data payload passes through the worker response fields so the UI
/// can render the four token health cards (Token, Certificate, TSA, Tools).
/// </summary>
public sealed class WorkerTokenHealthCheck : IHealthCheck
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IConfiguration _configuration;

    public WorkerTokenHealthCheck(
        IHttpClientFactory httpClientFactory,
        IConfiguration configuration)
    {
        _httpClientFactory = httpClientFactory;
        _configuration = configuration;
    }

    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default)
    {
        var workerStatusApiUrl = _configuration["Worker:StatusApiUrl"]
            ?? "http://sealforge-worker-jsign:8081/";

        try
        {
            var client = _httpClientFactory.CreateClient("WorkerTokenHealth");
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                new Uri(new Uri(workerStatusApiUrl), "api/v1/token-status"));
            using var response = await client.SendAsync(request, cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                return Degraded(
                    "Signing worker status is unavailable.",
                    workerStatusApiUrl,
                    ExternalServiceError.FromResponse("Worker token status", response));
            }

            var status = await response.Content
                .ReadFromJsonAsync<HardwareTokenStatusResponse>(cancellationToken: cancellationToken);

            if (status is null)
            {
                return Degraded(
                    "Signing worker status is unavailable.",
                    workerStatusApiUrl,
                    "Worker token status returned an empty response body.");
            }

            // Token-slots is purely informational for the health page. A failure
            // must never degrade the token entry status — it only omits the
            // loadedLibraries key so the UI can render "Unavailable".
            var slots = await TryFetchTokenSlotsAsync(client, workerStatusApiUrl, cancellationToken);
            return DeriveStatus(status, workerStatusApiUrl, slots);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            return Degraded(
                "Signing worker status is unavailable.",
                workerStatusApiUrl,
                ExternalServiceError.FromException("Worker token status", exception));
        }
    }

    private static async Task<TokenSlotsResponse?> TryFetchTokenSlotsAsync(
        HttpClient client,
        string workerStatusApiUrl,
        CancellationToken cancellationToken)
    {
        try
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                new Uri(new Uri(workerStatusApiUrl), "api/v1/token-slots"));
            using var response = await client.SendAsync(request, cancellationToken);

            if (!response.IsSuccessStatusCode)
                return null;

            return await response.Content
                .ReadFromJsonAsync<TokenSlotsResponse>(cancellationToken: cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static HealthCheckResult DeriveStatus(
        HardwareTokenStatusResponse status,
        string workerStatusApiUrl,
        TokenSlotsResponse? slots = null)
    {
        var issues = new List<string>();
        var descriptionIssues = new List<Dictionary<string, object>>();
        void AddIssue(string issue, string code, object? argument = null)
        {
            issues.Add(issue);
            var descriptionIssue = new Dictionary<string, object>
            {
                [HealthTextCatalog.IssueCodeKey] = code
            };
            if (argument is not null)
                descriptionIssue[HealthTextCatalog.IssueArgumentKey] = argument;
            descriptionIssues.Add(descriptionIssue);
        }

        var data = new Dictionary<string, object>
        {
            ["workerStatusApiUrl"] = workerStatusApiUrl,
            ["tokenStatus"] = status.Status.ToString(),
            ["moduleConfigured"] = status.ModuleConfigured,
            ["moduleAvailable"] = status.ModuleAvailable,
            ["configurationComplete"] = status.ConfigurationComplete,
            ["tokenDetected"] = status.TokenDetected,
            ["tokenLabel"] = status.TokenLabel ?? string.Empty,
            ["tokenSerialNumber"] = status.TokenSerialNumber ?? string.Empty,
            ["pinConfigured"] = status.PinConfigured,
            ["toolsReady"] = status.ToolsReady,
            ["timestampReachable"] = status.TimestampReachable,
            ["timestampUrl"] = status.TimestampUrl ?? string.Empty,
            ["timestampError"] = status.TimestampError ?? string.Empty,
            ["pkcs11ModulePath"] = status.Pkcs11ModulePath ?? string.Empty,
            ["checkedAtUtc"] = status.CheckedAtUtc.ToString("O"),
            ["lockedInstanceCount"] = status.LockedInstances?.Count ?? 0
        };

        // An unregistered token is expected before signing setup is complete.
        var tokenRegistered = status.RegisteredTokenId is not null;
        data["tokenRegistered"] = tokenRegistered;
        if (!tokenRegistered)
            data["tokenStatus"] = HardwareTokenStatus.NotConfigured.ToString();

        // Current component metadata is required; older worker contracts are unsupported.
        if (status.Pkcs11Module is null || status.Token is null || status.SigningReadiness is null)
            AddIssue(
                "Signing worker component metadata is unavailable.",
                HealthTextCatalog.TokenMetadataUnavailable);
        if (status.Pkcs11Module is { } module)
        {
            data["pkcs11Module"] = new Dictionary<string, object>
            {
                ["state"] = module.State.ToString(),
                ["failureCode"] = module.FailureCode?.ToString() ?? string.Empty,
                ["reason"] = module.Reason ?? string.Empty
            };
        }

        if (status.Token is { } token)
        {
            data["token"] = new Dictionary<string, object>
            {
                ["state"] = token.State.ToString(),
                ["label"] = token.Label ?? string.Empty,
                ["serialNumber"] = token.SerialNumber ?? string.Empty,
                ["reason"] = token.Reason ?? string.Empty
            };
        }

        if (status.SigningReadiness is { } signingReadiness)
        {
            data["signingReadiness"] = new Dictionary<string, object>
            {
                ["state"] = signingReadiness.State.ToString(),
                ["reasonCode"] = signingReadiness.ReasonCode ?? string.Empty,
                ["reason"] = signingReadiness.Reason ?? string.Empty
            };

            if (tokenRegistered &&
                signingReadiness.State == SigningReadinessState.Blocked &&
                signingReadiness.ReasonCode is
                    "PIN_REQUIRED_REENTRY" or "PIN_SECRET_MISSING" or "PIN_PERMISSIONS_TOO_BROAD")
            {
                AddIssue(
                    signingReadiness.Reason ?? "Token PIN requires administrator attention.",
                    HealthTextCatalog.TokenPinAttention,
                    signingReadiness.Reason);
            }
        }

        var moduleUnavailable = status.Pkcs11Module?.State is
            Pkcs11ModuleState.Missing or Pkcs11ModuleState.PresentButNotLoadable;
        if (moduleUnavailable)
        {
            AddIssue(
                status.Pkcs11Module?.Reason ?? "PKCS#11 module is missing or cannot be loaded.",
                HealthTextCatalog.TokenModuleUnavailable,
                status.Pkcs11Module?.Reason);
        }

        // An absent registration means token discovery is not an operational
        // failure. Registered-token availability remains part of health.
        if (tokenRegistered &&
            !moduleUnavailable &&
            (status.Status == HardwareTokenStatus.Unavailable ||
             status.Status == HardwareTokenStatus.NotDetected ||
             (status.Status == HardwareTokenStatus.NotConfigured && !status.ConfigurationComplete)))
        {
            if (!status.TokenDetected &&
                slots is { PcscDiagnostic: PcscDiagnosticStatus.Reachable, PcscReaderCount: 0 })
            {
                AddIssue(
                    "No PC/SC reader is visible to the signing worker. Check USB passthrough and whether the host pcscd service holds the reader.",
                    HealthTextCatalog.TokenNoPcscReader);
            }
            else
            {
                AddIssue("Signing token is not available.", HealthTextCatalog.TokenNotAvailable);
            }
        }

        // Tools check
        if (!status.ToolsReady)
        {
            AddIssue(
                "Signing or verification tools are unavailable.",
                HealthTextCatalog.TokenToolsUnavailable);
        }

        // TSA check — only meaningful once a token is registered. A missing URL
        // is a fault even if a stale probe result still reports reachability.
        if (status.RegisteredTokenId is not null &&
            (string.IsNullOrWhiteSpace(status.TimestampUrl) || !status.TimestampReachable))
        {
            if (string.IsNullOrWhiteSpace(status.TimestampUrl))
            {
                AddIssue(
                    "Timestamp authority is not configured.",
                    HealthTextCatalog.TokenTsaNotConfigured);
            }
            else if (string.IsNullOrWhiteSpace(status.TimestampError))
            {
                AddIssue(
                    "Timestamp authority is unreachable.",
                    HealthTextCatalog.TokenTsaUnreachable);
            }
            else
            {
                AddIssue(
                    $"Timestamp authority is unreachable: {status.TimestampError}",
                    HealthTextCatalog.TokenTsaUnreachableDetail,
                    status.TimestampError);
            }
        }

        // Locked instances
        if (status.LockedInstances is { Count: > 0 } locked)
        {
            AddIssue(
                $"{locked.Count} token key access instance(s) are locked.",
                HealthTextCatalog.TokenLockedInstances,
                locked.Count);

            // Pass locked instances through for the UI dialog
            var lockedData = new List<Dictionary<string, object>>();
            foreach (var entry in locked)
            {
                lockedData.Add(new Dictionary<string, object>
                {
                    ["keyInstanceId"] = entry.KeyInstanceId,
                    ["displayName"] = entry.DisplayName,
                    ["lockedAt"] = entry.LockedAt?.ToString("O") ?? string.Empty
                });
            }
            data["lockedInstances"] = lockedData;
        }

        // Tools detail
        if (status.Tools is { } tools)
        {
            data["jsignAvailable"] = tools.JsignAvailable;
            data["verificationAvailable"] = tools.VerificationAvailable;
        }

        // Multi-library PKCS#11 inventory (informational only — never affects
        // the composite status above).
        if (slots is not null)
        {
            var libraries = new List<Dictionary<string, object>>();
            foreach (var library in slots.LoadedLibraries)
            {
                libraries.Add(new Dictionary<string, object>
                {
                    ["path"] = library.SourceLib,
                    ["status"] = library.Status.ToString(),
                    ["failureCode"] = library.FailureCode?.ToString() ?? string.Empty,
                    ["reason"] = library.Message ?? string.Empty
                });
            }

            data["loadedLibraries"] = libraries;
            data["pcscDiagnostic"] = slots.PcscDiagnostic?.ToString() ?? string.Empty;
            if (slots.PcscReaderCount is int readerCount)
                data["pcscReaderCount"] = readerCount;
        }

        if (issues.Count > 0)
        {
            data[HealthTextCatalog.DescriptionIssuesKey] = descriptionIssues;
            return HealthCheckResult.Degraded(
                string.Join(" ", issues),
                data: data);
        }

        if (!tokenRegistered)
        {
            data[HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.TokenNotRegistered;
            return HealthCheckResult.Healthy(
                "Token is not registered. Signing readiness remains blocked.",
                data: data);
        }

        data[HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.TokenChecksPassed;
        return HealthCheckResult.Healthy(
            "All token health checks passed.",
            data: data);
    }

    private static HealthCheckResult Degraded(
        string description,
        string workerStatusApiUrl,
        string? externalError = null)
    {
        var data = new Dictionary<string, object>
        {
            ["workerStatusApiUrl"] = workerStatusApiUrl,
            ["tokenStatus"] = "Unavailable",
            ["pinConfigured"] = "false",
            ["toolsReady"] = "false",
            ["timestampReachable"] = "false",
            ["lockedInstanceCount"] = "0",
            [HealthTextCatalog.DescriptionCodeKey] = HealthTextCatalog.TokenWorkerUnavailable
        };
        if (!string.IsNullOrWhiteSpace(externalError))
        {
            data["externalError"] = externalError;
            data[HealthTextCatalog.DescriptionArgumentsKey] = new object[] { externalError };
        }

        var visibleDescription = string.IsNullOrWhiteSpace(externalError)
            ? description
            : $"{description} {externalError}";
        return HealthCheckResult.Degraded(visibleDescription, data: data);
    }
}
