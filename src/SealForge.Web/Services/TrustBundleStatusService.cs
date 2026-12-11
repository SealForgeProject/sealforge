using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SealForge.Application.Dtos;

namespace SealForge.Web.Services;

/// <summary>
/// Calls the worker's internal trust-bundle endpoint without exposing worker
/// configuration or CA material to the browser. Returns an unavailable
/// summary on any transport failure so callers never see partial data.
/// </summary>
public sealed class TrustBundleStatusService
{
    private const string StatusPath = "api/v1/trust-bundle";
    private readonly HttpClient _httpClient;

    public TrustBundleStatusService(HttpClient httpClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    public async Task<TrustBundleSummary> GetSummaryAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _httpClient.GetAsync(StatusPath, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return TrustBundleSummary.Unavailable(
                    ExternalServiceError.FromResponse("Worker trust bundle", response));
            }

            var summary = await response.Content.ReadFromJsonAsync<TrustBundleSummary>(
                cancellationToken: cancellationToken);
            return summary ?? TrustBundleSummary.Unavailable(
                "Worker trust bundle endpoint returned an empty response.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return TrustBundleSummary.Unavailable(
                "Worker trust bundle: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return TrustBundleSummary.Unavailable(
                ExternalServiceError.FromException("Worker trust bundle", exception));
        }
        catch (JsonException exception)
        {
            return TrustBundleSummary.Unavailable(
                ExternalServiceError.FromException("Worker trust bundle", exception));
        }
    }
}
