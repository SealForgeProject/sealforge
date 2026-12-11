using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SealForge.Application.Dtos;

namespace SealForge.Web.Services;

/// <summary>
/// Calls the worker's internal token-status endpoint without exposing worker
/// configuration or token credentials to the browser.
/// </summary>
public sealed class WorkerTokenStatusService
{
    private const string StatusPath = "api/v1/token-status";
    private readonly HttpClient _httpClient;

    public WorkerTokenStatusService(HttpClient httpClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    public async Task<HardwareTokenStatusResponse> GetStatusAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _httpClient.GetAsync(StatusPath, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return HardwareTokenStatusResponse.TransportUnavailable(
                    ExternalServiceError.FromResponse("Worker token status", response));
            }

            var status = await response.Content.ReadFromJsonAsync<HardwareTokenStatusResponse>(
                cancellationToken: cancellationToken);
            return status ?? HardwareTokenStatusResponse.TransportUnavailable(
                "Worker status endpoint returned an empty response.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return HardwareTokenStatusResponse.TransportUnavailable(
                "Worker token status: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return HardwareTokenStatusResponse.TransportUnavailable(
                ExternalServiceError.FromException("Worker token status", exception));
        }
        catch (JsonException exception)
        {
            return HardwareTokenStatusResponse.TransportUnavailable(
                ExternalServiceError.FromException("Worker token status", exception));
        }
    }
}
