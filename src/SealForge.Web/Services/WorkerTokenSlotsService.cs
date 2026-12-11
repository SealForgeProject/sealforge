using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SealForge.Application.Dtos;

namespace SealForge.Web.Services;

/// <summary>
/// Reads the worker's internal multi-library token inventory for the Admin
/// Tokens page. The worker endpoint is never exposed to the browser directly.
/// </summary>
public sealed class WorkerTokenSlotsService
{
    private const string SlotsPath = "api/v1/token-slots";
    private const string ModuleCandidatesPath = "api/v1/pkcs11-module-candidates";
    private const string EnrollmentInventoryPath = "api/v1/token-enrollment-inventory";
    private const string EnrollmentPreviewPath = "api/v1/token-enrollment-inventory/preview";
    private readonly HttpClient _httpClient;

    public WorkerTokenSlotsService(HttpClient httpClient)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    public async Task<TokenSlotsQueryResult> GetSlotsAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _httpClient.GetAsync(SlotsPath, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return TokenSlotsQueryResult.Failure(
                    ExternalServiceError.FromResponse("Worker token inventory", response));
            }

            var result = await response.Content.ReadFromJsonAsync<TokenSlotsResponse>(
                cancellationToken: cancellationToken);
            return result is null
                ? TokenSlotsQueryResult.Failure("Signing worker returned an empty token inventory.")
                : TokenSlotsQueryResult.Success(result);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return TokenSlotsQueryResult.Failure("Worker token inventory: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return TokenSlotsQueryResult.Failure(
                ExternalServiceError.FromException("Worker token inventory", exception));
        }
        catch (JsonException exception)
        {
            return TokenSlotsQueryResult.Failure(
                ExternalServiceError.FromException("Worker token inventory", exception));
        }
    }

    /// <summary>
    /// Lists candidate PKCS#11 modules exposed by the worker's read-only
    /// vendor mount. This is discovery only; the worker does not load them.
    /// </summary>
    public async Task<Pkcs11ModuleCandidatesResult> GetModuleCandidatesAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _httpClient.GetAsync(ModuleCandidatesPath, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return Pkcs11ModuleCandidatesResult.Failure(
                    ExternalServiceError.FromResponse("Worker module discovery", response));
            }

            var result = await response.Content.ReadFromJsonAsync<Pkcs11ModuleCandidatesResponse>(
                cancellationToken: cancellationToken);
            return result?.Paths is null
                ? Pkcs11ModuleCandidatesResult.Failure(
                    "Signing worker returned an empty module candidate list.")
                : Pkcs11ModuleCandidatesResult.Success(result.Paths, result.BundledPaths ?? []);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Pkcs11ModuleCandidatesResult.Failure(
                "Worker module discovery: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return Pkcs11ModuleCandidatesResult.Failure(
                ExternalServiceError.FromException("Worker module discovery", exception));
        }
        catch (JsonException exception)
        {
            return Pkcs11ModuleCandidatesResult.Failure(
                ExternalServiceError.FromException("Worker module discovery", exception));
        }
    }

    /// <summary>
    /// Registration-time authenticated inventory: posts the selected token
    /// identity to the worker, which re-checks it against the configured
    /// discovery and returns certificate objects read through a fresh PIN
    /// session (including PIN-protected objects the discovery scan cannot see).
    /// The supplied status/certificates are identity metadata only.
    /// </summary>
    public async Task<TokenEnrollmentInventoryResult> GetEnrollmentInventoryAsync(
        TokenSlotInfo selected,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _httpClient.PostAsJsonAsync(
                EnrollmentInventoryPath, selected, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return TokenEnrollmentInventoryResult.Failure(
                    ExternalServiceError.FromResponse("Worker token enrollment inventory", response));
            }

            var token = await response.Content.ReadFromJsonAsync<TokenSlotInfo>(
                cancellationToken: cancellationToken);
            if (token is null)
                return TokenEnrollmentInventoryResult.Failure(
                    "Signing worker returned an empty token enrollment inventory.");

            return token.Status == TokenSlotStatus.Operable
                ? TokenEnrollmentInventoryResult.Success(token)
                : TokenEnrollmentInventoryResult.Failure(
                    token.Message ?? "The selected token could not be inventoried with PIN authentication.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return TokenEnrollmentInventoryResult.Failure(
                "Worker token enrollment inventory: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return TokenEnrollmentInventoryResult.Failure(
                ExternalServiceError.FromException("Worker token enrollment inventory", exception));
        }
        catch (JsonException exception)
        {
            return TokenEnrollmentInventoryResult.Failure(
                ExternalServiceError.FromException("Worker token enrollment inventory", exception));
        }
    }

    /// <summary>
    /// Migration preview inventory with a caller-supplied encrypted PIN. The
    /// worker decrypts it transiently and never changes the active PIN blob.
    /// </summary>
    public async Task<TokenEnrollmentInventoryResult> GetEnrollmentInventoryWithPinAsync(
        TokenSlotInfo selected,
        EncryptedPinBlob encryptedPin,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(encryptedPin);
        try
        {
            using var response = await _httpClient.PostAsJsonAsync(
                EnrollmentPreviewPath,
                new TokenEnrollmentInventoryPreviewRequest(selected, encryptedPin),
                cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return TokenEnrollmentInventoryResult.Failure(
                    ExternalServiceError.FromResponse("Worker token enrollment preview", response));
            }

            var token = await response.Content.ReadFromJsonAsync<TokenSlotInfo>(
                cancellationToken: cancellationToken);
            if (token is null)
                return TokenEnrollmentInventoryResult.Failure(
                    "Signing worker returned an empty token enrollment preview.");

            return token.Status == TokenSlotStatus.Operable
                ? TokenEnrollmentInventoryResult.Success(token)
                : TokenEnrollmentInventoryResult.Failure(
                    token.Message ?? "The selected token could not be inventoried with the supplied PIN.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return TokenEnrollmentInventoryResult.Failure(
                "Worker token enrollment preview: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return TokenEnrollmentInventoryResult.Failure(
                ExternalServiceError.FromException("Worker token enrollment preview", exception));
        }
        catch (JsonException exception)
        {
            return TokenEnrollmentInventoryResult.Failure(
                ExternalServiceError.FromException("Worker token enrollment preview", exception));
        }
    }
}

public sealed record TokenSlotsQueryResult(
    bool Succeeded,
    TokenSlotsResponse? Response,
    string? Error)
{
    public static TokenSlotsQueryResult Success(TokenSlotsResponse response) =>
        new(true, response, null);

    public static TokenSlotsQueryResult Failure(string error) =>
        new(false, null, error);
}

public sealed record TokenEnrollmentInventoryResult(
    bool Succeeded,
    TokenSlotInfo? Token,
    string? Error)
{
    public static TokenEnrollmentInventoryResult Success(TokenSlotInfo token) =>
        new(true, token, null);

    public static TokenEnrollmentInventoryResult Failure(string error) =>
        new(false, null, error);
}

public sealed record Pkcs11ModuleCandidatesResult(
    bool Succeeded,
    IReadOnlyList<string> Paths,
    string? Error,
    IReadOnlyList<string>? BundledPaths = null)
{
    public static Pkcs11ModuleCandidatesResult Success(
        IReadOnlyList<string> paths,
        IReadOnlyList<string>? bundledPaths = null) =>
        new(true, paths, null, bundledPaths);

    public static Pkcs11ModuleCandidatesResult Failure(string error) =>
        new(false, Array.Empty<string>(), error);
}
