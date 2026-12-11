using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;

namespace SealForge.Web.Services;

/// <summary>
/// Server-side bridge for the administrator token configuration PIN panel. The
/// browser receives only the worker's public key and sends back an encrypted
/// envelope; this service never accepts or exposes a plaintext PIN.
/// </summary>
public sealed class WorkerPinSecretService
{
    private const string PublicKeyPath = "api/v1/pin/public-key";
    private const string BlobPath = "api/v1/pin/blob";
    private const string PreparePath = "api/v1/pin/blob/prepare";
    private const string ActivatePath = "api/v1/pin/blob/activate";
    private const string InvalidatePath = "api/v1/pin/blob/invalidate";
    private readonly HttpClient _httpClient;
    private readonly IAdminActionAuthorizationService _adminAuthorization;
    private readonly ISessionAuthorizationGuard? _sessionGuard;

    public WorkerPinSecretService(
        HttpClient httpClient,
        IAdminActionAuthorizationService adminAuthorization,
        ISessionAuthorizationGuard? sessionGuard = null)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _adminAuthorization = adminAuthorization ?? throw new ArgumentNullException(nameof(adminAuthorization));
        _sessionGuard = sessionGuard;
    }

    public async Task<PinPublicKeyResponse?> GetPublicKeyAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _httpClient.GetAsync(PublicKeyPath, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
                return null;

            return await response.Content.ReadFromJsonAsync<PinPublicKeyResponse>(
                cancellationToken: cancellationToken);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        catch (HttpRequestException)
        {
            return null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public async Task<PinStoreOperationResponse> StoreEncryptedBlobAsync(
        EncryptedPinBlob blob,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(blob);

        var authorizationError = await AuthorizeMutationAsync(cancellationToken);
        if (authorizationError is not null)
            return new PinStoreOperationResponse(false, authorizationError);

        try
        {
            using var response = await _httpClient.PutAsJsonAsync(
                BlobPath,
                blob,
                cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                return new PinStoreOperationResponse(
                    false,
                    ExternalServiceError.FromResponse("Worker encrypted PIN store", response));
            }

            var result = await response.Content.ReadFromJsonAsync<PinStoreOperationResponse>(
                cancellationToken: cancellationToken);
            return result ?? new PinStoreOperationResponse(
                false,
                "Worker encrypted PIN store returned an empty response.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new PinStoreOperationResponse(false, "Worker encrypted PIN store: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
        catch (JsonException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
    }

    /// <summary>
    /// Stages a new PIN without activating it. The active blob remains usable
    /// until <see cref="ActivatePreparedBlobAsync"/> succeeds.
    /// </summary>
    public async Task<PinStoreOperationResponse> PrepareEncryptedBlobAsync(
        EncryptedPinBlob blob,
        Guid migrationId,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(blob);
        if (migrationId == Guid.Empty)
            throw new ArgumentException("A migration identifier is required.", nameof(migrationId));
        var authorizationError = await AuthorizeMutationAsync(cancellationToken);
        if (authorizationError is not null)
            return new PinStoreOperationResponse(false, authorizationError);

        try
        {
            using var response = await _httpClient.PutAsJsonAsync(
                $"{PreparePath}?migrationId={migrationId:D}",
                blob,
                cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
                return new PinStoreOperationResponse(false,
                    ExternalServiceError.FromResponse("Worker encrypted PIN store", response));

            return await response.Content.ReadFromJsonAsync<PinStoreOperationResponse>(
                cancellationToken: cancellationToken) ??
                new PinStoreOperationResponse(false, "Worker encrypted PIN store returned an empty response.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new PinStoreOperationResponse(false, "Worker encrypted PIN store: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
        catch (JsonException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
    }

    public async Task<PinStoreOperationResponse> ActivatePreparedBlobAsync(
        Guid migrationId,
        CancellationToken cancellationToken = default)
    {
        if (migrationId == Guid.Empty)
            throw new ArgumentException("A migration identifier is required.", nameof(migrationId));
        var authorizationError = await AuthorizeMutationAsync(cancellationToken);
        if (authorizationError is not null)
            return new PinStoreOperationResponse(false, authorizationError);

        try
        {
            using var response = await _httpClient.PostAsync(
                $"{ActivatePath}?migrationId={migrationId:D}",
                content: null,
                cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
                return new PinStoreOperationResponse(false,
                    ExternalServiceError.FromResponse("Worker encrypted PIN store", response));

            return await response.Content.ReadFromJsonAsync<PinStoreOperationResponse>(
                cancellationToken: cancellationToken) ??
                new PinStoreOperationResponse(false, "Worker encrypted PIN store returned an empty response.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new PinStoreOperationResponse(false, "Worker encrypted PIN store: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
        catch (JsonException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
    }

    public async Task<PinStoreOperationResponse> DiscardPreparedBlobAsync(
        Guid migrationId,
        CancellationToken cancellationToken = default)
    {
        if (migrationId == Guid.Empty)
            throw new ArgumentException("A migration identifier is required.", nameof(migrationId));
        var authorizationError = await AuthorizeMutationAsync(cancellationToken);
        if (authorizationError is not null)
            return new PinStoreOperationResponse(false, authorizationError);

        try
        {
            using var response = await _httpClient.DeleteAsync(
                $"{PreparePath}?migrationId={migrationId:D}",
                cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
                return new PinStoreOperationResponse(false,
                    ExternalServiceError.FromResponse("Worker encrypted PIN store", response));

            return await response.Content.ReadFromJsonAsync<PinStoreOperationResponse>(
                cancellationToken: cancellationToken) ??
                new PinStoreOperationResponse(false, "Worker encrypted PIN store returned an empty response.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new PinStoreOperationResponse(false, "Worker encrypted PIN store: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
        catch (JsonException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
    }

    public async Task<PinStoreOperationResponse> InvalidateActiveBlobAsync(
        CancellationToken cancellationToken = default)
    {
        var authorizationError = await AuthorizeMutationAsync(cancellationToken);
        if (authorizationError is not null)
            return new PinStoreOperationResponse(false, authorizationError);

        try
        {
            using var response = await _httpClient.PostAsync(
                InvalidatePath,
                content: null,
                cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
                return new PinStoreOperationResponse(false,
                    ExternalServiceError.FromResponse("Worker encrypted PIN store", response));

            return await response.Content.ReadFromJsonAsync<PinStoreOperationResponse>(
                cancellationToken: cancellationToken) ??
                new PinStoreOperationResponse(false, "Worker encrypted PIN store returned an empty response.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new PinStoreOperationResponse(false, "Worker encrypted PIN store: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
        catch (JsonException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
    }

    private async Task<string?> AuthorizeMutationAsync(CancellationToken cancellationToken)
    {
        if (_sessionGuard is not null)
        {
            var guard = await _sessionGuard.AuthorizeAsync(
                "TokenPinProvisioning",
                requireAdmin: true,
                requireMfaFresh: true,
                cancellationToken);
            if (!guard.IsAuthorized)
            {
                return guard.FailureReason?.Contains("MFA", StringComparison.OrdinalIgnoreCase) == true
                    ? "Fresh MFA verification is required to provision the token PIN."
                    : "An MFA-authenticated administrator session is required to provision the token PIN.";
            }
        }

        var authorization = await _adminAuthorization.GetCurrentAsync();
        if (!authorization.IsAdmin || !authorization.IsMfaAuthenticated)
            return "Current administrator authentication is required to provision the token PIN.";
        if (!authorization.IsMfaFresh)
            return "Fresh MFA verification is required to provision the token PIN.";
        return null;
    }

    public async Task<PinStoreOperationResponse> ZeroizeAsync(
        CancellationToken cancellationToken = default)
    {
        var authorizationError = await AuthorizeMutationAsync(cancellationToken);
        if (authorizationError is not null)
            return new PinStoreOperationResponse(false, authorizationError);

        try
        {
            using var response = await _httpClient.DeleteAsync(BlobPath, cancellationToken);
            return response.StatusCode == HttpStatusCode.OK
                ? new PinStoreOperationResponse(true)
                : new PinStoreOperationResponse(false,
                    ExternalServiceError.FromResponse("Worker encrypted PIN store", response));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new PinStoreOperationResponse(false, "Worker encrypted PIN store: timed out.");
        }
        catch (HttpRequestException exception)
        {
            return new PinStoreOperationResponse(false,
                ExternalServiceError.FromException("Worker encrypted PIN store", exception));
        }
    }
}
