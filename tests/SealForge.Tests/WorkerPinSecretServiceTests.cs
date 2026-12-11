using System.Net;
using System.Net.Http.Json;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class WorkerPinSecretServiceTests
{
    [Fact]
    public async Task Prepare_PostsEncryptedBlobToPrepareRoute()
    {
        var handler = new RouteHandler(HttpMethod.Put, "/api/v1/pin/blob/prepare");
        var service = CreateService(handler);

        var result = await service.PrepareEncryptedBlobAsync(
            new EncryptedPinBlob("key", "wrapped", "nonce", "cipher"),
            Guid.NewGuid());

        Assert.True(result.Success);
        Assert.True(handler.Called);
    }

    [Fact]
    public async Task Activate_PostsToActivateRoute()
    {
        var handler = new RouteHandler(HttpMethod.Post, "/api/v1/pin/blob/activate");
        var service = CreateService(handler);

        var result = await service.ActivatePreparedBlobAsync(Guid.NewGuid());

        Assert.True(result.Success);
        Assert.True(handler.Called);
    }

    [Fact]
    public async Task Invalidate_PostsToInvalidateRoute()
    {
        var handler = new RouteHandler(
            HttpMethod.Post,
            "/api/v1/pin/blob/invalidate",
            expectMigrationQuery: false);
        var service = CreateService(handler);

        var result = await service.InvalidateActiveBlobAsync();

        Assert.True(result.Success);
        Assert.True(handler.Called);
    }

    [Fact]
    public async Task Discard_DeletesPrepareRoute()
    {
        var handler = new RouteHandler(HttpMethod.Delete, "/api/v1/pin/blob/prepare");
        var service = CreateService(handler);

        var result = await service.DiscardPreparedBlobAsync(Guid.NewGuid());

        Assert.True(result.Success);
        Assert.True(handler.Called);
    }

    private static WorkerPinSecretService CreateService(RouteHandler handler) =>
        new(
            new HttpClient(handler)
            {
                BaseAddress = new Uri("http://worker.test/")
            },
            new StubAdminActionAuthorizationService(new AdminActionAuthorization
            {
                IsAdmin = true,
                IsMfaAuthenticated = true,
                IsMfaFresh = true,
                AdminUserId = Guid.NewGuid().ToString()
            }));

    private sealed class RouteHandler(
        HttpMethod method,
        string path,
        bool expectMigrationQuery = true) : HttpMessageHandler
    {
        public bool Called { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Assert.Equal(method, request.Method);
            Assert.Equal(path, request.RequestUri?.AbsolutePath);
            if (expectMigrationQuery)
                Assert.Contains("migrationId=", request.RequestUri?.Query);
            Called = true;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new PinStoreOperationResponse(true))
            });
        }
    }
}
