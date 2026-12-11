using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Web.Services;
using System.Net;
using System.Net.Http.Json;
using TokensPage = SealForge.Web.Components.Pages.Admin.Tokens.Index;

namespace SealForge.Tests;

public sealed class TokenAutoRefreshUiContractTests
{
    [Fact]
    public async Task TokenWizard_AutoScanAddsTokenAfterTick()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(new UiTokenConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));

        var response = EmptySlots();
        var slotsService = new WorkerTokenSlotsService(CreateSlotsClient(() => response));
        context.Services.Add(ServiceDescriptor.Singleton(slotsService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())))));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));

        var cut = context.Render<TokensPage>();
        await cut.FindAll("button").Single(button => button.TextContent.Trim() == "Add").ClickAsync(new MouseEventArgs());
        Assert.Empty(cut.FindAll(".sf-token-wizard-detected"));
        cut.WaitForAssertion(() => Assert.Contains("no usable token slot", cut.Markup), TimeSpan.FromSeconds(10));

        response = SlotsWithOperableToken();
        var timers = context.Services.GetRequiredService<ManualPagePollingTimerFactory>();
        timers.Timers.Single(timer => timer.Interval == TimeSpan.FromSeconds(TokenPollingIntervals.TokenAddScanInterval)).Tick();

        cut.WaitForAssertion(() =>
        {
            Assert.Single(cut.FindAll(".sf-token-wizard-detected"));
            Assert.Contains("Hotplug token", cut.Markup);
        }, TimeSpan.FromSeconds(10));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TokenWizard_RequiresPinBeforeReviewAndSave(bool hasPin)
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        var registration = new UiTokenConfigurationService();
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(
            CreateSlotsClient(SlotsWithOperableToken))));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())))));
        context.JSInterop.Setup<bool>("SealForge.tokenPinHasInput", "token-wizard-pin-input").SetResult(hasPin);
        context.JSInterop.Setup<EncryptedPinBlob>("SealForge.encryptPinFromInput", _ => true)
            .SetResult(new EncryptedPinBlob("test-key", "wrapped-key", "nonce", "ciphertext"));
        var pinRequests = new List<HttpMethod>();
        var pinHandler = new UiHttpMessageHandler(request =>
        {
            pinRequests.Add(request.Method);
            return request.Method == HttpMethod.Get
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(
                    new PinPublicKeyResponse("test-key", "RSA-OAEP-256", 2048, "public-test-key")) }
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(
                    new PinStoreOperationResponse(true)) };
        });
        var pinSecretService = new WorkerPinSecretService(CreateClient(pinHandler), adminAuth);
        context.Services.Add(ServiceDescriptor.Singleton(pinSecretService));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(
            new ProvisioningTokenConfigurationService(registration, pinSecretService)));

        var cut = context.Render<TokensPage>();
        await cut.FindAll("button").Single(button => button.TextContent.Trim() == "Add").ClickAsync(new MouseEventArgs());
        await cut.Find(".sf-token-wizard-select").ClickAsync(new MouseEventArgs());
        await cut.Find(".sf-token-wizard-scan-next").ClickAsync(new MouseEventArgs());
        Assert.True(cut.Find("#token-wizard-pin-input").HasAttribute("required"));

        await cut.Find(".sf-token-wizard-pin-next").ClickAsync(new MouseEventArgs());
        Assert.Null(registration.Registration);
        if (!hasPin)
        {
            Assert.Contains("Enter the PKCS#11 user PIN to continue.", cut.Markup);
            Assert.Empty(cut.FindAll(".sf-token-wizard-summary"));
            Assert.Empty(cut.FindAll(".sf-token-wizard-save"));
            Assert.Empty(pinRequests);
            return;
        }

        Assert.Empty(cut.FindAll("#token-wizard-pin-input"));
        Assert.Single(cut.FindAll(".sf-token-wizard-summary"));
        Assert.Equal(new[] { HttpMethod.Get }, pinRequests);
        await cut.Find(".sf-token-wizard-save").ClickAsync(new MouseEventArgs());

        Assert.Equal(new[] { HttpMethod.Get, HttpMethod.Put }, pinRequests);
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-row")));
    }

    private sealed class ProvisioningTokenConfigurationService(
        UiTokenConfigurationService registration,
        WorkerPinSecretService pinSecretService) : ITokenConfigurationService
    {
        public Task<TokenRegistration?> GetRegistrationAsync(CancellationToken cancellationToken = default)
            => registration.GetRegistrationAsync(cancellationToken);

        public async Task<TokenConfigurationResult> RegisterAsync(
            TokenSlotInfo token,
            TokenOperationalSettings settings,
            EncryptedPinBlob encryptedPin,
            CancellationToken cancellationToken = default)
        {
            var pinResult = await pinSecretService.StoreEncryptedBlobAsync(encryptedPin, cancellationToken);
            if (!pinResult.Success)
                return TokenConfigurationResult.Failure(pinResult.Message ?? "Encrypted PIN provisioning failed.");

            return await registration.RegisterAsync(token, settings, encryptedPin, cancellationToken);
        }

        public Task<TokenConfigurationResult> UpdateSettingsAsync(
            Guid expectedRegistrationId,
            TokenOperationalSettings originalSettings,
            TokenOperationalSettings settings,
            CancellationToken cancellationToken = default)
            => registration.UpdateSettingsAsync(expectedRegistrationId, originalSettings, settings, cancellationToken);

        public Task<TokenConfigurationResult> ReplacePinAsync(
            Guid expectedRegistrationId,
            EncryptedPinBlob encryptedPin,
            CancellationToken cancellationToken = default)
            => registration.ReplacePinAsync(expectedRegistrationId, encryptedPin, cancellationToken);

        public Task<TokenConfigurationResult> RemoveAsync(
            Guid expectedRegistrationId,
            CancellationToken cancellationToken = default)
            => registration.RemoveAsync(expectedRegistrationId, cancellationToken);

        public Task<TokenConfigurationResult> ReEnableKeyAccessAsync(
            Guid keyAccessStateId, string confirmationPhrase,
            CancellationToken cancellationToken = default)
            => Task.FromResult(TokenConfigurationResult.Success());
    }

    private static TokenSlotsResponse EmptySlots() => new(
        [], [], DateTimeOffset.UtcNow, PcscDiagnosticStatus.Reachable);

    private static TokenSlotsResponse SlotsWithOperableToken() => new(
        [new TokenSlotInfo(
            42,
            "Hotplug token",
            "SERIAL-HOTPLUG",
            "Test manufacturer",
            "/usr/lib/pkcs11/test.so",
            TokenSlotStatus.Operable,
            Certificates: [new TokenCertificateInfo("ABC123", "Signing certificate")])],
        [new Pkcs11LibraryInventory(
            "/usr/lib/pkcs11/test.so",
            Pkcs11LibraryLoadStatus.Loaded,
            null,
            null)],
        DateTimeOffset.UtcNow,
        PcscDiagnosticStatus.Reachable);

    private static HttpClient CreateSlotsClient(Func<TokenSlotsResponse> responseFactory)
        => CreateClient(new UiHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(responseFactory())
        }));

    private static HttpClient CreateClient()
        => CreateClient(new UiHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound)));

    private static HttpClient CreateClient(HttpMessageHandler handler)
        => new(handler) { BaseAddress = new Uri("http://localhost/") };
}
