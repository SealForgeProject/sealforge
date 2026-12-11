using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Web.Components.Pages.Admin;
using SealForge.Web.Services;
using HealthDialog = SealForge.Web.Components.Pages.Admin.Health.HealthCardDetailsDialog;
using JobDialog = SealForge.Web.Components.Pages.Admin.Jobs.SigningJobDetailsDialog;

namespace SealForge.Tests;

/// <summary>
/// Every dialog must actually close through its own decision control, and the
/// MFA gate must not swallow a cancellation. Layout placement is not asserted.
/// </summary>
public sealed class ModalLayoutTests
{
    [Fact]
    public async Task MfaDialog_CancelInvokesTheCancellationCallbackAndCloses()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var cancelled = 0;
        var cut = context.Render<MfaReVerificationModal>(parameters => parameters
            .Add(component => component.Visible, true)
            .Add(component => component.OnCancelled, () => cancelled++));

        var decisions = cut.FindAll(".sf-modal__primary-actions button");
        Assert.Equal(2, decisions.Count);
        Assert.True(decisions[1].HasAttribute("disabled"));
        await decisions[0].ClickAsync(new MouseEventArgs());
        Assert.Equal(1, cancelled);
        Assert.Empty(cut.FindAll(".sf-modal"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReadOnlyServiceDialogs_CloseFromTheirOwnActionButton(bool health)
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var provider = context.Render<MudDialogProvider>();
        var parameters = health
            ? new DialogParameters { ["Title"] = "Worker" }
            : new DialogParameters { ["Job"] = new SigningJob("test.exe", SealForge.Domain.Enums.ArtifactType.Exe) };
        await provider.InvokeAsync(() => context.Services.GetRequiredService<IDialogService>()
            .ShowAsync(health ? typeof(HealthDialog) : typeof(JobDialog), "Details", parameters,
                new DialogOptions { CloseButton = true }));

        Assert.NotEmpty(provider.FindAll(".sf-modal"));
        if (!health)
        {
            Assert.Equal(
                new[] { "Summary", "Diagnostics", "Events", "Audit" },
                provider.FindAll(".mud-tab").Select(tab => tab.TextContent.Trim()));
        }
        await provider.Find(".sf-modal__primary-actions button").ClickAsync(new MouseEventArgs());
        Assert.Empty(provider.FindAll(".sf-modal"));
    }

    [Fact]
    public async Task TokenWizard_BackReturnsToThePreviousStep()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);
        var adminAuth = new UiAdminAuthorizationService();
        context.Services.AddSingleton<IAdminActionAuthorizationService>(adminAuth);
        context.Services.AddSingleton<IAuditService>(new UiAuditService());
        context.Services.AddSingleton<ITokenConfigurationService>(new UiTokenConfigurationService());
        context.Services.AddSingleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService());
        var slots = new TokenSlotsResponse(
            [new TokenSlotInfo(42, "Modal token", "MODAL-SERIAL", "Test manufacturer",
                "/usr/lib/pkcs11/test.so", TokenSlotStatus.Operable,
                Certificates: [new TokenCertificateInfo(new string('A', 40), "Test certificate")])],
            [], DateTimeOffset.UtcNow, PcscDiagnosticStatus.Reachable);
        context.Services.AddSingleton(new WorkerTokenSlotsService(new HttpClient(
            new UiHttpMessageHandler(_ => new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = System.Net.Http.Json.JsonContent.Create(slots)
            })) { BaseAddress = new Uri("http://localhost/") }));
        context.Services.AddSingleton(new WorkerTokenStatusService(new HttpClient(
            UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())) { BaseAddress = new Uri("http://localhost/") }));
        context.Services.AddSingleton(new WorkerPinSecretService(new HttpClient(
            new UiHttpMessageHandler(_ => new HttpResponseMessage(System.Net.HttpStatusCode.NotFound)))
            { BaseAddress = new Uri("http://localhost/") }, adminAuth));

        var cut = context.Render<SealForge.Web.Components.Pages.Admin.Tokens.Index>();
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Add")
            .ClickAsync(new MouseEventArgs());
        await cut.Find(".sf-token-wizard-select").ClickAsync(new MouseEventArgs());
        await cut.Find(".sf-token-wizard-scan-next").ClickAsync(new MouseEventArgs());
        Assert.Single(cut.FindAll(".sf-modal__secondary-actions button"));

        await cut.Find(".sf-modal__secondary-actions button").ClickAsync(new MouseEventArgs());
        Assert.Single(cut.FindAll(".sf-token-wizard-scan-next"));
        Assert.Empty(cut.FindAll(".sf-token-wizard-pin-next"));
    }
}
