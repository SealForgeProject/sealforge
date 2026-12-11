using Bunit;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Web.Services;
using TokensPage = SealForge.Web.Components.Pages.Admin.Tokens.Index;

namespace SealForge.Tests;

/// <summary>
/// The token page empty state is one centered note, not a heading plus a
/// duplicate description, and the enrollment action stays available until a
/// token registration exists.
/// </summary>
public sealed class TokensEmptyStateTests
{
    private const string EmptyNoteText =
        "No signing token is registered. Use Add Token to connect and enroll one.";

    [Fact]
    public async Task EmptyPage_RendersSingleCenteredNoteAndEnabledAddAction()
    {
        await using var context = CreateContext();
        var cut = context.Render<TokensPage>();

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-empty .sf-empty-state")));

        var note = cut.Find(".sf-token-empty .sf-empty-state");
        Assert.Single(cut.FindAll(".sf-token-empty"));
        Assert.Single(cut.FindAll(".sf-empty-state"));
        Assert.Contains("sf-empty-state", note.ClassList);
        Assert.Contains("text-center", note.ClassList);
        Assert.Contains(EmptyNoteText, note.TextContent);

        // The old nested heading and its duplicate description are gone.
        Assert.Equal(
            cut.Markup.IndexOf(EmptyNoteText, StringComparison.Ordinal),
            cut.Markup.LastIndexOf(EmptyNoteText, StringComparison.Ordinal));

        Assert.Empty(cut.FindAll(".sf-token-table"));
        var addButton = cut.FindAll("button").Single(button => button.TextContent.Trim() == "Add");
        Assert.False(addButton.HasAttribute("disabled"));
        Assert.Equal("Add", addButton.TextContent.Trim());
    }

    [Fact]
    public async Task RegisteredToken_HidesEmptyStateAndDisablesAddAction()
    {
        await using var context = CreateContext(Registration());
        var cut = context.Render<TokensPage>();

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-row")));

        Assert.Empty(cut.FindAll(".sf-token-empty"));
        Assert.Empty(cut.FindAll(".sf-token-empty .sf-empty-state"));
        Assert.Empty(cut.FindAll(".sf-empty-state"));
        Assert.True(cut.FindAll("button").Single(button => button.TextContent.Trim() == "Add").HasAttribute("disabled"));
    }

    private static BunitContext CreateContext(TokenRegistration? registration = null)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        UiRenderTestHelpers.AddDatabase(context);

        var adminAuth = new UiAdminAuthorizationService();
        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(adminAuth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(
            new UiTokenConfigurationService { Registration = registration }));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())))));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerPinSecretService(CreateClient(), adminAuth)));
        return context;
    }

    private static TokenRegistration Registration() => new(
        Id: UiTestData.RegisteredTokenId,
        SlotId: 0,
        TokenLabel: "TestToken",
        SourceLib: "/usr/lib/pkcs11/libtoken.so",
        TokenSerial: "SERIAL-001",
        TokenManufacturer: "Test manufacturer",
        TimestampUrl: "",
        PinPersist: false,
        Certificates:
        [
            new TokenCertificateInfo(
                "ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234",
                "TestCert",
                Der: [0x30, 0x03, 0x02, 0x01, 0x01],
                KeyId: "01")
        ]);

    private static HttpClient CreateClient(HttpMessageHandler? handler = null)
        => new(handler ?? new UiHttpMessageHandler()) { BaseAddress = new Uri("http://localhost/") };
}
