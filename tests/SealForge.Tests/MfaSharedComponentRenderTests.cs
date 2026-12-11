using Bunit;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor.Services;
using SealForge.Web.Components.Shared;

namespace SealForge.Tests;

/// <summary>
/// Smoke tests that render the shared MFA components directly with bUnit.
/// Regression guard for "login TOTP field and enrollment panel render blank"
/// — if a shared component throws during render, these tests fail.
/// </summary>
public sealed class MfaSharedComponentRenderTests
{
    private static BunitContext CreateContext()
    {
        var ctx = new BunitContext();
        ctx.Services.AddMudServices();
        ctx.Services.AddLocalization(options => options.ResourcesPath = "Resources");
        // Loose mode: any MudBlazor JS interop call becomes a no-op instead of throwing
        ctx.JSInterop.Mode = JSRuntimeMode.Loose;
        return ctx;
    }

    [Fact]
    public async Task TotpCodeInput_RendersTextField()
    {
        await using var ctx = CreateContext();
        var cut = ctx.Render<MfaTotpCodeInput>(parameters => parameters
            .Add(p => p.Value, "123456")
            .Add(p => p.Disabled, false));

        // Must render an actual <input> with the TOTP label
        var input = cut.Find("input");
        Assert.NotNull(input);
        Assert.Contains("TOTP Code", cut.Markup);
        Assert.Contains("maxlength=\"6\"", cut.Markup);
    }

    [Fact]
    public async Task TotpCodeInput_RendersWithEnterKeyHandler()
    {
        await using var ctx = CreateContext();
        var cut = ctx.Render<MfaTotpCodeInput>(parameters => parameters
            .Add(p => p.OnEnterKeyDown, () => { }));

        Assert.Contains("TOTP Code", cut.Markup);
    }

    [Fact]
    public async Task TotpCodeInput_RendersTurkishLabel()
    {
        var previous = System.Globalization.CultureInfo.CurrentUICulture;
        System.Globalization.CultureInfo.CurrentUICulture =
            System.Globalization.CultureInfo.GetCultureInfo("tr");
        try
        {
            await using var ctx = CreateContext();
            var cut = ctx.Render<MfaTotpCodeInput>(parameters => parameters
                .Add(p => p.Value, "123456"));

            Assert.Contains("TOTP Kodu", cut.Markup);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public async Task EnrollmentPanel_WithQrAndSecret_RendersToggle()
    {
        await using var ctx = CreateContext();
        var cut = ctx.Render<MfaEnrollmentPanel>(parameters => parameters
            .Add(p => p.QrCodeBase64, "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
            .Add(p => p.Secret, "JBSWY3DPEHPK3PXP")
            .Add(p => p.TotpCode, "")
            .Add(p => p.TotpCodeChanged, _ => { })
            .Add(p => p.IsVerifying, false)
            .Add(p => p.HeaderText, "Step 2: Verify TOTP Code")
            .Add(p => p.InstructionText, "Scan the QR code")
            .Add(p => p.OnVerify, () => { })
            .Add(p => p.OnCopySecret, () => { })
            .Add(p => p.OnStartOver, () => { }));

        // QR visible by default, secret hidden
        Assert.Contains("data:image/png;base64", cut.Markup);
        Assert.Contains("Can't scan the QR code?", cut.Markup, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("JBSWY3DPEHPK3PXP", cut.Markup);
    }

    [Fact]
    public async Task EnrollmentPanel_SecretToggle_RevealsSecret()
    {
        await using var ctx = CreateContext();
        var cut = ctx.Render<MfaEnrollmentPanel>(parameters => parameters
            .Add(p => p.QrCodeBase64, "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
            .Add(p => p.Secret, "JBSWY3DPEHPK3PXP")
            .Add(p => p.TotpCode, "")
            .Add(p => p.TotpCodeChanged, _ => { })
            .Add(p => p.IsVerifying, false)
            .Add(p => p.HeaderText, "Step 2")
            .Add(p => p.InstructionText, "Scan")
            .Add(p => p.OnVerify, () => { })
            .Add(p => p.OnCopySecret, () => { })
            .Add(p => p.OnStartOver, () => { }));

        // Click the "Can't scan..." toggle — secret should appear
        var toggle = cut.FindAll("a,button,span").FirstOrDefault(e => e.TextContent.Contains("Can't scan the QR code?", StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(toggle);
        toggle!.Click();

        Assert.Contains("JBSWY3DPEHPK3PXP", cut.Markup);
        Assert.Contains("Back to QR code", cut.Markup, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task EnrollmentPanel_WithRecoveryCodes_RendersRecoverySection()
    {
        await using var ctx = CreateContext();
        var cut = ctx.Render<MfaEnrollmentPanel>(parameters => parameters
            .Add(p => p.ShowRecovery, true)
            .Add(p => p.RecoveryCodesDisplay, "ABCD-1234-EFGH-5678-IJKL-9012-MNOP-3456")
            .Add(p => p.OnCopyRecoveryCodes, () => { })
            .Add(p => p.OnProceed, () => { })
            .Add(p => p.ContinueButtonText, "Continue to Application"));

        Assert.Contains("ABCD-1234-EFGH-5678-IJKL-9012-MNOP-3456", cut.Markup);
        Assert.Contains("Continue to Application", cut.Markup);
    }

    [Fact]
    public async Task EnrollmentPanel_RendersLocalizedTurkishLabels()
    {
        var previous = System.Globalization.CultureInfo.CurrentUICulture;
        System.Globalization.CultureInfo.CurrentUICulture =
            System.Globalization.CultureInfo.GetCultureInfo("tr");
        try
        {
            await using var ctx = CreateContext();
            var cut = ctx.Render<MfaEnrollmentPanel>(parameters => parameters
                .Add(p => p.ShowRecovery, true)
                .Add(p => p.RecoveryCodesDisplay, "ABCD-1234")
                .Add(p => p.OnCopyRecoveryCodes, () => { })
                .Add(p => p.OnProceed, () => { }));

            Assert.Contains("MFA Kurulumu Tamamlandı", cut.Markup);
            Assert.Contains("Kurtarma Kodunu Kopyala", cut.Markup);
            Assert.Contains("Uygulamaya Devam Et", cut.Markup);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentUICulture = previous;
        }
    }
}
