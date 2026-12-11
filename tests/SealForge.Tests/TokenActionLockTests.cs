using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor.Extensions;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Components.Pages.Admin;
using SealForge.Web.Services;
using System.Net;
using System.Net.Http.Json;
using MfaModal = SealForge.Web.Components.Pages.Admin.MfaReVerificationModal;
using TokensPage = SealForge.Web.Components.Pages.Admin.Tokens.Index;

namespace SealForge.Tests;

/// <summary>
/// Regression tests for the token page action lock: re-enable and remove are
/// single-flight from the click through the auth await, mutation, refresh and
/// view close, without stranding the lock on cancel or failure.
/// </summary>
public sealed class TokenActionLockTests
{
    [Fact]
    public async Task ReEnableToken_DoubleClickDuringHeldAuth_ExecutesOnceAndLocksButton()
    {
        await using var page = await CreatePageAsync(FreshAuthorization());

        await OpenReEnableCardAsync(page.Cut);
        EnterConfirmationPhrase(page.Cut);

        var gate = page.Auth.HoldNext();
        var firstClick = ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());
        await WaitUntilAsync(() => page.Auth.Calls == 2);

        // A queued second click must be rejected by the entry guard, not by
        // the rendered disabled attribute alone.
        await ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());
        Assert.Equal(2, page.Auth.Calls);
        page.Cut.WaitForAssertion(() => Assert.True(ReEnableButton(page.Cut).HasAttribute("disabled")));

        gate.SetResult(FreshAuthorization());
        await firstClick;

        using var db = new SealForgeDbContext(page.DbOptions);
        Assert.Single(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));
        Assert.Empty(page.Cut.FindAll(".sf-token-reenable-card"));

        // The refreshed details view remains usable after the source card closes.
        await OpenSecurityTabAsync(page.Cut);
        Assert.False(page.Cut.Find(".sf-token-remove").HasAttribute("disabled"));
    }

    [Fact]
    public async Task ReEnableToken_AuthFailureAfterHeldAwait_ReleasesLockAndStaysRetryable()
    {
        await using var page = await CreatePageAsync(FreshAuthorization());

        await OpenReEnableCardAsync(page.Cut);
        EnterConfirmationPhrase(page.Cut);

        var gate = page.Auth.HoldNext();
        var click = ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());
        await WaitUntilAsync(() => page.Auth.Calls == 2);

        gate.SetResult(AdminActionAuthorization.Denied);
        await click;

        Assert.Contains("authentication is no longer valid", page.Cut.Markup);
        Assert.False(ReEnableButton(page.Cut).HasAttribute("disabled"));
        using (var db = new SealForgeDbContext(page.DbOptions))
            Assert.Empty(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));

        // Retry succeeds once the admin session is valid again.
        page.Auth.Current = FreshAuthorization();
        await ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Empty(page.Cut.FindAll(".sf-token-reenable-card")));
        using var afterRetry = new SealForgeDbContext(page.DbOptions);
        Assert.Single(afterRetry.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));
    }

    [Fact]
    public async Task ReEnableToken_MfaVerifiedCallback_ExecutesOnceAndRejectsReplay()
    {
        await using var page = await CreatePageAsync(Authorization(isMfaFresh: false));

        await OpenReEnableCardAsync(page.Cut);
        EnterConfirmationPhrase(page.Cut);
        await ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() => Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        page.Cut.WaitForAssertion(() => Assert.True(ReEnableButton(page.Cut).HasAttribute("disabled")));

        page.Auth.Current = FreshAuthorization();
        var gate = page.Auth.HoldNext();
        var verified = ReplayVerifiedCallbackAsync(page.Cut);
        await WaitUntilAsync(() => page.Auth.Calls == 3);

        // Replaying the verified callback while the resumed action is in its
        // auth await must not start a second mutation.
        await ReplayVerifiedCallbackAsync(page.Cut);
        Assert.Equal(3, page.Auth.Calls);
        page.Cut.WaitForAssertion(() => Assert.True(ReEnableButton(page.Cut).HasAttribute("disabled")));

        gate.SetResult(FreshAuthorization());
        await verified;

        using var db = new SealForgeDbContext(page.DbOptions);
        Assert.Single(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));
        Assert.Empty(page.Cut.FindAll(".sf-token-reenable-card"));
    }

    [Fact]
    public async Task ReEnableToken_MfaCancel_ReleasesLockAndRejectsStaleCallback()
    {
        await using var page = await CreatePageAsync(Authorization(isMfaFresh: false));

        await OpenReEnableCardAsync(page.Cut);
        EnterConfirmationPhrase(page.Cut);
        await ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));

        await ClickModalCancelAsync(page.Cut);
        page.Cut.WaitForAssertion(() => Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.False(ReEnableButton(page.Cut).HasAttribute("disabled"));

        // A queued verified callback from the cancelled modal is stale.
        await ReplayVerifiedCallbackAsync(page.Cut);
        using (var db = new SealForgeDbContext(page.DbOptions))
            Assert.Empty(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));

        page.Auth.Current = FreshAuthorization();
        await ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Empty(page.Cut.FindAll(".sf-token-reenable-card")));
        using var afterRetry = new SealForgeDbContext(page.DbOptions);
        Assert.Single(afterRetry.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));
    }

    [Fact]
    public async Task RemoveToken_DoubleConfirmDuringHeldAuth_ExecutesOnceAndZeroizesOnce()
    {
        await using var page = await CreatePageAsync(FreshAuthorization());

        await OpenRemoveActionsAsync(page.Cut);
        await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());

        var gate = page.Auth.HoldNext();
        var firstClick = ConfirmRemoveTokenAsync(page.Cut);
        await WaitUntilAsync(() => page.Auth.Calls == 2);

        // Queued confirm replay: the lock is held before the auth await, so
        // neither a re-arm nor a second confirm can start another removal.
        await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());
        await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());
        Assert.Equal(2, page.Auth.Calls);
        Assert.Equal(0, page.TokenConfig.RemoveCalls);
        page.Cut.WaitForAssertion(() =>
        {
            Assert.True(page.Cut.Find(".sf-token-remove").HasAttribute("disabled"));
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Remove Token']"));
        });

        gate.SetResult(FreshAuthorization());
        await firstClick;

        page.Cut.WaitForAssertion(() => Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']")));
        Assert.Equal(1, page.TokenConfig.RemoveCalls);
        Assert.Equal(1, page.PinHandler.ZeroizeCalls);
        Assert.Contains("Token configuration removed.", page.Cut.Markup);
        Assert.Empty(page.Cut.FindAll(".sf-token-row"));
    }

    [Fact]
    public async Task RemoveToken_MfaCancel_ReleasesLockAndRejectsStaleCallback()
    {
        await using var page = await CreatePageAsync(Authorization(isMfaFresh: false));

        await OpenRemoveActionsAsync(page.Cut);
        await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());
        await ConfirmRemoveTokenAsync(page.Cut);

        page.Cut.WaitForAssertion(() => Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.True(page.Cut.Find(".sf-token-remove").HasAttribute("disabled"));
        Assert.Equal(0, page.TokenConfig.RemoveCalls);

        await ClickModalCancelAsync(page.Cut);
        page.Cut.WaitForAssertion(() => Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.False(page.Cut.Find(".sf-token-remove").HasAttribute("disabled"));
        Assert.Contains("Fresh MFA verification is required", page.Cut.Markup);

        await ReplayVerifiedCallbackAsync(page.Cut);
        Assert.Equal(0, page.TokenConfig.RemoveCalls);
        Assert.Equal(0, page.PinHandler.ZeroizeCalls);

        // The details view accepts a fresh confirmation after the cancel.
        page.Auth.Current = FreshAuthorization();
        await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());
        await ConfirmRemoveTokenAsync(page.Cut);
        page.Cut.WaitForAssertion(() => Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']")));
        Assert.Equal(1, page.TokenConfig.RemoveCalls);
        Assert.Equal(1, page.PinHandler.ZeroizeCalls);
    }

    [Fact]
    public async Task RemoveToken_ServiceFailure_ReleasesLockAndStaysRetryable()
    {
        await using var page = await CreatePageAsync(FreshAuthorization());
        page.TokenConfig.RemoveResult = TokenConfigurationResult.Failure("Registration store unavailable.");

        await OpenRemoveActionsAsync(page.Cut);
        await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());
        await ConfirmRemoveTokenAsync(page.Cut);

        page.Cut.WaitForAssertion(() => Assert.Contains("Registration store unavailable.", page.Cut.Markup));
        Assert.False(page.Cut.Find(".sf-token-remove").HasAttribute("disabled"));
        Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']"));
        Assert.Equal(1, page.TokenConfig.RemoveCalls);
        Assert.Equal(0, page.PinHandler.ZeroizeCalls);

        page.TokenConfig.RemoveResult = TokenConfigurationResult.Success();
        await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());
        await ConfirmRemoveTokenAsync(page.Cut);
        page.Cut.WaitForAssertion(() => Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']")));
        Assert.Equal(2, page.TokenConfig.RemoveCalls);
        Assert.Equal(1, page.PinHandler.ZeroizeCalls);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReEnableToken_PendingAuthRejectsStaleCloseAndTargetCallbacks(bool resumeAfterMfa)
    {
        await using var page = await CreatePageAsync(Authorization(isMfaFresh: !resumeAfterMfa));
        var staleDetails = CaptureDetailsClick(page.Cut);
        await OpenReEnableCardAsync(page.Cut);
        EnterConfirmationPhrase(page.Cut);
        var staleClose = CaptureCloseClick(page.Cut);
        var staleReview = CaptureButtonClick(page.Cut, "sf-token-key-review");

        if (resumeAfterMfa)
            await ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());

        page.Auth.Current = FreshAuthorization();
        var expectedCalls = page.Auth.Calls + 1;
        var gate = page.Auth.HoldNext();
        var action = resumeAfterMfa
            ? ReplayVerifiedCallbackAsync(page.Cut)
            : ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());
        try
        {
            await WaitUntilAsync(() => page.Auth.Calls == expectedCalls);
            page.Cut.WaitForAssertion(() => Assert.True(
                page.Cut.Find("button[aria-label='Close token details']").HasAttribute("disabled")));
            await staleClose();
            await staleDetails();
            await staleReview();
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']"));
            Assert.Single(page.Cut.FindAll(".sf-token-reenable-card"));
            Assert.Equal(KeyAccessState.ReEnableConfirmationPhrase,
                page.Cut.Find("input[placeholder^='Enter the required confirmation phrase']").GetAttribute("value"));
        }
        finally
        {
            gate.TrySetResult(FreshAuthorization());
            await action;
        }

        using var db = new SealForgeDbContext(page.DbOptions);
        Assert.Single(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));
        Assert.Empty(page.Cut.FindAll(".sf-token-reenable-card"));
        Assert.False(page.Cut.Find("button[aria-label='Close token details']").HasAttribute("disabled"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RemoveToken_PendingAuthRejectsStaleCloseAndTargetCallbacks(bool resumeAfterMfa)
    {
        await using var page = await CreatePageAsync(Authorization(isMfaFresh: !resumeAfterMfa));
        var staleDetails = CaptureDetailsClick(page.Cut);
        await OpenRemoveActionsAsync(page.Cut);
        var staleClose = CaptureCloseClick(page.Cut);
        var staleRemove = CaptureButtonClick(page.Cut, "sf-token-remove");
        await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());
        if (resumeAfterMfa)
            await ConfirmRemoveTokenAsync(page.Cut);

        page.Auth.Current = FreshAuthorization();
        var expectedCalls = page.Auth.Calls + 1;
        var gate = page.Auth.HoldNext();
        var action = resumeAfterMfa
            ? ReplayVerifiedCallbackAsync(page.Cut)
            : ConfirmRemoveTokenAsync(page.Cut);
        try
        {
            await WaitUntilAsync(() => page.Auth.Calls == expectedCalls);
            page.Cut.WaitForAssertion(() => Assert.True(
                page.Cut.Find("button[aria-label='Close token details']").HasAttribute("disabled")));
            await staleClose();
            await staleDetails();
            await staleRemove();
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']"));
            Assert.Single(page.Cut.FindAll(".sf-detail-actions"));
            Assert.Equal(expectedCalls, page.Auth.Calls);
            Assert.Equal(0, page.TokenConfig.RemoveCalls);
        }
        finally
        {
            gate.TrySetResult(FreshAuthorization());
            await action;
        }

        Assert.Equal(1, page.TokenConfig.RemoveCalls);
        Assert.Equal(1, page.PinHandler.ZeroizeCalls);
        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']"));
        Assert.False(ButtonWithText(page.Cut, "Add").HasAttribute("disabled"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MfaResume_StaleCancelCannotChangeRunningTokenDetails(bool removeToken)
    {
        await using var page = await CreatePageAsync(Authorization(isMfaFresh: false));
        if (removeToken)
        {
            await OpenRemoveActionsAsync(page.Cut);
            await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());
            await ConfirmRemoveTokenAsync(page.Cut);
        }
        else
        {
            await OpenReEnableCardAsync(page.Cut);
            EnterConfirmationPhrase(page.Cut);
            await ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());
        }

        var staleCancel = page.Cut.FindComponent<MfaModal>().Instance.OnCancelled;
        page.Auth.Current = FreshAuthorization();
        var expectedCalls = page.Auth.Calls + 1;
        var gate = page.Auth.HoldNext();
        var action = ReplayVerifiedCallbackAsync(page.Cut);
        try
        {
            await WaitUntilAsync(() => page.Auth.Calls == expectedCalls);
            await page.Cut.InvokeAsync(() => staleCancel.InvokeAsync());
            Assert.DoesNotContain("Fresh MFA verification is required before", page.Cut.Markup);
            var source = removeToken ? page.Cut.Find(".sf-token-remove") : ReEnableButton(page.Cut);
            Assert.True(source.HasAttribute("disabled"));
            Assert.Equal(expectedCalls, page.Auth.Calls);
        }
        finally
        {
            gate.TrySetResult(FreshAuthorization());
            await action;
        }

        if (removeToken)
        {
            Assert.Equal(1, page.TokenConfig.RemoveCalls);
            Assert.Equal(1, page.PinHandler.ZeroizeCalls);
        }
        else
        {
            using var db = new SealForgeDbContext(page.DbOptions);
            Assert.Single(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));
        }
    }

    [Fact]
    public async Task ReEnableToken_PendingAuthRejectsRemoveCallbacksFromAnotherTab()
    {
        await using var page = await CreatePageAsync(FreshAuthorization());
        await OpenReEnableCardAsync(page.Cut);
        EnterConfirmationPhrase(page.Cut);
        var reEnable = page.Cut.FindComponents<MudBlazor.MudButton>()
            .Single(button => button.Instance.ChildContent is not null &&
                button.Markup.Contains("Re-enable Token", StringComparison.Ordinal)).Instance.OnClick;
        Assert.True(reEnable.HasDelegate);
        await OpenSecurityTabAsync(page.Cut);
        var staleRemove = CaptureButtonClick(page.Cut, "sf-token-remove");
        var expectedCalls = page.Auth.Calls + 1;
        var gate = page.Auth.HoldNext();
        var action = page.Cut.InvokeAsync(() => reEnable.InvokeAsync(new MouseEventArgs()));
        try
        {
            await WaitUntilAsync(() => page.Auth.Calls == expectedCalls);
            await staleRemove();
            await staleRemove();
            Assert.Equal(0, page.TokenConfig.RemoveCalls);
            Assert.Equal(0, page.PinHandler.ZeroizeCalls);
            Assert.Equal(expectedCalls, page.Auth.Calls);
            Assert.True(page.Cut.Find(".sf-token-remove").HasAttribute("disabled"));
        }
        finally
        {
            gate.TrySetResult(FreshAuthorization());
            await action;
        }

        using var db = new SealForgeDbContext(page.DbOptions);
        Assert.Single(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));
        Assert.Equal(0, page.TokenConfig.RemoveCalls);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProvisionPin_PendingOtherMfaAction_CannotReplaceContinuationOrCallAuth(bool removeToken)
    {
        await using var page = await CreatePageAsync(Authorization(isMfaFresh: false));
        await OpenSigningTabAsync(page.Cut);
        var provision = CaptureButtonClick(page.Cut, "sf-token-pin-provision");

        if (removeToken)
        {
            await OpenSecurityTabAsync(page.Cut);
            await page.Cut.Find(".sf-token-remove").ClickAsync(new MouseEventArgs());
            await ConfirmRemoveTokenAsync(page.Cut);
        }
        else
        {
            await OpenSecurityTabAsync(page.Cut);
            await page.Cut.Find(".sf-token-key-review").ClickAsync(new MouseEventArgs());
            EnterConfirmationPhrase(page.Cut);
            await ReEnableButton(page.Cut).ClickAsync(new MouseEventArgs());
        }

        page.Cut.WaitForAssertion(() => Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        var callsBefore = page.Auth.Calls;

        // A queued Provision callback from another tab must neither call auth
        // nor replace the registered MFA continuation.
        await provision();
        Assert.Equal(callsBefore, page.Auth.Calls);
        Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));

        page.Auth.Current = FreshAuthorization();
        await ReplayVerifiedCallbackAsync(page.Cut);

        if (removeToken)
        {
            Assert.Equal(1, page.TokenConfig.RemoveCalls);
            Assert.Equal(1, page.PinHandler.ZeroizeCalls);
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']"));
        }
        else
        {
            using var db = new SealForgeDbContext(page.DbOptions);
            Assert.Single(db.AuditEvents.Where(entry => entry.Category == "TokenReEnable"));
            Assert.Empty(page.Cut.FindAll(".sf-token-reenable-card"));
        }
    }

    [Fact]
    public async Task ProvisionPin_SaveLocksAllDetailsSourcesAndReleasesAfterSuccess()
    {
        await using var page = await CreatePageAsync(FreshAuthorization());
        await OpenSigningTabAsync(page.Cut);

        var provision = CaptureButtonClick(page.Cut, "sf-token-pin-provision");
        var staleClose = CaptureCloseClick(page.Cut);

        // The first click only unlocks the browser PIN field.
        await provision();
        Assert.False(page.Cut.Find("#token-pin-input").HasAttribute("disabled"));

        var expectedCalls = page.Auth.Calls + 1;
        var gate = page.Auth.HoldNext();
        var firstSave = page.Cut.InvokeAsync(() => provision());
        try
        {
            await WaitUntilAsync(() => page.Auth.Calls == expectedCalls);
            page.Cut.WaitForAssertion(() =>
            {
                Assert.True(page.Cut.Find("button[aria-label='Close token details']").HasAttribute("disabled"));
                Assert.True(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));
                Assert.True(page.Cut.Find("#token-pin-input").HasAttribute("disabled"));
            });

            // Direct stale callbacks bypass the rendered disabled state.
            await staleClose();
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']"));
        }
        finally
        {
            gate.TrySetResult(FreshAuthorization());
            await firstSave;
        }

        page.Cut.WaitForAssertion(() =>
            Assert.Contains("PIN replaced through the encrypted worker flow.", page.Cut.Markup));
        Assert.False(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));
        Assert.False(page.Cut.Find("button[aria-label='Close token details']").HasAttribute("disabled"));
    }

    [Fact]
    public async Task ProvisionPin_MfaCancel_ReleasesLockAndStaleCallbacksCannotReleaseRetry()
    {
        await using var page = await CreatePageAsync(Authorization(isMfaFresh: false));
        await OpenSigningTabAsync(page.Cut);
        var provision = CaptureButtonClick(page.Cut, "sf-token-pin-provision");

        await provision();
        await provision();
        page.Cut.WaitForAssertion(() => Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        page.Cut.WaitForAssertion(() =>
        {
            Assert.True(page.Cut.Find("button[aria-label='Close token details']").HasAttribute("disabled"));
            Assert.True(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));
        });
        var staleCancel = page.Cut.FindComponent<MfaModal>().Instance.OnCancelled;
        await ClickModalCancelAsync(page.Cut);
        page.Cut.WaitForAssertion(() => Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.Contains(
            "Fresh MFA verification is required before replacing the token PIN.",
            string.Join("\n", page.Cut.FindAll(".mud-alert").Select(alert => alert.TextContent.Trim())));
        Assert.False(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));
        Assert.False(page.Cut.Find("button[aria-label='Close token details']").HasAttribute("disabled"));

        var callsAfterCancel = page.Auth.Calls;
        await ReplayVerifiedCallbackAsync(page.Cut);
        await page.Cut.InvokeAsync(() => staleCancel.InvokeAsync());
        Assert.Equal(callsAfterCancel, page.Auth.Calls);
        Assert.False(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));

        // Retry after cancel; a stale cancel from the previous modal must not
        // release the new action's lock.
        page.Auth.Current = FreshAuthorization();
        var gate = page.Auth.HoldNext();
        var retry = provision();
        try
        {
            await WaitUntilAsync(() => page.Auth.Calls == callsAfterCancel + 1);
            Assert.True(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));
            await page.Cut.InvokeAsync(() => staleCancel.InvokeAsync());
            Assert.True(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));
            Assert.Equal(callsAfterCancel + 1, page.Auth.Calls);
        }
        finally
        {
            gate.TrySetResult(FreshAuthorization());
            await retry;
        }

        page.Cut.WaitForAssertion(() =>
            Assert.Contains("PIN replaced through the encrypted worker flow.", page.Cut.Markup));
        Assert.False(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));
    }

    [Fact]
    public async Task ProvisionPin_VerifiedContinuation_HoldsLockAndDoesNotSelfBlock()
    {
        await using var page = await CreatePageAsync(Authorization(isMfaFresh: false));
        await OpenSigningTabAsync(page.Cut);
        var provision = CaptureButtonClick(page.Cut, "sf-token-pin-provision");
        var staleClose = CaptureCloseClick(page.Cut);

        await provision();
        await provision();
        page.Cut.WaitForAssertion(() => Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));

        page.Auth.Current = FreshAuthorization();
        var expectedCalls = page.Auth.Calls + 1;
        var gate = page.Auth.HoldNext();
        var verified = ReplayVerifiedCallbackAsync(page.Cut);
        try
        {
            await WaitUntilAsync(() => page.Auth.Calls == expectedCalls);
            page.Cut.WaitForAssertion(() =>
            {
                Assert.True(page.Cut.Find("button[aria-label='Close token details']").HasAttribute("disabled"));
                Assert.True(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));
            });

            await OpenSecurityTabAsync(page.Cut);
            Assert.True(page.Cut.Find(".sf-token-remove").HasAttribute("disabled"));
            await ReplayVerifiedCallbackAsync(page.Cut);
            await staleClose();
            await provision();
            Assert.Equal(expectedCalls, page.Auth.Calls);
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='Token Details']"));
        }
        finally
        {
            gate.TrySetResult(FreshAuthorization());
            await verified;
        }

        await OpenSigningTabAsync(page.Cut);
        page.Cut.WaitForAssertion(() =>
            Assert.Contains("PIN replaced through the encrypted worker flow.", page.Cut.Markup));
        Assert.False(page.Cut.Find(".sf-token-pin-provision").HasAttribute("disabled"));
        Assert.False(page.Cut.Find("button[aria-label='Close token details']").HasAttribute("disabled"));
    }

    private static Func<Task> CaptureButtonClick(IRenderedComponent<TokensPage> cut, string className)
    {
        var callback = cut.FindComponents<MudBlazor.MudButton>()
            .Single(button => HasClass(button.Instance, className)).Instance.OnClick;
        Assert.True(callback.HasDelegate);
        return () => cut.InvokeAsync(() => callback.InvokeAsync(new MouseEventArgs()));
    }

    private static Func<Task> CaptureDetailsClick(IRenderedComponent<TokensPage> cut)
    {
        var callback = cut.FindComponents<MudBlazor.MudButton>()
            .Single(button => button.Markup.Contains("Details", StringComparison.Ordinal)).Instance.OnClick;
        Assert.True(callback.HasDelegate);
        return () => cut.InvokeAsync(() => callback.InvokeAsync(new MouseEventArgs()));
    }

    private static bool HasClass(MudBlazor.MudButton button, string className)
        => (button.Class ?? string.Empty)
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Contains(className, StringComparer.Ordinal);

    private static AngleSharp.Dom.IElement ButtonWithText(IRenderedComponent<TokensPage> cut, string text)
        => cut.FindAll("button").First(button => button.TextContent.Trim() == text);

    private static Func<Task> CaptureCloseClick(IRenderedComponent<TokensPage> cut)
    {
        var callback = cut.FindComponents<MudBlazor.MudIconButton>()
            .Single(button => button.Markup.Contains(
                "aria-label=\"Close token details\"", StringComparison.Ordinal)).Instance.OnClick;
        Assert.True(callback.HasDelegate);
        return () => cut.InvokeAsync(() => callback.InvokeAsync(new MouseEventArgs()));
    }

    private static async Task<PageFixture> CreatePageAsync(AdminActionAuthorization authorization)
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var dbOptions = UiRenderTestHelpers.AddDatabase(context);

        var auth = new GatedAdminAuthorizationService { Current = authorization };
        var tokenConfig = new CountingTokenConfigurationService
        {
            Registration = new TokenRegistration(
                Id: Guid.NewGuid(),
                SlotId: 0,
                TokenLabel: "TestToken",
                SourceLib: "/usr/lib/pkcs11/libtoken.so",
                TokenSerial: "SERIAL-001",
                TokenManufacturer: "Test manufacturer",
                TimestampUrl: string.Empty,
                PinPersist: false,
                Certificates:
                [
                    new TokenCertificateInfo(
                        "ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234",
                        "TestCert",
                        Der: [0x30, 0x03, 0x02, 0x01, 0x01],
                        KeyId: "01")
                ])
        };
        var pinHandler = new CountingPinZeroizeHandler();
        var pinSecretService = new WorkerPinSecretService(CreateClient(pinHandler), auth);
        tokenConfig.PinSecretService = pinSecretService;
        tokenConfig.DbOptions = dbOptions;
        context.JSInterop.Setup<bool>("SealForge.tokenPinHasInput", "token-pin-input").SetResult(true);
        context.JSInterop.Setup<EncryptedPinBlob>("SealForge.encryptPinFromInput", _ => true)
            .SetResult(new EncryptedPinBlob("test-key", "wrapped-key", "nonce", "ciphertext"));

        using (var db = new SealForgeDbContext(dbOptions))
        {
            db.Database.EnsureCreated();
            var lockedKey = new KeyAccessState($"token:{tokenConfig.Registration.Id:N}", "Default key");
            lockedKey.SoftLock("PKCS#11 CKR_USER_PIN_LOCKED");
            db.KeyAccessStates.Add(lockedKey);
            db.SaveChanges();
        }

        context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(auth));
        context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(new UiAuditService()));
        context.Services.Add(ServiceDescriptor.Singleton<ITokenConfigurationService>(tokenConfig));
        context.Services.Add(ServiceDescriptor.Singleton<IRuntimeConfigurationService>(new UiRuntimeConfigurationService()));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenStatusService(
            CreateClient(UiHttpMessageHandler.ForStatus(UiTestData.DetectedToken())))));
        context.Services.Add(ServiceDescriptor.Singleton(pinSecretService));
        context.Services.Add(ServiceDescriptor.Singleton(new WorkerTokenSlotsService(CreateClient())));

        var cut = context.Render<TokensPage>();
        cut.WaitForAssertion(() => Assert.Contains(cut.FindAll(".sf-token-table button"),
            button => button.TextContent.Trim() == "Details"));

        return new PageFixture(context, cut, auth, tokenConfig, pinHandler, dbOptions);
    }

    private static async Task OpenReEnableCardAsync(IRenderedComponent<TokensPage> cut)
    {
        await ButtonWithText(cut, "Details").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']")));
        await cut.Find(".sf-token-key-review").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll(".sf-token-reenable-card")));
    }

    private static void EnterConfirmationPhrase(IRenderedComponent<TokensPage> cut)
    {
        cut.Find("input[placeholder^='Enter the required confirmation phrase']")
            .Input(KeyAccessState.ReEnableConfirmationPhrase);
        cut.WaitForAssertion(() => Assert.False(ReEnableButton(cut).HasAttribute("disabled")));
    }

    private static AngleSharp.Dom.IElement ReEnableButton(IRenderedComponent<TokensPage> cut)
        => cut.Find(".sf-token-reenable-submit");

    private static async Task OpenRemoveActionsAsync(IRenderedComponent<TokensPage> cut)
    {
        await ButtonWithText(cut, "Details").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Token Details']")));
        await OpenSecurityTabAsync(cut);
    }

    private static async Task ConfirmRemoveTokenAsync(IRenderedComponent<TokensPage> cut)
    {
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Remove Token']")));
        await cut.Find("[role='dialog'][aria-label='Remove Token']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Remove")
            .ClickAsync(new MouseEventArgs());
    }

    private static async Task OpenSecurityTabAsync(IRenderedComponent<TokensPage> cut)
    {
        var tabs = cut.FindComponent<MudBlazor.MudTabs>();
        var securityTab = cut.FindAll(".mud-tab").Single(tab => tab.TextContent.Contains("Security"));
        await securityTab.ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Equal(2, tabs.Instance.GetState(state => state.ActivePanelIndex)));
    }

    private static async Task OpenSigningTabAsync(IRenderedComponent<TokensPage> cut)
    {
        if (!cut.FindAll("[role='dialog'][aria-label='Token Details']").Any())
        {
            await ButtonWithText(cut, "Details").ClickAsync(new MouseEventArgs());
            cut.WaitForAssertion(() => Assert.Single(
                cut.FindAll("[role='dialog'][aria-label='Token Details']")));
        }

        var tabs = cut.FindComponent<MudBlazor.MudTabs>();
        var signingTab = cut.FindAll(".mud-tab").Single(tab => tab.TextContent.Contains("Signing"));
        await signingTab.ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Equal(1, tabs.Instance.GetState(state => state.ActivePanelIndex)));
    }

    private static async Task ClickModalCancelAsync(IRenderedComponent<TokensPage> cut)
    {
        var cancel = cut.FindAll("button").Single(button =>
            button.TextContent.Trim() == "Cancel" &&
            button.Closest("[role='dialog'][aria-label='MFA verification']") is not null);
        await cancel.ClickAsync(new MouseEventArgs());
    }

    private static Task ReplayVerifiedCallbackAsync(IRenderedComponent<TokensPage> cut)
        => cut.InvokeAsync(() => cut.FindComponent<MfaModal>().Instance.OnVerified.InvokeAsync());

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!condition() && DateTime.UtcNow < deadline)
            await Task.Delay(10);
        Assert.True(condition());
    }

    private static AdminActionAuthorization FreshAuthorization() => Authorization(isMfaFresh: true);

    private static AdminActionAuthorization Authorization(bool isMfaFresh) => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = isMfaFresh,
        AdminUserId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    };

    private static HttpClient CreateClient(HttpMessageHandler? handler = null)
        => new(handler ?? new UiHttpMessageHandler()) { BaseAddress = new Uri("http://localhost/") };

    private sealed class PageFixture : IAsyncDisposable
    {
        public PageFixture(
            BunitContext context,
            IRenderedComponent<TokensPage> cut,
            GatedAdminAuthorizationService auth,
            CountingTokenConfigurationService tokenConfig,
            CountingPinZeroizeHandler pinHandler,
            DbContextOptions<SealForgeDbContext> dbOptions)
        {
            Context = context;
            Cut = cut;
            Auth = auth;
            TokenConfig = tokenConfig;
            PinHandler = pinHandler;
            DbOptions = dbOptions;
        }

        public BunitContext Context { get; }
        public IRenderedComponent<TokensPage> Cut { get; }
        public GatedAdminAuthorizationService Auth { get; }
        public CountingTokenConfigurationService TokenConfig { get; }
        public CountingPinZeroizeHandler PinHandler { get; }
        public DbContextOptions<SealForgeDbContext> DbOptions { get; }

        public ValueTask DisposeAsync() => Context.DisposeAsync();
    }

    private sealed class GatedAdminAuthorizationService : IAdminActionAuthorizationService
    {
        private TaskCompletionSource<AdminActionAuthorization>? _nextCall;

        public AdminActionAuthorization Current { get; set; } = FreshAuthorization();
        public int Calls { get; private set; }

        public TaskCompletionSource<AdminActionAuthorization> HoldNext()
        {
            _nextCall = new TaskCompletionSource<AdminActionAuthorization>(
                TaskCreationOptions.RunContinuationsAsynchronously);
            return _nextCall;
        }

        public Task<AdminActionAuthorization> GetCurrentAsync()
        {
            Calls++;
            var gate = _nextCall;
            if (gate is null)
                return Task.FromResult(Current);

            _nextCall = null;
            return gate.Task;
        }
    }

    private sealed class CountingTokenConfigurationService : ITokenConfigurationService
    {
        public TokenRegistration? Registration { get; set; }
        public WorkerPinSecretService PinSecretService { get; set; } = null!;
        public TokenConfigurationResult RemoveResult { get; set; } = TokenConfigurationResult.Success();
        public int RemoveCalls { get; private set; }
        public Microsoft.EntityFrameworkCore.DbContextOptions<SealForgeDbContext>? DbOptions { get; set; }

        public Task<TokenRegistration?> GetRegistrationAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(Registration);

        public Task<TokenConfigurationResult> RegisterAsync(
            TokenSlotInfo token,
            TokenOperationalSettings settings,
            EncryptedPinBlob encryptedPin,
            CancellationToken cancellationToken = default)
            => Task.FromResult(TokenConfigurationResult.Success());

        public Task<TokenConfigurationResult> UpdateSettingsAsync(Guid expectedRegistrationId,
            TokenOperationalSettings originalSettings, TokenOperationalSettings settings,
            CancellationToken cancellationToken = default) => Task.FromResult(TokenConfigurationResult.Success());
        public Task<TokenConfigurationResult> ReplacePinAsync(Guid expectedRegistrationId, EncryptedPinBlob encryptedPin,
            CancellationToken cancellationToken = default) => Task.FromResult(TokenConfigurationResult.Success());
        public async Task<TokenConfigurationResult> RemoveAsync(Guid expectedRegistrationId, CancellationToken cancellationToken = default)
        {
            RemoveCalls++;
            if (!RemoveResult.Succeeded)
                return RemoveResult;

            await PinSecretService.ZeroizeAsync(cancellationToken);
            return RemoveResult;
        }

        public Task<TokenConfigurationResult> ReEnableKeyAccessAsync(
            Guid keyAccessStateId, string confirmationPhrase,
            CancellationToken cancellationToken = default)
        {
            if (DbOptions is not null)
            {
                using var db = new SealForgeDbContext(DbOptions);
                db.AuditEvents.Add(new AuditEvent(
                    "TokenReEnable",
                    eventType: "TokenReEnabled",
                    outcome: AuditOutcomes.Success,
                    actorType: AuditActorTypes.AdminUser));
                db.SaveChanges();
            }

            return Task.FromResult(TokenConfigurationResult.Success());
        }
    }

    private sealed class CountingPinZeroizeHandler : HttpMessageHandler
    {
        public int ZeroizeCalls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Get &&
                request.RequestUri?.AbsolutePath.EndsWith(
                    "/api/v1/pin/public-key", StringComparison.Ordinal) == true)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(
                        new PinPublicKeyResponse("test-key", "RSA-OAEP-256", 2048, "public-test-key"))
                });
            }

            if (request.Method == HttpMethod.Delete)
            {
                ZeroizeCalls++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new { success = true })
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }
}
