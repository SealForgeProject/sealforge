using System.Security.Claims;
using AngleSharp.Dom;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using MudBlazor.Extensions;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Services;
using UsersPage = SealForge.Web.Components.Pages.Admin.Users.Index;

namespace SealForge.Tests;

/// <summary>
/// Runtime locks for user-detail mutations and the MFA-reset confirmation gate.
/// The fake auth and user-management services gate individual awaits so the
/// rendered source controls can be observed while a request is in flight.
/// </summary>
public sealed class UserActionLockTests
{
    private static readonly TimeSpan WaitTimeout = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task OwnDetails_BlockDestructiveActionsEvenThroughHandlers()
    {
        await using var page = await PageFixture.CreateAsync(openDetails: false);
        await page.Cut.FindAll("tr")
            .Single(row => row.TextContent.Contains("Admin User", StringComparison.Ordinal))
            .QuerySelectorAll("button").Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());

        foreach (var text in new[] { "Disable", "Revoke Admin", "Delete" })
        {
            Assert.True(page.Button(text).HasAttribute("disabled"));
            await page.Cut.InvokeAsync(() => page.Cut.FindComponents<MudButton>()
                .Single(button => button.Find(".mud-button-label").TextContent.Trim() == text)
                .Instance.OnClick.InvokeAsync(new MouseEventArgs()));
        }

        Assert.Equal(0, page.Users.SetEnabledCalls);
        Assert.Equal(0, page.Users.SetAdminCalls);
        Assert.Equal(0, page.Users.DeleteCalls);
        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Delete User']"));
    }

    [Fact]
    public async Task OwnMfa_ResetActionIsEnabledAndSignsOut()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenOwnDetailsAsync();
        await page.OpenMfaTabAsync();

        Assert.False(page.Button("Reset MFA").HasAttribute("disabled"));

        await page.Button("Reset MFA").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Contains("signed out immediately", page.Cut.Markup));
        await page.Button("Confirm").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Contains("/auth/signout", page.Navigation.Requests);
            Assert.DoesNotContain("MFA was reset successfully", page.Cut.Markup);
        });
        Assert.False(await page.IsAdminMfaEnrolledAsync());
        Assert.Contains(page.Audit.AuditRecords,
            record => record.EventType == AuditEventTypes.MfaResetSucceeded);
    }

    [Fact]
    public async Task DirectoryMfa_ResetActionIsAvailableAndWorks()
    {
        await using var page = await PageFixture.CreateAsync(seedLocalIdentity: false);
        await page.OpenMfaTabAsync();
        Assert.False(page.Button("Reset MFA").HasAttribute("disabled"));

        await page.Button("Reset MFA").ClickAsync(new MouseEventArgs());
        Assert.Contains("deletes the TOTP secret and the recovery code", page.Cut.Markup);
        await page.Button("Confirm").ClickAsync(new MouseEventArgs());

        Assert.False(await page.IsMfaEnrolledAsync());
        Assert.Contains("MFA was reset successfully", page.Cut.Markup);
    }

    [Fact]
    public async Task DeleteUser_ConfirmsAndResumesOnceAfterFreshMfa()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);
        await page.Button("Delete").ClickAsync(new MouseEventArgs());
        Assert.Equal(0, page.Users.DeleteCalls);
        await page.DeleteConfirmButton.ClickAsync(new MouseEventArgs());
        Assert.True(page.CloseButton.HasAttribute("disabled"));
        Assert.True(page.Button("Delete").HasAttribute("disabled"));
        var modal = page.Cut.FindComponent<SealForge.Web.Components.Pages.Admin.MfaReVerificationModal>();
        var verified = modal.Instance.OnVerified;

        page.AdminAuth.Current = PageFixture.FreshAuthorization(page.AdminId);
        await page.Cut.InvokeAsync(() => verified.InvokeAsync());
        await page.Cut.InvokeAsync(() => verified.InvokeAsync());

        Assert.Equal(1, page.Users.DeleteCalls);
        Assert.Contains("User deleted successfully.", page.Cut.Markup);
        Assert.DoesNotContain("Target User", page.Cut.Markup);
        await using var db = new SealForgeDbContext(page.DbOptions);
        Assert.NotNull((await db.Users.SingleAsync(user => user.Id == page.TargetId)).DeletedAt);
    }

    [Fact]
    public async Task DeleteUser_CancelDoesNotMutate()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.Button("Delete").ClickAsync(new MouseEventArgs());
        await page.Button("Cancel").ClickAsync(new MouseEventArgs());

        Assert.Equal(0, page.Users.DeleteCalls);
        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Delete User']"));
        Assert.False(page.Button("Delete").HasAttribute("disabled"));
    }

    [Fact]
    public async Task ResetMfa_AlsoWorksWhenEnrollmentIsIncomplete()
    {
        await using var page = await PageFixture.CreateAsync(enrolled: false, seedLocalIdentity: false);
        await page.OpenMfaTabAsync();
        Assert.False(page.Button("Reset MFA").HasAttribute("disabled"));
        await page.Button("Reset MFA").ClickAsync(new MouseEventArgs());
        await page.Button("Confirm").ClickAsync(new MouseEventArgs());
        Assert.Contains("MFA was reset successfully", page.Cut.Markup);
    }

    [Fact]
    public async Task ToggleEnable_LocksBeforeAuthAwaitAndReleasesAfterRefresh()
    {
        await using var page = await PageFixture.CreateAsync();
        var authGate = page.AdminAuth.GateNextCall();
        page.Users.SetEnabledGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var click = page.Track(page.Button("Disable").ClickAsync(new MouseEventArgs()));
        await WaitForAsync(() => page.AdminAuth.CallCount == 1, "the first authorization read");

        page.Cut.WaitForAssertion(() =>
        {
            Assert.True(page.Button("Disable").HasAttribute("disabled"));
            Assert.True(page.CloseButton.HasAttribute("disabled"));
        });

        authGate.SetResult();
        await WaitForAsync(() => page.Users.SetEnabledCalls == 1, "the enable mutation");

        page.Cut.WaitForAssertion(() =>
        {
            Assert.True(page.Button("Disable").HasAttribute("disabled"));
            Assert.True(page.CloseButton.HasAttribute("disabled"));
        });

        page.Users.SetEnabledGate.SetResult();
        await click;

        page.Cut.WaitForAssertion(() =>
        {
            Assert.False(page.Button("Enable").HasAttribute("disabled"));
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Equal(1, page.Users.SetEnabledCalls);
    }

    [Fact]
    public async Task ToggleAdmin_FailureReleasesForRetry()
    {
        await using var page = await PageFixture.CreateAsync();
        page.Users.SetAdminResult = UserManagementResult.Failure("role update failed");

        await page.Button("Make Admin").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() => Assert.Contains("role update failed", page.Cut.Markup));
        Assert.False(page.Button("Make Admin").HasAttribute("disabled"));
        Assert.False(page.CloseButton.HasAttribute("disabled"));

        page.Users.SetAdminResult = UserManagementResult.Success(true);
        await page.Button("Make Admin").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.Contains("Admin role granted successfully.", page.Cut.Markup));
        Assert.False(page.Button("Revoke Admin").HasAttribute("disabled"));
        Assert.Equal(2, page.Users.SetAdminCalls);
    }

    [Fact]
    public async Task EditUser_ShowsPrefilledFieldsAndSaves()
    {
        await using var page = await PageFixture.CreateAsync();

        await page.Button("Edit").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.NotEmpty(page.Cut.FindAll("[role='dialog'][aria-label='Edit User']")));
        var displayName = page.Cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label?.StartsWith("Display Name", StringComparison.Ordinal) == true);
        Assert.Equal("Target User", displayName.Instance.GetState(x => x.Value));
        Assert.False(page.EditFieldInput("Username").HasAttribute("disabled"));

        page.EditFieldInput("Display Name").Input("Updated User");
        page.EditFieldInput("Username").Input("updated-user");
        await page.Cut.InvokeAsync(() => page.Button("Save").ClickAsync(new MouseEventArgs()));

        page.Cut.WaitForAssertion(() =>
            Assert.Contains("User details updated successfully.", page.Cut.Markup));
        Assert.Equal(1, page.Users.UpdateUserCalls);
        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='Edit User']"));
    }

    [Fact]
    public async Task LdapUser_ShowsDirectoryManagedIdentityAndSyncInsteadOfLocalEdit()
    {
        await using var page = await PageFixture.CreateAsync(seedLocalIdentity: false);

        Assert.DoesNotContain(page.Cut.FindAll("button"),
            button => button.TextContent.Trim() == "Edit");
        Assert.Equal("Sync from realm", page.Button("Sync from realm").TextContent.Trim());

        await page.OpenMfaTabAsync();
        Assert.Contains("Managed by the directory for this realm.", page.Cut.Markup);
    }

    [Fact]
    public async Task EditUser_LocksBeforeAuthAwaitAndReleasesAfterRefresh()
    {
        await using var page = await PageFixture.CreateAsync();
        var authGate = page.AdminAuth.GateNextCall();
        page.Users.UpdateUserGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await page.Button("Edit").ClickAsync(new MouseEventArgs());
        page.EditFieldInput("Display Name").Input("Updated User");
        var saveButton = page.Button("Save");
        var save = page.Track(saveButton.ClickAsync(new MouseEventArgs()));
        await WaitForAsync(() => page.AdminAuth.CallCount == 1, "the first authorization read");

        page.Cut.WaitForAssertion(() =>
        {
            var busySave = page.Cut.FindAll("button")
                .Single(button => button.TextContent.Contains("Saving", StringComparison.Ordinal));
            Assert.True(busySave.HasAttribute("disabled"));
            Assert.True(page.Cut.FindAll("[role='dialog'][aria-label='Edit User'] [aria-label='Close edit user dialog']")
                .Single().HasAttribute("disabled"));
        });

        authGate.SetResult();
        await WaitForAsync(() => page.Users.UpdateUserCalls == 1, "the user details update");

        page.Cut.WaitForAssertion(() =>
        {
            var busySave = page.Cut.FindAll("button")
                .Single(button => button.TextContent.Contains("Saving", StringComparison.Ordinal));
            Assert.True(busySave.HasAttribute("disabled"));
        });

        page.Users.UpdateUserGate.SetResult();
        await save;

        page.Cut.WaitForAssertion(() =>
            Assert.Contains("User details updated successfully.", page.Cut.Markup));
        Assert.Equal(1, page.Users.UpdateUserCalls);
    }

    [Fact]
    public async Task EditUser_FailureReleasesForRetry()
    {
        await using var page = await PageFixture.CreateAsync();
        page.Users.UpdateResult = UserManagementResult.Failure("update failed");

        await page.Button("Edit").ClickAsync(new MouseEventArgs());
        page.EditFieldInput("Display Name").Input("Updated User");
        await page.Button("Save").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() => Assert.Contains("update failed", page.Cut.Markup));
        Assert.False(page.Button("Save").HasAttribute("disabled"));
        Assert.Equal(1, page.Users.UpdateUserCalls);
    }

    [Fact]
    public async Task GenerateResetCode_KeepsLockUntilOneTimeCodeDialogIsDismissed()
    {
        await using var page = await PageFixture.CreateAsync();
        await page.OpenMfaTabAsync();

        await page.Button("Reset Password").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Contains("Password Reset Code Generated", page.Cut.Markup));

        Assert.False(page.Button("Done").HasAttribute("disabled"));
        page.Cut.WaitForAssertion(() =>
        {
            Assert.True(page.Button("Reset Password").HasAttribute("disabled"));
            Assert.True(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Equal(1, await page.CountResetCodesAsync());

        // A queued click while the one-time-code dialog is open must not generate another code.
        await page.Button("Reset Password").ClickAsync(new MouseEventArgs());
        Assert.Equal(1, await page.CountResetCodesAsync());

        var codeField = page.Cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.ReadOnly && field.Instance.AdornmentIcon == Icons.Material.Filled.ContentCopy);
        await page.Cut.InvokeAsync(() => codeField.Instance.OnAdornmentClick.InvokeAsync(new MouseEventArgs()));
        var codeDialog = page.Cut.Find("[role='dialog'][aria-label='Password Reset Code Generated']");
        Assert.Contains("href=\"/password-reset\"", codeDialog.InnerHtml, StringComparison.Ordinal);
        Assert.Contains("Could not copy automatically — please copy it manually.", codeDialog.TextContent);
        Assert.Single(page.Cut.FindAll(".mud-alert"),
            alert => alert.TextContent.Contains("please copy it manually", StringComparison.Ordinal));

        var staleDone = page.Cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Done").Instance.OnClick;
        await page.Button("Done").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            Assert.DoesNotContain("Password Reset Code Generated", page.Cut.Markup);
            Assert.DoesNotContain("please copy it manually", page.Cut.Markup);
            Assert.False(page.Button("Reset Password").HasAttribute("disabled"));
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });

        await page.OpenUserInfoTabAsync();
        await page.Cut.InvokeAsync(() => page.Button("Make Admin").ClickAsync(new MouseEventArgs()));
        page.Cut.WaitForAssertion(() => Assert.Contains("Admin role granted successfully.", page.Cut.Markup));
        await page.Cut.InvokeAsync(() => staleDone.InvokeAsync(new MouseEventArgs()));
        Assert.Contains("Admin role granted successfully.", page.Cut.Markup);
    }

    [Fact]
    public async Task GenerateResetCode_CopySendsCodeToBrowser()
    {
        await using var page = await PageFixture.CreateAsync();
        var copy = page.Context.JSInterop.Setup<bool>("SealForge.copyToClipboard", _ => true);
        copy.SetResult(true);
        await page.OpenMfaTabAsync();

        await page.Button("Reset Password").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Contains("Password Reset Code Generated", page.Cut.Markup));

        var codeField = page.Cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.ReadOnly && field.Instance.AdornmentIcon == Icons.Material.Filled.ContentCopy);
        await page.Cut.InvokeAsync(() => codeField.Instance.OnAdornmentClick.InvokeAsync(new MouseEventArgs()));

        var invocation = Assert.Single(copy.Invocations);
        var copied = Assert.IsType<string>(Assert.Single(invocation.Arguments));
        var dialog = page.Cut.Find("[role='dialog'][aria-label='Password Reset Code Generated']");
        Assert.False(string.IsNullOrWhiteSpace(copied));
        Assert.Contains(copied, dialog.TextContent + dialog.QuerySelector("input")!.GetAttribute("value"));
        Assert.Contains("Code copied to clipboard.", dialog.TextContent);
    }

    [Fact]
    public async Task GenerateResetCode_IsNotOfferedForDirectoryBackedRealm()
    {
        await using var page = await PageFixture.CreateAsync(seedLocalIdentity: false);
        await page.OpenMfaTabAsync();

        // A directory-backed identity cannot be reset here, so the control is not
        // rendered at all — the panel explains who owns the password instead.
        Assert.DoesNotContain(
            page.Cut.FindAll("button"),
            button => button.TextContent.Trim() == "Reset Password");
        Assert.Contains("Managed by the directory for this realm.", page.Cut.Markup);
    }

    [Fact]
    public async Task OwnDetails_PasswordTabAllowsResetForSelf()
    {
        await using var page = await PageFixture.CreateAsync(openDetails: false);
        await page.OpenOwnDetailsAsync();
        await page.OpenMfaTabAsync();

        Assert.False(page.Button("Reset Password").HasAttribute("disabled"));
        Assert.DoesNotContain("cannot issue a password reset code for your own account", page.Cut.Markup);
    }

    [Fact]
    public async Task MfaGate_ResumeExecutesOnceAndKeepsSourceLockedAfterModalHides()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);
        page.Users.SetEnabledGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await page.Button("Disable").ClickAsync(new MouseEventArgs());
        var staleVerified = page.Cut.FindComponent<SealForge.Web.Components.Pages.Admin.MfaReVerificationModal>()
            .Instance.OnVerified;
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.True(page.Button("Disable").HasAttribute("disabled"));
        Assert.True(page.CloseButton.HasAttribute("disabled"));
        Assert.Equal(0, page.Users.SetEnabledCalls);

        page.AdminAuth.Current = PageFixture.FreshAuthorization(page.AdminId);
        page.Context.JSInterop
            .Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new MfaReVerificationClientResult(true, false, 0, 3, "ok"));

        page.Cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        var verify = page.Track(page.VerifyMfaAsync());

        await WaitForAsync(() => page.Users.SetEnabledCalls == 1, "the resumed mutation");
        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
        page.Cut.WaitForAssertion(() =>
        {
            Assert.True(page.Button("Disable").HasAttribute("disabled"));
            Assert.True(page.CloseButton.HasAttribute("disabled"));
        });

        await page.Cut.InvokeAsync(() => staleVerified.InvokeAsync());
        Assert.True(page.Button("Disable").HasAttribute("disabled"));
        Assert.True(page.CloseButton.HasAttribute("disabled"));

        page.Users.SetEnabledGate.SetResult();
        await verify;

        page.Cut.WaitForAssertion(() =>
        {
            Assert.False(page.Button("Enable").HasAttribute("disabled"));
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Equal(1, page.Users.SetEnabledCalls);
    }

    [Fact]
    public async Task MfaGate_StaleCancelAfterResumeDoesNotReleaseHeldMutation()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);
        page.Users.SetEnabledGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        await page.Button("Disable").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        var staleCancel = page.Cut
            .FindComponent<SealForge.Web.Components.Pages.Admin.MfaReVerificationModal>()
            .Instance.OnCancelled;

        page.AdminAuth.Current = PageFixture.FreshAuthorization(page.AdminId);
        page.Context.JSInterop
            .Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new MfaReVerificationClientResult(true, false, 0, 3, "ok"));

        page.Cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        var verify = page.Track(page.VerifyMfaAsync());

        await WaitForAsync(() => page.Users.SetEnabledCalls == 1, "the resumed mutation");
        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));

        await page.Cut.InvokeAsync(() => staleCancel.InvokeAsync());

        page.Cut.WaitForAssertion(() =>
        {
            Assert.True(page.Button("Disable").HasAttribute("disabled"));
            Assert.True(page.Button("Make Admin").HasAttribute("disabled"));
            Assert.True(page.CloseButton.HasAttribute("disabled"));
        });

        // A stale cancel must not let a second mutation start while the first is in flight.
        await page.Button("Make Admin").ClickAsync(new MouseEventArgs());
        Assert.Equal(0, page.Users.SetAdminCalls);

        page.Users.SetEnabledGate.SetResult();
        await verify;

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Contains("User disabled successfully.", page.Cut.Markup);
            Assert.False(page.Button("Enable").HasAttribute("disabled"));
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Equal(1, page.Users.SetEnabledCalls);
        Assert.Equal(0, page.Users.SetAdminCalls);
    }

    [Fact]
    public async Task MfaGate_CancelReleasesLockWithoutExecutingAction()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);

        await page.Button("Disable").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.True(page.Button("Disable").HasAttribute("disabled"));
        Assert.True(page.CloseButton.HasAttribute("disabled"));

        await page.Cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Cancel")
            .ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
            Assert.False(page.Button("Disable").HasAttribute("disabled"));
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Equal(0, page.Users.SetEnabledCalls);

        page.AdminAuth.Current = PageFixture.FreshAuthorization(page.AdminId);
        await page.Button("Disable").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            Assert.False(page.Button("Enable").HasAttribute("disabled"));
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Equal(1, page.Users.SetEnabledCalls);
    }

    [Fact]
    public async Task ShowDetails_QueuedWhileMfaGateIsOpenKeepsTargetAndPendingGate()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);

        await page.Button("Disable").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));

        var adminDetails = page.Cut.FindAll("tr")
            .Single(row => row.TextContent.Contains("Admin User", StringComparison.Ordinal))
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details");
        await adminDetails.ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            var details = page.Cut.Find("[role='dialog'][aria-label='User Details']");
            Assert.Contains("Target User", details.TextContent);
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
            Assert.True(page.Button("Disable").HasAttribute("disabled"));
            Assert.True(page.CloseButton.HasAttribute("disabled"));
        });

        await page.Cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Cancel")
            .ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
            Assert.False(page.Button("Disable").HasAttribute("disabled"));
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Equal(0, page.Users.SetEnabledCalls);
    }

    [Fact]
    public async Task ConfirmMfaAction_LocksBeforeAuthAwaitAndExecutesOnce()
    {
        await using var page = await PageFixture.CreateAsync();
        var stampBefore = await page.TargetSecurityStampAsync();
        await page.OpenMfaTabAsync();

        await page.Button("Reset MFA").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Contains("Confirm Reset MFA", page.Cut.Markup));

        var ensureFreshGate = page.AdminAuth.GateNextCall();
        var executeGate = page.AdminAuth.GateNextCall();
        var confirm = page.Cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Confirm");
        var click = page.Track(confirm.ClickAsync(new MouseEventArgs()));

        await WaitForAsync(() => page.AdminAuth.CallCount == 1, "the confirmation authorization read");
        page.Cut.WaitForAssertion(() =>
        {
            Assert.True(page.Button("Reset MFA").HasAttribute("disabled"));
            Assert.True(page.CloseButton.HasAttribute("disabled"));
        });

        // A queued second invocation must not start another reset.
        await page.Button("Reset MFA").ClickAsync(new MouseEventArgs());
        Assert.Equal(1, page.AdminAuth.CallCount);

        ensureFreshGate.SetResult();
        await WaitForAsync(() => page.AdminAuth.CallCount == 2, "the execution authorization read");
        page.Cut.WaitForAssertion(() =>
            Assert.True(page.Button("Reset MFA").HasAttribute("disabled")));

        executeGate.SetResult();
        await click;

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Contains("MFA was reset successfully", page.Cut.Markup);
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Single(page.Audit.AuditRecords,
            record => record.EventType == AuditEventTypes.MfaResetSucceeded);
        Assert.False(await page.IsMfaEnrolledAsync());
        Assert.NotEqual(stampBefore, await page.TargetSecurityStampAsync());
    }

    [Fact]
    public async Task ConfirmMfaAction_ResumeExecutesOnceAndKeepsLockAfterModalHides()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);
        await page.OpenMfaTabAsync();

        await page.Button("Reset MFA").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Contains("Confirm Reset MFA", page.Cut.Markup));
        await page.Button("Confirm").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.True(page.Button("Reset MFA").HasAttribute("disabled"));
        Assert.True(page.CloseButton.HasAttribute("disabled"));
        Assert.Empty(page.Audit.AuditRecords);

        page.AdminAuth.Current = PageFixture.FreshAuthorization(page.AdminId);
        var executeGate = page.AdminAuth.GateNextCall();
        page.Context.JSInterop
            .Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new MfaReVerificationClientResult(true, false, 0, 3, "ok"));

        page.Cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        var verify = page.Track(page.VerifyMfaAsync());

        await WaitForAsync(() => page.AdminAuth.CallCount == 2, "the resumed execution authorization read");
        Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
        page.Cut.WaitForAssertion(() =>
        {
            Assert.True(page.Button("Reset MFA").HasAttribute("disabled"));
            Assert.True(page.CloseButton.HasAttribute("disabled"));
        });

        executeGate.SetResult();
        await verify;

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Contains("MFA was reset successfully", page.Cut.Markup);
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Single(page.Audit.AuditRecords,
            record => record.EventType == AuditEventTypes.MfaResetSucceeded);
        Assert.False(await page.IsMfaEnrolledAsync());
    }

    [Fact]
    public async Task ConfirmMfaAction_MfaCancelReleasesWithoutMutation()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);
        await page.OpenMfaTabAsync();

        await page.Button("Reset MFA").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Contains("Confirm Reset MFA", page.Cut.Markup));
        await page.Button("Confirm").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        await page.Cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Cancel")
            .ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
        {
            Assert.Empty(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
            Assert.False(page.Button("Reset MFA").HasAttribute("disabled"));
            Assert.False(page.CloseButton.HasAttribute("disabled"));
        });
        Assert.Empty(page.Audit.AuditRecords);
        Assert.True(await page.IsMfaEnrolledAsync());

        page.AdminAuth.Current = PageFixture.FreshAuthorization(page.AdminId);
        await page.Button("Reset MFA").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Contains("Confirm Reset MFA", page.Cut.Markup));
        await page.Button("Confirm").ClickAsync(new MouseEventArgs());

        page.Cut.WaitForAssertion(() =>
            Assert.Contains("MFA was reset successfully", page.Cut.Markup));
        Assert.Single(page.Audit.AuditRecords,
            record => record.EventType == AuditEventTypes.MfaResetSucceeded);
        Assert.False(await page.IsMfaEnrolledAsync());
    }

    [Fact]
    public async Task MfaGate_TerminationDoesNotExecuteThePendingAction()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false);

        await page.Button("Disable").ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));

        page.Context.JSInterop
            .Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new MfaReVerificationClientResult(false, true, 3, 0, "Too many attempts."));
        page.Cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        await page.VerifyMfaAsync();

        Assert.Equal(0, page.Users.SetEnabledCalls);
        Assert.Equal(1, page.AdminAuth.CallCount);
    }

    [Fact]
    public async Task CreateUser_MfaResumeStillRunsPendingCreation()
    {
        await using var page = await PageFixture.CreateAsync(freshMfa: false, openDetails: false);

        var createButton = page.Cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create");
        Assert.Equal("Create", createButton.TextContent.Trim());
        await createButton.ClickAsync(new MouseEventArgs());
        page.Cut.WaitForAssertion(() => Assert.Contains("Initial Password", page.Cut.Markup));

        page.FieldInput("Display Name").Input("New User");
        page.FieldInput("Username").Input("new-user@example.com");

        await page.Track(page.Cut.InvokeAsync(() =>
        {
            var createDialog = page.Cut.Find("[role='dialog'][aria-label='Create User']");
            var submit = createDialog.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Create");
            return submit.ClickAsync(new MouseEventArgs());
        }));

        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.Equal(0, page.Users.CreateUserCalls);

        page.AdminAuth.Current = PageFixture.FreshAuthorization(page.AdminId);
        page.Context.JSInterop
            .Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new MfaReVerificationClientResult(true, false, 0, 3, "ok"));

        page.Cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        await page.VerifyMfaAsync();

        page.Cut.WaitForAssertion(() =>
        {
            Assert.DoesNotContain("Initial Password", page.Cut.Markup);
            Assert.Contains("User created successfully.", page.Cut.Markup);
        });
        Assert.Equal(1, page.Users.CreateUserCalls);
    }

    [Fact]
    public async Task CreateUser_GeneratedPasswordDialogOwnsCreationMessage()
    {
        await using var page = await PageFixture.CreateAsync(openDetails: false);
        page.Users.CreateResult = UserManagementResult.Success(true) with
        {
            InitialPassword = Guid.NewGuid().ToString("N")
        };

        await page.Track(page.Cut.InvokeAsync(() => page.Cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create")
            .ClickAsync(new MouseEventArgs())));
        page.FieldInput("Display Name").Input("New User");
        page.FieldInput("Username").Input("new-user@example.com");

        await page.Track(page.Cut.InvokeAsync(() =>
        {
            var createDialog = page.Cut.Find("[role='dialog'][aria-label='Create User']");
            return createDialog.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Create")
                .ClickAsync(new MouseEventArgs());
        }));

        page.Cut.WaitForAssertion(() =>
            Assert.Single(page.Cut.FindAll("[role='dialog'][aria-label='User Created']")));
        var passwordDialog = page.Cut.Find("[role='dialog'][aria-label='User Created']");
        Assert.Contains("User created successfully.", passwordDialog.TextContent);
        Assert.Single(page.Cut.FindAll(".mud-alert"),
            alert => alert.TextContent.Contains("User created successfully.", StringComparison.Ordinal));
    }

    private static async Task WaitForAsync(Func<bool> condition, string description)
    {
        var deadline = DateTime.UtcNow + WaitTimeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
                throw new TimeoutException($"Timed out waiting for {description}.");

            await Task.Delay(10);
        }
    }

    private sealed class PageFixture : IAsyncDisposable
    {
        private PageFixture()
        {
        }

        public BunitContext Context { get; private init; } = null!;
        public DbContextOptions<SealForgeDbContext> DbOptions { get; set; } = null!;
        public GatedAdminAuthorizationService AdminAuth { get; } = new();
        public GatedUserManagementService Users { get; } = new();
        public UiAuditService Audit { get; } = new();
        public RecordingNavigation Navigation { get; } = new();
        public Guid AdminId { get; private set; }
        public Guid TargetId { get; private set; }
        public IRenderedComponent<UsersPage> Cut { get; private set; } = null!;
        public IElement CloseButton => Cut.Find("button[aria-label='Close user details']");
        private readonly List<Task> _pendingClicks = new();

        public static async Task<PageFixture> CreateAsync(
            bool freshMfa = true,
            bool enrolled = true,
            bool seedLocalIdentity = true,
            bool openDetails = true)
        {
            var fixture = new PageFixture
            {
                Context = UiRenderTestHelpers.CreateContext()
            };
            UiRenderTestHelpers.SetUser(fixture.Context, isAdmin: true);
            fixture.DbOptions = UiRenderTestHelpers.AddDatabase(fixture.Context);
            UiRenderTestHelpers.AddHttpContext(
                fixture.Context,
                new ClaimsPrincipal(new ClaimsIdentity("Test")));

            Guid adminId;
            Guid targetId;
            await using (var db = new SealForgeDbContext(fixture.DbOptions))
            {
                var admin = new User("Admin User", isAdmin: true);
                var target = new User("Target User");
                var mfaState = new MfaState(target.Id);
                if (enrolled)
                    mfaState.MarkEnrolled("protected-totp-data");

                if (seedLocalIdentity)
                {
                    var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
                    db.AuthRealms.Add(realm);
                    admin.AddIdentity(new UserIdentity("admin-user", realm, "password-hash"));
                    target.AddIdentity(new UserIdentity("target-user", realm, "password-hash"));
                }
                else
                {
                    var realm = new AuthRealm("Directory", AuthRealmProviderType.Ldap);
                    db.AuthRealms.Add(realm);
                    target.AddIdentity(new UserIdentity("target-user", realm, "CN=Target,DC=corp,DC=test", isLdap: true));
                }

                db.Users.Add(admin);
                db.Users.Add(target);
                db.MfaStates.Add(mfaState);
                await db.SaveChangesAsync();
                adminId = admin.Id;
                targetId = target.Id;
            }

            fixture.AdminId = adminId;
            fixture.TargetId = targetId;
            fixture.AdminAuth.Current = freshMfa
                ? FreshAuthorization(adminId)
                : new AdminActionAuthorization
                {
                    IsAdmin = true,
                    IsMfaAuthenticated = true,
                    IsMfaFresh = false,
                    AdminUserId = adminId.ToString()
                };
            fixture.Users.SetEnabledEffect = (id, enabled) => fixture.SetEnabledAsync(id, enabled);
            fixture.Users.SetAdminEffect = (id, isAdmin) => fixture.SetAdminAsync(id, isAdmin);
            fixture.Users.DeleteEffect = async id =>
            {
                await using var db = new SealForgeDbContext(fixture.DbOptions);
                return await fixture.ManagementService(db).DeleteAsync(id);
            };
            fixture.Users.ResetMfaEffect = async id =>
            {
                await using var db = new SealForgeDbContext(fixture.DbOptions);
                return await fixture.ManagementService(db).ResetMfaAsync(id);
            };
            fixture.Context.Services.Add(ServiceDescriptor.Singleton<IAdminActionAuthorizationService>(fixture.AdminAuth));
            fixture.Context.Services.Add(ServiceDescriptor.Singleton<IUserManagementService>(fixture.Users));
            fixture.Context.Services.Add(ServiceDescriptor.Singleton<IAuditService>(fixture.Audit));
            fixture.Context.Services.Add(ServiceDescriptor.Singleton<NavigationManager>(fixture.Navigation));
            fixture.Context.Services.Add(ServiceDescriptor.Scoped<AdminPasswordResetService, AdminPasswordResetService>());
            fixture.Context.Services.Add(ServiceDescriptor.Singleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter()));

            fixture.Cut = fixture.Context.Render<UsersPage>();
            fixture.Cut.WaitForAssertion(() => Assert.Contains("Target User", fixture.Cut.Markup));
            if (openDetails)
                await fixture.OpenTargetDetailsAsync();

            fixture.AdminAuth.ResetCallCount();
            return fixture;
        }

        private AdminUserManagementService ManagementService(SealForgeDbContext db) =>
            new(db, new StubAdminActionAuthorizationService(AdminAuth.Current),
                new StubSessionAuthorizationGuard(), Audit, new StubSessionActivityStore(),
                new TestDatabaseLockService());

        public static AdminActionAuthorization FreshAuthorization(Guid adminId) => new()
        {
            IsAdmin = true,
            IsMfaAuthenticated = true,
            IsMfaFresh = true,
            AdminUserId = adminId.ToString()
        };

        public IElement Button(string text) =>
            Cut.FindAll("button").Single(button => button.TextContent.Trim() == text);

        public IElement DeleteConfirmButton => Cut
            .Find("[role='dialog'][aria-label='Delete User']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Delete");

        public IElement FieldInput(string label) => Cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label == label)
            .Find("input");

        public IElement EditFieldInput(string labelPrefix) => Cut.FindComponents<MudTextField<string>>()
            .Single(field => field.Instance.Label?.StartsWith(labelPrefix, StringComparison.Ordinal) == true)
            .Find("input");

        public Task VerifyMfaAsync() => Cut.InvokeAsync(() =>
        {
            // Exercise the real handler, not DOM bubbling through an overlay
            // that successful verification deliberately removes.
            var button = Cut.FindComponent<SealForge.Web.Components.Pages.Admin.MfaReVerificationModal>()
                .FindComponents<MudButton>()
                .Single(component => component.Find(".mud-button-label").TextContent.Trim() == "Verify")
                .Instance;
            return button.OnClick.InvokeAsync(new MouseEventArgs());
        });

        public Task Track(Task task)
        {
            _pendingClicks.Add(task);
            return task;
        }

        public async Task OpenMfaTabAsync()
        {
            await Cut.FindAll(".mud-tab")
                .Single(tab => tab.TextContent.Contains("Password & MFA", StringComparison.Ordinal))
                .ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() => Assert.Contains("Reset MFA", Cut.Markup));
        }

        public async Task OpenUserInfoTabAsync()
        {
            await Cut.FindAll(".mud-tab")
                .Single(tab => tab.TextContent.Contains("User Info", StringComparison.Ordinal))
                .ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() => Assert.Contains(
                Cut.FindAll("button"), button => button.TextContent.Trim() == "Edit"));
        }

        public async Task OpenOwnDetailsAsync()
        {
            var ownRow = Cut.FindAll("tr")
                .Single(row => row.TextContent.Contains("Admin User", StringComparison.Ordinal));
            await ownRow.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Details")
                .ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() => Assert.Contains("User Info", Cut.Markup));
            Assert.Single(Cut.FindAll("[role='dialog'][aria-label^='User Details']"));
        }

        public async Task<int> CountResetCodesAsync()
        {
            await using var db = new SealForgeDbContext(DbOptions);
            return await db.PasswordResetCodes.CountAsync();
        }

        public async Task<bool> IsMfaEnrolledAsync()
        {
            await using var db = new SealForgeDbContext(DbOptions);
            return (await db.MfaStates.SingleAsync(state => state.UserId == TargetId)).Enrolled;
        }

        public async Task<bool> IsAdminMfaEnrolledAsync()
        {
            await using var db = new SealForgeDbContext(DbOptions);
            return (await db.MfaStates.SingleAsync(state => state.UserId == AdminId)).Enrolled;
        }

        public async Task<string> TargetSecurityStampAsync()
        {
            await using var db = new SealForgeDbContext(DbOptions);
            return (await db.Users.SingleAsync(user => user.Id == TargetId)).SecurityStamp;
        }

        public async ValueTask DisposeAsync()
        {
            AdminAuth.ReleaseAll();
            Users.ReleaseAll();
            foreach (var pending in _pendingClicks)
            {
                try
                {
                    await pending.WaitAsync(TimeSpan.FromSeconds(5));
                }
                catch (TimeoutException)
                {
                }
            }

            await Context.DisposeAsync();
        }

        private async Task SetEnabledAsync(Guid userId, bool enabled)
        {
            await using var db = new SealForgeDbContext(DbOptions);
            var user = await db.Users.SingleAsync(candidate => candidate.Id == userId);
            if (enabled)
                user.Enable();
            else
                user.Disable();

            await db.SaveChangesAsync();
        }

        private async Task SetAdminAsync(Guid userId, bool isAdmin)
        {
            await using var db = new SealForgeDbContext(DbOptions);
            var user = await db.Users.SingleAsync(candidate => candidate.Id == userId);
            user.SetIsAdmin(isAdmin);
            await db.SaveChangesAsync();
        }

        private async Task OpenTargetDetailsAsync()
        {
            var details = Cut.FindAll("button")
                .Where(button => button.TextContent.Trim() == "Details")
                .ToList();
            await details[^1].ClickAsync(new MouseEventArgs());
            Cut.WaitForAssertion(() => Assert.Contains("User Info", Cut.Markup));
            Assert.Single(Cut.FindAll("[role='dialog'][aria-label^='User Details']"));
        }
    }

    private sealed class RecordingNavigation : NavigationManager
    {
        public List<string> Requests { get; } = [];

        public RecordingNavigation() => Initialize("http://localhost/", "http://localhost/admin/users");

        protected override void NavigateToCore(string uri, bool forceLoad) => Requests.Add(uri);
    }

    private sealed class GatedAdminAuthorizationService : IAdminActionAuthorizationService
    {
        private readonly Queue<TaskCompletionSource> _gates = new();
        private readonly List<TaskCompletionSource> _allGates = new();
        private int _callCount;

        public AdminActionAuthorization Current { get; set; } =
            PageFixture.FreshAuthorization(Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"));

        public int CallCount => Volatile.Read(ref _callCount);
        public void ResetCallCount() => Volatile.Write(ref _callCount, 0);

        public TaskCompletionSource GateNextCall()
        {
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _gates.Enqueue(gate);
            _allGates.Add(gate);
            return gate;
        }

        public void ReleaseAll()
        {
            foreach (var gate in _allGates)
                gate.TrySetResult();
        }

        public async Task<AdminActionAuthorization> GetCurrentAsync()
        {
            Interlocked.Increment(ref _callCount);
            if (_gates.Count > 0)
                await _gates.Dequeue().Task;

            return Current;
        }
    }

    private sealed class GatedUserManagementService : IUserManagementService
    {
        private int _setEnabledCalls;
        private int _setAdminCalls;
        private int _createUserCalls;
        private int _updateUserCalls;
        public int DeleteCalls { get; private set; }
        public Func<Guid, Task<UserManagementResult>> DeleteEffect { get; set; } = null!;
        public Func<Guid, Task<UserManagementResult>> ResetMfaEffect { get; set; } = null!;

        public Task<UserManagementResult> DeleteAsync(Guid targetUserId, CancellationToken cancellationToken = default)
        {
            DeleteCalls++;
            return DeleteEffect(targetUserId);
        }

        public Task<UserManagementResult> ResetMfaAsync(Guid targetUserId, CancellationToken cancellationToken = default)
            => ResetMfaEffect(targetUserId);

        public TaskCompletionSource? SetEnabledGate { get; set; }
        public TaskCompletionSource? SetAdminGate { get; set; }
        public TaskCompletionSource? UpdateUserGate { get; set; }
        public Func<Guid, string, string?, Task>? UpdateUserEffect { get; set; }
        public UserManagementResult SetEnabledResult { get; set; } = UserManagementResult.Success(true);
        public UserManagementResult SetAdminResult { get; set; } = UserManagementResult.Success(true);
        public UserManagementResult CreateResult { get; set; } = UserManagementResult.Success(true);
        public UserManagementResult UpdateResult { get; set; } = UserManagementResult.Success(true);
        public Func<Guid, bool, Task>? SetEnabledEffect { get; set; }
        public Func<Guid, bool, Task>? SetAdminEffect { get; set; }

        public int SetEnabledCalls => Volatile.Read(ref _setEnabledCalls);
        public int SetAdminCalls => Volatile.Read(ref _setAdminCalls);
        public int CreateUserCalls => Volatile.Read(ref _createUserCalls);
        public int UpdateUserCalls => Volatile.Read(ref _updateUserCalls);

        public void ReleaseAll()
        {
            SetEnabledGate?.TrySetResult();
            SetAdminGate?.TrySetResult();
            UpdateUserGate?.TrySetResult();
        }

        public async Task<UserManagementResult> SetEnabledAsync(
            Guid targetUserId,
            bool enabled,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _setEnabledCalls);
            if (SetEnabledGate is not null)
                await SetEnabledGate.Task;
            if (SetEnabledResult.Succeeded && SetEnabledResult.Changed && SetEnabledEffect is not null)
                await SetEnabledEffect(targetUserId, enabled);

            return SetEnabledResult;
        }

        public async Task<UserManagementResult> SetAdminRoleAsync(
            Guid targetUserId,
            bool isAdmin,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _setAdminCalls);
            if (SetAdminGate is not null)
                await SetAdminGate.Task;
            if (SetAdminResult.Succeeded && SetAdminResult.Changed && SetAdminEffect is not null)
                await SetAdminEffect(targetUserId, isAdmin);

            return SetAdminResult;
        }

        public async Task<UserManagementResult> UpdateUserAsync(
            Guid targetUserId,
            string displayName,
            string? username,
            bool refreshLdapIdentity = false,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _updateUserCalls);
            if (UpdateUserGate is not null)
                await UpdateUserGate.Task;
            if (UpdateResult.Succeeded && UpdateResult.Changed && UpdateUserEffect is not null)
                await UpdateUserEffect(targetUserId, displayName, username);
            return UpdateResult;
        }

        public Task<UserManagementResult> CreateUserAsync(
            string displayName,
            string username,
            string? initialPassword,
            bool isAdmin,
            Guid realmId,
            string? distinguishedName = null,
            CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _createUserCalls);
            return Task.FromResult(CreateResult);
        }
    }
}
