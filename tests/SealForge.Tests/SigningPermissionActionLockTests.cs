using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using MudBlazor.Extensions;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Components.Shared;
using SealForge.Web.Services;
using AssignmentsPage = SealForge.Web.Components.Pages.Admin.SigningAssignments.Index;

namespace SealForge.Tests;

public sealed class SigningPermissionActionLockTests
{
    [Fact]
    public async Task SaveAssignment_HoldsSaveAndCancelThroughAuthAndService_AndRejectsQueuedCallback()
    {
        var fixture = CreateFixture();
        fixture.Authorization.Gate = new TaskCompletionSource();
        fixture.Assignments.Gate = new TaskCompletionSource();

        await using var context = fixture.Context;
        var cut = context.Render<AssignmentsPage>();
        await OpenDialog(cut, fixture.UserId, fixture.CertificateId);
        var staleCancel = cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Cancel").Instance.OnClick;

        var saveClick = FindSaveButton(cut).ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
        {
            Assert.True(FindSaveButton(cut).HasAttribute("disabled"));
            Assert.True(FindCancelButton(cut).HasAttribute("disabled"));
            Assert.True(FindCloseButton(cut).HasAttribute("disabled"));
        });

        // A click queued before the first render must not start a second save.
        FindSaveButton(cut).Click();

        fixture.Authorization.Gate.SetResult();
        await fixture.Assignments.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() =>
        {
            Assert.True(FindSaveButton(cut).HasAttribute("disabled"));
            Assert.True(FindCancelButton(cut).HasAttribute("disabled"));
        });

        fixture.Assignments.Gate.SetResult();
        await saveClick;

        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']")));
        cut.WaitForAssertion(() => Assert.Contains("Permission granted successfully.", cut.Markup));
        await cut.InvokeAsync(() => staleCancel.InvokeAsync(new MouseEventArgs()));
        Assert.Contains("Permission granted successfully.", cut.Markup);
        Assert.Equal(1, fixture.Assignments.CreateCalls);
    }

    [Fact]
    public async Task SaveAssignment_MfaCancelReleasesTheLockAndRetryCreatesOnce()
    {
        var fixture = CreateFixture();
        fixture.Authorization.Current = NonFreshAuthorization();

        await using var context = fixture.Context;
        var cut = context.Render<AssignmentsPage>();
        await OpenDialog(cut, fixture.UserId, fixture.CertificateId);

        await FindSaveButton(cut).ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.True(FindSaveButton(cut).HasAttribute("disabled"));
        Assert.True(FindCancelButton(cut).HasAttribute("disabled"));

        await FindMfaButton(cut, "Cancel").ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        Assert.False(FindSaveButton(cut).HasAttribute("disabled"));
        Assert.False(FindCancelButton(cut).HasAttribute("disabled"));

        fixture.Authorization.Current = FreshAuthorization();
        await FindSaveButton(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']")));
        Assert.Equal(1, fixture.Assignments.CreateCalls);
    }

    [Fact]
    public async Task SaveAssignment_MfaVerifiedResumeOwnsTheLockWhileTheModalIsHidden()
    {
        var fixture = CreateFixture();
        fixture.Authorization.Current = NonFreshAuthorization();
        fixture.Context.JSInterop
            .Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new MfaReVerificationClientResult(true, false, 1, 1, "ok"));

        await using var context = fixture.Context;
        var cut = context.Render<AssignmentsPage>();
        await OpenDialog(cut, fixture.UserId, fixture.CertificateId);
        await FindSaveButton(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        fixture.Authorization.Current = FreshAuthorization();
        fixture.Assignments.Gate = new TaskCompletionSource();
        fixture.Assignments.Entered = new TaskCompletionSource();

        cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        var verifyClick = FindMfaButton(cut, "Verify").ClickAsync(new MouseEventArgs());
        await fixture.Assignments.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='MFA verification']"));
        cut.WaitForAssertion(() =>
        {
            Assert.True(FindSaveButton(cut).HasAttribute("disabled"));
            Assert.True(FindCancelButton(cut).HasAttribute("disabled"));
        });

        fixture.Assignments.Gate.SetResult();
        await verifyClick;

        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']")));
        Assert.Equal(1, fixture.Assignments.CreateCalls);
        Assert.False(cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create").HasAttribute("disabled"));
    }

    [Fact]
    public async Task SaveAssignment_StaleMfaCancelDoesNotReleaseHeldCreate()
    {
        var fixture = CreateFixture();
        fixture.Authorization.Current = NonFreshAuthorization();
        fixture.Context.JSInterop
            .Setup<MfaReVerificationClientResult>("SealForge.mfaReverify", _ => true)
            .SetResult(new MfaReVerificationClientResult(true, false, 1, 1, "ok"));

        await using var context = fixture.Context;
        var cut = context.Render<AssignmentsPage>();
        await OpenDialog(cut, fixture.UserId, fixture.CertificateId);
        await FindSaveButton(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='MFA verification']")));
        var staleCancel = cut
            .FindComponent<SealForge.Web.Components.Pages.Admin.MfaReVerificationModal>()
            .Instance.OnCancelled;

        fixture.Authorization.Current = FreshAuthorization();
        fixture.Assignments.Gate = new TaskCompletionSource();
        fixture.Assignments.Entered = new TaskCompletionSource();

        cut.Find("[role='dialog'][aria-label='MFA verification'] input").Input("123456");
        var verifyClick = FindMfaButton(cut, "Verify").ClickAsync(new MouseEventArgs());
        await fixture.Assignments.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='MFA verification']"));

        await cut.InvokeAsync(() => staleCancel.InvokeAsync());

        cut.WaitForAssertion(() =>
        {
            Assert.True(FindSaveButton(cut).HasAttribute("disabled"));
            Assert.True(FindCancelButton(cut).HasAttribute("disabled"));
        });

        // A stale cancel must not let a second save start while the first is held.
        FindSaveButton(cut).Click();

        fixture.Assignments.Gate.SetResult();
        await verifyClick;

        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']")));
        Assert.Equal(1, fixture.Assignments.CreateCalls);
    }

    [Fact]
    public async Task SaveAssignment_FailureReleasesTheLockAndKeepsTheDialogRetryable()
    {
        var fixture = CreateFixture();
        fixture.Assignments.Result = SigningAssignmentManagementResult.Failure("Permission name is already used.");

        await using var context = fixture.Context;
        var cut = context.Render<AssignmentsPage>();
        await OpenDialog(cut, fixture.UserId, fixture.CertificateId);
        await FindSaveButton(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("Permission name is already used.", cut.Markup));
        Assert.Single(cut.FindAll("[role='dialog'][aria-label$='Permission']"));
        var dialog = cut.Find("[role='dialog'][aria-label$='Permission']");
        Assert.Contains("Permission name is already used.", dialog.TextContent);
        Assert.Single(cut.FindAll(".mud-alert"),
            alert => alert.TextContent.Contains("Permission name is already used.", StringComparison.Ordinal));
        Assert.False(FindSaveButton(cut).HasAttribute("disabled"));
        Assert.False(FindCancelButton(cut).HasAttribute("disabled"));

        fixture.Assignments.Result = SigningAssignmentManagementResult.Success(Guid.NewGuid(), true);
        await FindSaveButton(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']")));
        Assert.Equal(2, fixture.Assignments.CreateCalls);
    }

    [Fact]
    public async Task CancelAssignment_AfterFailure_DoesNotShowModalErrorOnPage()
    {
        var fixture = CreateFixture();
        fixture.Assignments.Result = SigningAssignmentManagementResult.Failure("Permission name is already used.");

        await using var context = fixture.Context;
        var cut = context.Render<AssignmentsPage>();
        await OpenDialog(cut, fixture.UserId, fixture.CertificateId);
        await cut.InvokeAsync(() => FindSaveButton(cut).ClickAsync(new MouseEventArgs()));

        cut.WaitForAssertion(() =>
            Assert.Contains("Permission name is already used.",
                cut.Find("[role='dialog'][aria-label$='Permission']").TextContent));
        await cut.InvokeAsync(() => FindCancelButton(cut).ClickAsync(new MouseEventArgs()));

        Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']"));
        Assert.DoesNotContain("Permission name is already used.", cut.Markup);
    }

    [Fact]
    public async Task SetAssignmentEnabled_HoldsEditActionsAndRejectsQueuedCallback()
    {
        var fixture = CreateFixture();
        fixture.Assignments.Gate = new TaskCompletionSource();

        await using var context = fixture.Context;
        var cut = context.Render<AssignmentsPage>();
        await OpenEditDialog(cut, fixture.AssignmentId);
        var disableButton = FindDialogButton(cut, "Disable");
        var staleToggle = cut.FindComponents<MudButton>()
            .Single(button => button.Find("button").TextContent.Trim() == "Disable")
            .Instance.OnClick;

        await disableButton.ClickAsync(new MouseEventArgs());
        var disableClick = cut.Find("[role='dialog'][aria-label='Disable Permission']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Disable")
            .ClickAsync(new MouseEventArgs());
        await fixture.Assignments.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() =>
        {
            Assert.True(FindDialogButton(cut, "Disable").HasAttribute("disabled"));
            Assert.True(FindSaveButton(cut).HasAttribute("disabled"));
            Assert.True(FindCancelButton(cut).HasAttribute("disabled"));
            Assert.True(FindCloseButton(cut).HasAttribute("disabled"));
        });

        await cut.InvokeAsync(() => staleToggle.InvokeAsync(new MouseEventArgs()));
        Assert.Equal(1, fixture.Assignments.SetEnabledCalls);
        Assert.False(fixture.Assignments.LastEnabled);

        fixture.Assignments.Gate.SetResult();
        await disableClick;

        cut.WaitForAssertion(() => Assert.Contains("Enable", FindEditDialog(cut).TextContent));
        Assert.Equal(1, fixture.Assignments.SetEnabledCalls);
    }

    [Fact]
    public async Task DeleteAssignment_RequiresConfirmationAndHoldsEditActionsUntilComplete()
    {
        var fixture = CreateFixture();
        fixture.Assignments.Gate = new TaskCompletionSource();

        await using var context = fixture.Context;
        var cut = context.Render<AssignmentsPage>();
        await OpenEditDialog(cut, fixture.AssignmentId);
        await FindDialogButton(cut, "Delete").ClickAsync(new MouseEventArgs());
        Assert.Equal(0, fixture.Assignments.DeleteCalls);
        Assert.Single(cut.FindAll("[role='dialog'][aria-label='Delete Permission']"));
        Assert.DoesNotContain("Cancel delete", FindEditDialog(cut).TextContent);
        await FindCancelButton(cut).ClickAsync(new MouseEventArgs());
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']"));

        await OpenEditDialog(cut, fixture.AssignmentId);
        Assert.Single(FindEditDialog(cut).QuerySelectorAll("button"),
            button => button.TextContent.Trim() == "Delete");
        await FindDialogButton(cut, "Delete").ClickAsync(new MouseEventArgs());
        var confirmDialog = cut.Find("[role='dialog'][aria-label='Delete Permission']");
        var confirmButton = confirmDialog.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Delete");
        var staleDelete = cut.FindComponent<ConfirmActionDialog>().Instance.OnConfirm;

        var deleteClick = confirmButton.ClickAsync(new MouseEventArgs());
        await fixture.Assignments.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() =>
        {
            Assert.True(FindCancelButton(cut).HasAttribute("disabled"));
            Assert.True(FindCloseButton(cut).HasAttribute("disabled"));
        });

        await cut.InvokeAsync(() => staleDelete.InvokeAsync());
        Assert.Equal(1, fixture.Assignments.DeleteCalls);

        fixture.Assignments.Gate.SetResult();
        await deleteClick;

        cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label$='Permission']")));
        Assert.Equal(1, fixture.Assignments.DeleteCalls);
    }

    private static (BunitContext Context, GatedAdminAuthorizationService Authorization,
        GatedAssignmentService Assignments, Guid UserId, Guid CertificateId, Guid AssignmentId) CreateFixture()
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var user = new User("Action Lock User");
        var assignment = new SigningAssignment("Existing permission");
        assignment.Configure("Existing permission", user.Id, null, certificate.Id, enabled: true);
        using (var db = new SealForgeDbContext(options))
        {
            db.AddRange(token, certificate, user, assignment);
            db.SaveChanges();
        }
        var authorization = new GatedAdminAuthorizationService();
        var assignments = new GatedAssignmentService();
        context.Services.AddSingleton<IAdminActionAuthorizationService>(authorization);
        context.Services.AddSingleton<ISigningAssignmentManagementService>(assignments);
        return (context, authorization, assignments, user.Id, certificate.Id, assignment.Id);
    }

    private static async Task OpenDialog(
        IRenderedComponent<AssignmentsPage> cut,
        Guid userId,
        Guid certificateId)
    {
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"),
            button => button.TextContent.Trim() == "Create"));
        var createButton = cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Create");
        await createButton.ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label$='Permission']")));

        var principalAutocomplete = cut.FindComponents<MudAutocomplete<AssignmentsPage.PrincipalOption>>()
            .Single(component => component.Instance.Label == "User or client *");
        var search = principalAutocomplete.Instance.SearchFunc
            ?? throw new InvalidOperationException("Principal search was not configured.");
        var searchTask = search("Action Lock", CancellationToken.None);
        var principal = Assert.Single(
            searchTask is null ? [] : await searchTask,
            option => option.Id == userId);
        await cut.InvokeAsync(() => principalAutocomplete.Instance.ValueChanged.InvokeAsync(principal));

        var certificateSelect = cut.FindComponents<MudSelect<Guid?>>()
            .Single(component => component.Instance.Label == "Certificate");
        await cut.InvokeAsync(() => certificateSelect.Instance.ValueChanged.InvokeAsync(certificateId));
    }

    private static async Task OpenEditDialog(
        IRenderedComponent<AssignmentsPage> cut,
        Guid assignmentId)
    {
        cut.WaitForAssertion(() => Assert.Contains("Action Lock User", cut.Markup));
        var row = cut.FindAll("tbody tr")
            .Single(item => item.TextContent.Contains("Action Lock User", StringComparison.Ordinal));
        await row.QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() =>
        {
            var idField = cut.FindComponents<MudTextField<string>>()
                .Single(component => component.Instance.Label == "Assignment ID");
            Assert.Equal(assignmentId.ToString(), idField.Instance.GetState(x => x.Value));
        });
    }

    private static AngleSharp.Dom.IElement FindDialogButton(
        IRenderedComponent<AssignmentsPage> cut,
        string text)
        => cut.Find("[role='dialog'][aria-label='Edit Permission']")
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == text);

    private static AngleSharp.Dom.IElement FindEditDialog(IRenderedComponent<AssignmentsPage> cut)
        => cut.Find("[role='dialog'][aria-label='Edit Permission']");

    private static AngleSharp.Dom.IElement FindSaveButton(IRenderedComponent<AssignmentsPage> cut)
        => cut.Find("[role='dialog'][aria-label$='Permission']")
            .QuerySelectorAll(".sf-modal__primary-actions button").Last();

    private static AngleSharp.Dom.IElement FindCancelButton(IRenderedComponent<AssignmentsPage> cut)
        => cut.Find("[role='dialog'][aria-label$='Permission']")
            .QuerySelectorAll("button").Single(button => button.TextContent.Trim() == "Cancel");

    private static AngleSharp.Dom.IElement FindCloseButton(IRenderedComponent<AssignmentsPage> cut)
        => cut.Find("[role='dialog'][aria-label$='Permission']")
            .QuerySelector("button[aria-label='Close signing permission dialog']")!;

    private static AngleSharp.Dom.IElement FindMfaButton(IRenderedComponent<AssignmentsPage> cut, string text)
        => cut.FindAll(".sf-mfa-modal button").Single(button => button.TextContent.Trim() == text);

    private static AdminActionAuthorization FreshAuthorization() => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = true,
        AdminUserId = Guid.NewGuid().ToString()
    };

    private static AdminActionAuthorization NonFreshAuthorization() => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = false,
        AdminUserId = Guid.NewGuid().ToString()
    };

    private sealed class GatedAdminAuthorizationService : IAdminActionAuthorizationService
    {
        public AdminActionAuthorization Current { get; set; } = FreshAuthorization();

        public TaskCompletionSource? Gate { get; set; }

        public Task<AdminActionAuthorization> GetCurrentAsync()
            => Gate is null ? Task.FromResult(Current) : Await(Gate.Task, Current);

        private static async Task<AdminActionAuthorization> Await(Task gate, AdminActionAuthorization result)
        {
            await gate;
            return result;
        }
    }

    private sealed class GatedAssignmentService : ISigningAssignmentManagementService
    {
        public TaskCompletionSource? Gate { get; set; }

        public TaskCompletionSource Entered { get; set; } = new();

        public SigningAssignmentManagementResult Result { get; set; } =
            SigningAssignmentManagementResult.Success(Guid.NewGuid(), true);

        public int CreateCalls { get; private set; }

        public int UpdateCalls { get; private set; }

        public int SetEnabledCalls { get; private set; }

        public bool LastEnabled { get; private set; }

        public int DeleteCalls { get; private set; }

        public Task<SigningAssignmentManagementResult> CreateAsync(
            SigningAssignmentChange change,
            CancellationToken cancellationToken = default)
        {
            CreateCalls++;
            return RunAsync();
        }

        public Task<SigningAssignmentManagementResult> UpdateAsync(
            Guid assignmentId,
            SigningAssignmentChange change,
            CancellationToken cancellationToken = default)
        {
            UpdateCalls++;
            return RunAsync();
        }

        public Task<SigningAssignmentManagementResult> SetEnabledAsync(
            Guid assignmentId,
            bool enabled,
            CancellationToken cancellationToken = default)
        {
            SetEnabledCalls++;
            LastEnabled = enabled;
            return RunAsync();
        }

        public Task<SigningAssignmentManagementResult> DeleteAsync(
            Guid assignmentId,
            CancellationToken cancellationToken = default)
        {
            DeleteCalls++;
            return RunAsync();
        }

        private async Task<SigningAssignmentManagementResult> RunAsync()
        {
            Entered.TrySetResult();
            if (Gate is not null)
                await Gate.Task;
            return Result;
        }
    }
}
