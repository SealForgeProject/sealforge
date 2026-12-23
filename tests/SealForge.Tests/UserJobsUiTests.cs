using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.Forms;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using MudBlazor.Extensions;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Services;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using JobsPage = SealForge.Web.Components.Pages.Jobs;

namespace SealForge.Tests;

public sealed class UserJobsUiTests
{
    private static readonly Guid CurrentUserId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JobsPage_ListsOnlyCurrentUsersInteractiveJobs_EvenForAnAdministrator(bool isAdmin)
    {
        await using var context = CreateContext(isAdmin, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.AddRange(
                CreateJob("my-installer.exe", CurrentUserId),
                CreateJob("other-user.exe", Guid.NewGuid()),
                CreateJob("legacy-unowned.exe", null));
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("my-installer.exe", cut.Find("tbody").TextContent));
        Assert.DoesNotContain("other-user.exe", cut.Markup);
        Assert.DoesNotContain("legacy-unowned.exe", cut.Markup);
        Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Details");
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='New Job']"));
    }

    [Fact]
    public async Task JobsPage_ShowsOwnAndOwnedClientJobs_WithOwnerLabels()
    {
        await using var context = CreateContext(false, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            var token = SigningTestInventory.Token();
            var certificate = SigningTestInventory.Certificate(token);
            var owned = CreateClient("Contoso Build", CurrentUserId);
            var foreign = CreateClient("Foreign Build", Guid.NewGuid());
            var (ownedJob, ownedPermission) = CreateClientJob(
                "client-job", "client-installer.exe", owned, token, certificate);
            var (foreignJob, foreignPermission) = CreateClientJob(
                "foreign-client-job", "foreign-installer.exe", foreign, token, certificate);

            db.AddRange(token, certificate, owned, foreign, ownedPermission, foreignPermission,
                ownedJob, foreignJob, CreateJob("my-installer.exe", CurrentUserId));
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("my-installer.exe", cut.Find("tbody").TextContent));

        var table = cut.Find("tbody").TextContent;
        Assert.Contains("client-installer.exe", table);
        Assert.DoesNotContain("foreign-installer.exe", cut.Markup);
        Assert.Contains("You", table);
        Assert.Contains("Contoso Build", table);
        Assert.Contains("User", table);
        Assert.Contains("Client", table);
    }

    [Fact]
    public async Task JobsPage_HidesDeletedClientJobs_AndSearchesByClientName()
    {
        await using var context = CreateContext(false, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            var token = SigningTestInventory.Token();
            var certificate = SigningTestInventory.Certificate(token);
            var owned = CreateClient("Contoso Build", CurrentUserId);
            var deleted = CreateClient("Deleted Build", CurrentUserId);
            deleted.Delete();
            var (ownedJob, ownedPermission) = CreateClientJob(
                "client-job", "client-installer.exe", owned, token, certificate);
            var (deletedJob, deletedPermission) = CreateClientJob(
                "deleted-client-job", "deleted-installer.exe", deleted, token, certificate);

            db.AddRange(token, certificate, owned, deleted, ownedPermission, deletedPermission,
                ownedJob, deletedJob, CreateJob("my-installer.exe", CurrentUserId));
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("client-installer.exe", cut.Find("tbody").TextContent));
        Assert.DoesNotContain("deleted-installer.exe", cut.Markup);

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        var search = cut.FindComponents<MudTextField<string>>().Single(input => input.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync("Contoso Build"));
        cut.WaitForAssertion(() => Assert.DoesNotContain("my-installer.exe", cut.Find("tbody").TextContent));
        Assert.Contains("client-installer.exe", cut.Markup);
    }

    [Fact]
    public async Task JobsPage_ClientJobDetails_ShowsOwnerAndSanitizedFailureOnly()
    {
        await using var context = CreateContext(false, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            var token = SigningTestInventory.Token();
            var certificate = SigningTestInventory.Certificate(token);
            var owned = CreateClient("Contoso Build", CurrentUserId);
            var (job, permission) = CreateClientJob(
                "client-job", "client-installer.exe", owned, token, certificate);
            job.StartProcessing();
            job.RecordSignFailure("Safe client failure", "Admin-only client detail", "SIGN_TOOL_FAILED");

            db.AddRange(token, certificate, owned, permission, job);
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Details"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Job Details']")));
        var dialog = cut.Find("[role='dialog'][aria-label='Job Details']");
        Assert.Contains("client-installer.exe", dialog.TextContent);
        Assert.Contains("Contoso Build", dialog.TextContent);
        Assert.Contains("Client", dialog.TextContent);
        Assert.Contains("Safe client failure", dialog.TextContent);
        Assert.DoesNotContain("Admin-only client detail", cut.Markup);
        Assert.DoesNotContain(dialog.QuerySelectorAll("button"),
            button => button.TextContent.Trim() == "Download");
    }

    [Fact]
    public async Task JobsPage_ReadyClientJob_ShowsClientOutputNoteWithoutDownload()
    {
        await using var context = CreateContext(false, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            var token = SigningTestInventory.Token();
            var certificate = SigningTestInventory.Certificate(token);
            var owned = CreateClient("Contoso Build", CurrentUserId);
            var (job, permission) = CreateClientJob(
                "client-job", "client-installer.exe", owned, token, certificate);
            job.StartProcessing();
            job.RecordSignSuccess();
            job.RecordTimestampSuccess();
            job.RecordVerifySuccess();
            job.MarkReadyForDownload("client-output");

            db.AddRange(token, certificate, owned, permission, job);
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Details"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Job Details']")));
        var dialog = cut.Find("[role='dialog'][aria-label='Job Details']");
        Assert.Contains("Signed output is available to the API client", dialog.TextContent);
        Assert.DoesNotContain(dialog.QuerySelectorAll("button"),
            button => button.TextContent.Trim() == "Download");
    }

    [Fact]
    public async Task JobsPage_OwnerCancelsOwnedClientJob_FromDetails()
    {
        await using var context = CreateContext(false, out var options);
        Guid jobId;
        using (var db = new SealForgeDbContext(options))
        {
            var token = SigningTestInventory.Token();
            var certificate = SigningTestInventory.Certificate(token);
            var owned = CreateClient("Contoso Build", CurrentUserId);
            var (job, permission) = CreateClientJob(
                "client-job", "client-installer.exe", owned, token, certificate);
            jobId = job.Id;

            db.AddRange(token, certificate, owned, permission, job);
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Details"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("Cancel job", cut.Find("[role='dialog'][aria-label='Job Details']").TextContent));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Cancel job")
            .ClickAsync(new MouseEventArgs());
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Confirm cancellation")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() =>
        {
            using var db = new SealForgeDbContext(options);
            Assert.Equal(SigningJobStatus.Cancelled, db.SigningJobs.Single(job => job.Id == jobId).Status);
        });
    }

    [Fact]
    public async Task JobsPage_TransferredClientJob_ClosesDetailsAsUnavailable()
    {
        await using var context = CreateContext(false, out var options);
        Guid clientId;
        using (var db = new SealForgeDbContext(options))
        {
            var token = SigningTestInventory.Token();
            var certificate = SigningTestInventory.Certificate(token);
            var owned = CreateClient("Contoso Build", CurrentUserId);
            clientId = owned.Id;
            var (job, permission) = CreateClientJob(
                "client-job", "client-installer.exe", owned, token, certificate);

            db.AddRange(token, certificate, owned, permission, job);
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("client-installer.exe", cut.Find("tbody").TextContent));

        using (var db = new SealForgeDbContext(options))
        {
            var client = db.ApiClients.Single(item => item.Id == clientId);
            client.AssignOwner(Guid.NewGuid());
            db.SaveChanges();
        }

        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("This job is no longer available to your account.", cut.Markup));
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='Job Details']"));
    }

    [Fact]
    public async Task JobsPage_FiltersItsOwnList_AndClearsFilters()
    {
        await using var context = CreateContext(false, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            var failed = CreateJob("failed-library.dll", CurrentUserId);
            failed.StartProcessing();
            failed.RecordSignFailure("Test signing failure");
            db.SigningJobs.AddRange(CreateJob("queued-installer.exe", CurrentUserId), failed);
            db.SaveChanges();
        }
        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("queued-installer.exe", cut.Markup));
        Assert.Equal("false", cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .GetAttribute("aria-expanded"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .ClickAsync(new MouseEventArgs());
        Assert.Equal("true", cut.FindAll("button")
            .Single(button => button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal))
            .GetAttribute("aria-expanded"));
        var search = cut.FindComponents<MudTextField<string>>().Single(input => input.Instance.Label == "Search");
        await cut.InvokeAsync(() => search.Instance.ValueChanged.InvokeAsync("failed-library"));
        cut.WaitForAssertion(() => Assert.DoesNotContain("queued-installer.exe", cut.Find("tbody").TextContent));
        Assert.Contains("failed-library.dll", cut.Markup);
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Clear")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("queued-installer.exe", cut.Markup));
    }

    [Fact]
    public async Task JobsPage_DetailsAreReadFromTheOwnerScopedJob_WithoutAdminDiagnostics()
    {
        await using var context = CreateContext(false, out var options);
        var job = CreateJob("failed-library.dll", CurrentUserId);
        job.StartProcessing();
        job.RecordSignFailure("Safe failure reason", "Admin-only diagnostic detail", "SIGN_TOOL_FAILED");
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.Add(job);
            db.SaveChanges();
        }
        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Details"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Job Details']")));
        var dialog = cut.Find("[role='dialog'][aria-label='Job Details']").TextContent;
        Assert.Contains("failed-library.dll", dialog);
        Assert.Contains("Safe failure reason", dialog);
        Assert.Contains("Created", dialog);
        Assert.Contains(job.CreatedAt.ToString("dd/MM/yyyy HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture), dialog);
        var createdField = cut.FindAll(".sf-detail-grid > div")
            .Single(field => field.QuerySelector("span")!.TextContent.Trim() == "Created");
        var completedField = cut.FindAll(".sf-detail-grid > div")
            .Single(field => field.QuerySelector("span")!.TextContent.Trim() == "Completed");
        Assert.DoesNotContain("sf-detail-grid--full", createdField.ClassName ?? string.Empty);
        Assert.DoesNotContain("sf-detail-grid--full", completedField.ClassName ?? string.Empty);
        Assert.True(createdField.NextElementSibling == completedField);
        Assert.DoesNotContain("Admin-only diagnostic detail", cut.Markup);
        var footer = cut.Find("[role='dialog'][aria-label='Job Details'] .sf-modal__footer");
        Assert.Single(footer.QuerySelectorAll(".sf-modal__primary-actions button"),
            button => button.TextContent.Trim() == "Close");
        Assert.Empty(footer.QuerySelectorAll(".sf-modal__secondary-actions"));
    }

    [Fact]
    public async Task JobsPage_ReadyDetailsPlacesCloseBesideDownloadOnTheRightWithoutIcon()
    {
        await using var context = CreateContext(false, out var options);
        var job = new SigningJob("ready-installer.exe", ArtifactType.Exe);
        job.AssignToUser(CurrentUserId);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload("ready-output");
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.Add(job);
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"),
            button => button.TextContent.Trim() == "Details"));
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("[role='dialog'][aria-label='Job Details']")));
        var footer = cut.Find("[role='dialog'][aria-label='Job Details'] .sf-modal__footer");
        var actions = footer.QuerySelector(".sf-modal__primary-actions");
        Assert.NotNull(actions);
        var buttons = actions!.QuerySelectorAll("button, a");
        Assert.Equal(2, buttons.Length);
        Assert.Equal("Close", buttons[0].TextContent.Trim());
        Assert.Equal("Download", buttons[1].TextContent.Trim());
        Assert.Null(buttons[1].QuerySelector("svg"));
    }

    [Fact]
    public async Task JobsPage_RefreshesJobStatusWithoutReopeningTheCreationModal()
    {
        await using var context = CreateContext(false, out var options);
        var job = CreateJob("queued-installer.exe", CurrentUserId);
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.Add(job);
            db.SaveChanges();
        }
        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Queued", cut.Find("tbody").TextContent));
        using (var db = new SealForgeDbContext(options))
        {
            (await db.SigningJobs.SingleAsync()).StartProcessing();
            await db.SaveChangesAsync();
        }
        context.Services.GetRequiredService<ManualPagePollingTimerFactory>().TickAll();
        cut.WaitForAssertion(() => Assert.Contains("Processing", cut.Find("tbody").TextContent));
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='New Job']"));
    }

    [Fact]
    public async Task JobsPage_MissingUserIdentityNeverExposesUnownedHistoricalJobs()
    {
        await using var context = CreateContext(false, out var options, missingIdentity: true);
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.Add(CreateJob("unowned-secret.exe", null));
            db.SaveChanges();
        }
        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("Jobs", cut.Markup));
        Assert.DoesNotContain("unowned-secret.exe", cut.Markup);
    }

    [Fact]
    public async Task JobsPage_DetailsRecheckOwnershipAfterTheListWasRendered()
    {
        await using var context = CreateContext(false, out var options);
        var job = CreateJob("owner-snapshot.exe", CurrentUserId);
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.Add(job);
            db.SaveChanges();
        }
        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Details"));
        using (var db = new SealForgeDbContext(options))
        {
            // Simulate stale UI data without going through the immutable domain API.
            db.Entry(db.SigningJobs.Single()).Property(item => item.UserId).CurrentValue = Guid.NewGuid();
            db.SaveChanges();
        }
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "Details")
            .ClickAsync(new MouseEventArgs());
        cut.WaitForAssertion(() => Assert.Contains("This job is no longer available", cut.Markup));
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='Job Details']"));
        Assert.DoesNotContain("owner-snapshot.exe", cut.Markup);
    }

    [Fact]
    public async Task JobsPage_OwnerCanCancelQueuedJobFromDetails()
    {
        await using var context = CreateContext(false, out var options);
        var job = CreateJob("cancel.exe", CurrentUserId);
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.Add(job);
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Single(cut.FindAll("button"), button => button.TextContent.Trim() == "Details"));
        await cut.FindAll("button").Single(button => button.TextContent.Trim() == "Details").ClickAsync(new MouseEventArgs());
        await cut.FindAll("button").Single(button => button.TextContent.Trim() == "Cancel job").ClickAsync(new MouseEventArgs());
        await cut.FindAll("button").Single(button => button.TextContent.Trim() == "Confirm cancellation").ClickAsync(new MouseEventArgs());

        using var check = new SealForgeDbContext(options);
        Assert.Equal(SigningJobStatus.Cancelled, check.SigningJobs.Single().Status);
        Assert.Contains("Cancelled", cut.Markup);
        Assert.DoesNotContain("Confirm cancellation", cut.Markup);
    }

    [Fact]
    public async Task JobsPage_SubmitsQueuedFilesIndependently_AndShowsSummaryAfterClose()
    {
        await using var context = CreateContext(false, out var options);
        var seed = SeedSigningPermission(context, options, 42);
        var storage = (UiArtifactStorage)context.Services.GetRequiredService<IArtifactStorage>();
        var detector = (UiArtifactTypeDetector)context.Services.GetRequiredService<IArtifactTypeDetector>();
        detector.DetectOverride = (fileName, _, _) => Task.FromResult(
            fileName == "bad-installer.exe"
                ? ArtifactTypeDetectionResult.Unsupported("Synthetic invalid artifact.")
                : ArtifactTypeDetectionResult.Success(ArtifactType.Exe));

        var cut = context.Render<JobsPage>();
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "New")
            .ClickAsync(new MouseEventArgs());
        var permissionSelect = cut.FindComponents<MudSelect<Guid?>>()
            .Single(select => select.Instance.Label == "Signing Permission");
        await cut.InvokeAsync(() => permissionSelect.Instance.SelectOption((Guid?)seed.PermissionId));
        Assert.Equal((Guid?)seed.PermissionId, permissionSelect.Instance.GetState(x => x.Value));
        Assert.Contains(
            $"UI certificate ({seed.CertificateThumbprint})",
            permissionSelect.Find("input").GetAttribute("value"));
        Assert.DoesNotContain("UI permission", cut.Find("[role='dialog'][aria-label='New Job']").TextContent);
        var upload = cut.FindComponent<MudFileUpload<IReadOnlyList<IBrowserFile>>>();
        await cut.InvokeAsync(() => upload.Instance.FilesChanged.InvokeAsync(
            new IBrowserFile[] { new BrowserFile { Size = long.MaxValue } }));
        var requestDialog = cut.Find("[role='dialog'][aria-label='New Job']");
        Assert.Contains("The selected file exceeds the configured upload limit", requestDialog.TextContent);
        Assert.DoesNotContain(requestDialog.QuerySelectorAll(".mud-alert"),
            alert => alert.TextContent.Contains("The selected file exceeds the configured upload limit", StringComparison.Ordinal));

        await cut.InvokeAsync(() => cut.Find("[role='dialog'][aria-label='New Job']")
            .QuerySelectorAll("button").Single(button => button.TextContent.Trim() == "Cancel")
            .ClickAsync(new MouseEventArgs()));
        Assert.DoesNotContain("The selected file exceeds the configured upload limit", cut.Markup);

        await cut.InvokeAsync(() => cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "New")
            .ClickAsync(new MouseEventArgs()));
        permissionSelect = cut.FindComponents<MudSelect<Guid?>>()
            .Single(select => select.Instance.Label == "Signing Permission");
        await cut.InvokeAsync(() => permissionSelect.Instance.SelectOption((Guid?)seed.PermissionId));
        upload = cut.FindComponent<MudFileUpload<IReadOnlyList<IBrowserFile>>>();
        var progressStream = new PausedProgressStream();
        await cut.InvokeAsync(() => upload.Instance.FilesChanged.InvokeAsync(new IBrowserFile[]
        {
            new BrowserFile
            {
                Name = "bad-installer.exe",
                Size = 3,
                ContentStream = progressStream
            },
            new BrowserFile { Name = "signed-installer.exe" },
            new BrowserFile { Name = "another-library.dll" }
        }));
        var queue = cut.Find("[role='dialog'][aria-label='New Job']");
        Assert.Equal(3, queue.QuerySelectorAll(".sf-upload-queue__item").Length);
        Assert.Equal(1, queue.QuerySelectorAll(".sf-upload-queue__item").Count(
            item => item.TextContent.Contains("bad-installer.exe", StringComparison.Ordinal)));
        Assert.Equal(1, queue.QuerySelectorAll(".sf-upload-queue__item").Count(
            item => item.TextContent.Contains("another-library.dll", StringComparison.Ordinal)));
        var submit = cut.FindAll("button")
            .Single(button => button.TextContent.Trim() is "Submit" or "Sign");
        Assert.False(submit.HasAttribute("disabled"));
        var submitTask = submit.ClickAsync(new MouseEventArgs());
        await progressStream.WaitingForFinalChunk.WaitAsync(TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() =>
        {
            var dialog = cut.Find("[role='dialog'][aria-label='New Job']");
            var percent = dialog.QuerySelector(".sf-upload-queue__percent");
            Assert.NotNull(percent);
            Assert.StartsWith("67% (", percent.TextContent.Trim(), StringComparison.Ordinal);
            Assert.Contains(" / 3 bytes)", percent.TextContent, StringComparison.Ordinal);
            Assert.DoesNotContain("bytes of", dialog.TextContent, StringComparison.Ordinal);
        });
        progressStream.ReleaseFinalChunk();
        await submitTask.WaitAsync(TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() => Assert.Contains(
            "2 files queued; 1 file failed. Select failed files again to resubmit.",
            cut.Markup));
        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='New Job']"));
        Assert.Contains("signed-installer.exe", cut.Find("tbody").TextContent);
        Assert.Contains("another-library.dll", cut.Find("tbody").TextContent);
        Assert.Equal(new[] { "artifact-reference" }, storage.DeletedArtifactReferences);
        using (var db = new SealForgeDbContext(options))
        {
            var queued = db.SigningJobs.ToList();
            Assert.Equal(2, queued.Count);
            Assert.All(queued, job =>
            {
                Assert.Equal(SigningJobStatus.Queued, job.Status);
                Assert.Equal(CurrentUserId, job.UserId);
                Assert.Null(job.ApiClientId);
                Assert.NotNull(job.SigningAssignmentId);
            });
        }

        Assert.Empty(cut.FindAll("[role='dialog'][aria-label='New Job']"));
    }

    [Fact]
    public async Task JobsPage_CancellationAfterStorageDeletesUnqueuedInput()
    {
        var context = CreateContext(false, out var options);
        var permissionId = SeedSigningPermission(context, options, 43).PermissionId;
        var storage = (UiArtifactStorage)context.Services.GetRequiredService<IArtifactStorage>();
        var detector = (UiArtifactTypeDetector)context.Services.GetRequiredService<IArtifactTypeDetector>();
        var detectorStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        detector.DetectOverride = async (_, _, cancellationToken) =>
        {
            detectorStarted.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return ArtifactTypeDetectionResult.Success(ArtifactType.Exe);
        };

        var contextDisposed = false;
        try
        {
            var cut = context.Render<JobsPage>();
            await cut.FindAll("button")
                .Single(button => button.TextContent.Trim() == "New")
                .ClickAsync(new MouseEventArgs());
            var permissionSelect = cut.FindComponents<MudSelect<Guid?>>()
                .Single(select => select.Instance.Label == "Signing Permission");
            await cut.InvokeAsync(() => permissionSelect.Instance.ValueChanged.InvokeAsync((Guid?)permissionId));
            var upload = cut.FindComponent<MudFileUpload<IReadOnlyList<IBrowserFile>>>();
            await cut.InvokeAsync(() => upload.Instance.FilesChanged.InvokeAsync(
                new IBrowserFile[] { new BrowserFile() }));
            var submit = cut.FindAll("button")
                .Single(button => button.TextContent.Trim() is "Submit" or "Sign");

            var submitTask = submit.ClickAsync(new MouseEventArgs());
            await detectorStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            contextDisposed = true;
            await context.DisposeAsync();
            await submitTask.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.Equal(new[] { "artifact-reference" }, storage.DeletedArtifactReferences);
            using var db = new SealForgeDbContext(options);
            Assert.Empty(db.SigningJobs);
        }
        finally
        {
            if (!contextDisposed)
                await context.DisposeAsync();
            foreach (var path in storage.PreparedFilePaths)
                if (File.Exists(path))
                    File.Delete(path);
        }
    }

    [Fact]
    public async Task JobsPage_NupkgWizard_InspectsAndSelectsUnsignedInnerFiles()
    {
        await using var context = CreateContext(false, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=UI nupkg fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.3") }, true));
            using var publicCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            var token = new RegisteredToken(44, "/usr/lib/pkcs11/ui-nupkg.so", "UI nupkg token", "UI-003", "Test vendor");
            var certificate = new TokenCertificate(token.Id, "UI nupkg certificate", publicCertificate.RawData, "eeff");
            var permission = new SigningAssignment("UI nupkg permission");
            permission.Configure("UI nupkg permission", CurrentUserId, null, certificate.Id, true);
            db.RegisteredTokens.Add(token);
            db.TokenCertificates.Add(certificate);
            db.SigningAssignments.Add(permission);
            db.SaveChanges();
            context.Services.AddSingleton<ISigningPermissionAuthorizationService>(new UiSigningPermissionAuthorizationService
            {
                Decision = new SigningPermissionDecision(permission, certificate)
            });
        }

        var root = Directory.CreateTempSubdirectory("ui-nupkg-wizard-");
        try
        {
            var package = NupkgFixture.WritePackage(root.FullName,
                ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
                ("tools/wix.exe", NupkgFixture.PortableExecutable(withSignature: true)));
            var storage = (UiArtifactStorage)context.Services.GetRequiredService<IArtifactStorage>();
            storage.ProcessingPathOverride = package;

            var cut = context.Render<JobsPage>();
            await cut.FindAll("button")
                .Single(button => button.TextContent.Trim() == "New")
                .ClickAsync(new MouseEventArgs());
            var permissionSelect = cut.FindComponents<MudSelect<Guid?>>()
                .Single(select => select.Instance.Label == "Signing Permission");
            using (var db = new SealForgeDbContext(options))
                await cut.InvokeAsync(() => permissionSelect.Instance.ValueChanged.InvokeAsync((Guid?)db.SigningAssignments.Single().Id));

            var upload = cut.FindComponent<MudFileUpload<IReadOnlyList<IBrowserFile>>>();
            await cut.InvokeAsync(() => upload.Instance.FilesChanged.InvokeAsync(
                new IBrowserFile[] { new BrowserFile { Name = "wix-setup.nupkg", Size = 4096 } }));

            var dialog = cut.Find("[role='dialog'][aria-label='New Job']");
            Assert.Contains("Setup", dialog.TextContent);
            Assert.Contains("Package files", dialog.TextContent);
            Assert.Contains("Next", dialog.TextContent);

            await cut.InvokeAsync(() => dialog.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Next")
                .ClickAsync(new MouseEventArgs()));

            cut.WaitForAssertion(() =>
            {
                var stepTwo = cut.Find("[role='dialog'][aria-label='New Job']");
                Assert.Contains("lib/A.dll", stepTwo.TextContent);
                Assert.Contains("tools/wix.exe", stepTwo.TextContent);
                Assert.Contains("Already signed", stepTwo.TextContent);
            });

            dialog = cut.Find("[role='dialog'][aria-label='New Job']");
            Assert.Equal(2, dialog.QuerySelectorAll(".sf-nupkg-wizard-candidate").Length);
            var unsigned = dialog.QuerySelectorAll(".sf-nupkg-wizard-candidate")
                .Single(item => item.TextContent.Contains("lib/A.dll", StringComparison.Ordinal));
            var signed = dialog.QuerySelectorAll(".sf-nupkg-wizard-candidate")
                .Single(item => item.TextContent.Contains("tools/wix.exe", StringComparison.Ordinal));
            Assert.False(unsigned.QuerySelector("input[type='checkbox']")!.HasAttribute("disabled"));
            Assert.True(signed.QuerySelector("input[type='checkbox']")!.HasAttribute("disabled"));

            using (var dbCheck = new SealForgeDbContext(options))
                Assert.Empty(dbCheck.SigningJobs);

            await cut.InvokeAsync(() => dialog.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Sign")
                .ClickAsync(new MouseEventArgs()));
            cut.WaitForAssertion(() =>
                Assert.Empty(cut.FindAll("[role='dialog'][aria-label='New Job']")));

            using var committed = new SealForgeDbContext(options);
            var job = committed.SigningJobs.Single();
            Assert.Equal(SigningJobStatus.Queued, job.Status);
            Assert.Equal(["lib/A.dll"], job.NupkgInnerEntries);
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    [Fact]
    public async Task JobsPage_NupkgWizard_CancelDeletesPreparedInput()
    {
        await using var context = CreateContext(false, out var options);
        var seed = SeedSigningPermission(context, options, 46);
        var root = Directory.CreateTempSubdirectory("ui-nupkg-cancel-");
        try
        {
            var package = NupkgFixture.WritePackage(root.FullName,
                ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)));
            var storage = (UiArtifactStorage)context.Services.GetRequiredService<IArtifactStorage>();
            storage.ProcessingPathOverride = package;

            var cut = context.Render<JobsPage>();
            await cut.FindAll("button")
                .Single(button => button.TextContent.Trim() == "New")
                .ClickAsync(new MouseEventArgs());
            var permissionSelect = cut.FindComponents<MudSelect<Guid?>>()
                .Single(select => select.Instance.Label == "Signing Permission");
            await cut.InvokeAsync(() => permissionSelect.Instance.SelectOption((Guid?)seed.PermissionId));
            var upload = cut.FindComponent<MudFileUpload<IReadOnlyList<IBrowserFile>>>();
            await cut.InvokeAsync(() => upload.Instance.FilesChanged.InvokeAsync(
                new IBrowserFile[] { new BrowserFile { Name = "wix-setup.nupkg", Size = 4096 } }));

            var dialog = cut.Find("[role='dialog'][aria-label='New Job']");
            await cut.InvokeAsync(() => dialog.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Next")
                .ClickAsync(new MouseEventArgs()));
            cut.WaitForAssertion(() => Assert.Contains("lib/A.dll",
                cut.Find("[role='dialog'][aria-label='New Job']").TextContent));

            await cut.InvokeAsync(() => cut.Find("[role='dialog'][aria-label='New Job']")
                .QuerySelectorAll("button").Single(button => button.TextContent.Trim() == "Cancel")
                .ClickAsync(new MouseEventArgs()));

            cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='New Job']")));
            Assert.Contains("artifact-reference", storage.DeletedArtifactReferences);
            using var db = new SealForgeDbContext(options);
            Assert.Empty(db.SigningJobs);
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    [Fact]
    public async Task JobsPage_NonNupkgArtifact_DoesNotOfferInnerFileChoice()
    {
        await using var context = CreateContext(false, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=UI nupkg fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.3") }, true));
            using var publicCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            var token = new RegisteredToken(45, "/usr/lib/pkcs11/ui-nupkg2.so", "UI nupkg token 2", "UI-004", "Test vendor");
            var certificate = new TokenCertificate(token.Id, "UI nupkg certificate 2", publicCertificate.RawData, "aabbcc");
            var permission = new SigningAssignment("UI nupkg permission 2");
            permission.Configure("UI nupkg permission 2", CurrentUserId, null, certificate.Id, true);
            db.RegisteredTokens.Add(token);
            db.TokenCertificates.Add(certificate);
            db.SigningAssignments.Add(permission);
            db.SaveChanges();
            context.Services.AddSingleton<ISigningPermissionAuthorizationService>(new UiSigningPermissionAuthorizationService
            {
                Decision = new SigningPermissionDecision(permission, certificate)
            });
        }

        var cut = context.Render<JobsPage>();
        await cut.FindAll("button")
            .Single(button => button.TextContent.Trim() == "New")
            .ClickAsync(new MouseEventArgs());
        var upload = cut.FindComponent<MudFileUpload<IReadOnlyList<IBrowserFile>>>();
        await cut.InvokeAsync(() => upload.Instance.FilesChanged.InvokeAsync(
            new IBrowserFile[] { new BrowserFile() }));

        Assert.DoesNotContain("Files inside the package", cut.Markup);
    }

    [Fact]
    public async Task JobsPage_NupkgWizard_ListsMoreCandidatesThanPermissionAllowsButSelectsOnlyAllowedTargets()
    {
        await using var context = CreateContext(false, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=UI nupkg limit fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.3") }, true));
            using var publicCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            var token = new RegisteredToken(47, "/usr/lib/pkcs11/ui-nupkg-limit.so", "UI nupkg limit token", "UI-005", "Test vendor");
            var certificate = new TokenCertificate(token.Id, "UI nupkg limit certificate", publicCertificate.RawData, "eeff");
            var permission = new SigningAssignment("UI nupkg limit permission");
            permission.Configure("UI nupkg limit permission", CurrentUserId, null, certificate.Id, true,
                nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 2));
            db.RegisteredTokens.Add(token);
            db.TokenCertificates.Add(certificate);
            db.SigningAssignments.Add(permission);
            db.SaveChanges();
            context.Services.AddSingleton<ISigningPermissionAuthorizationService>(new UiSigningPermissionAuthorizationService
            {
                Decision = new SigningPermissionDecision(permission, certificate)
            });
        }

        var root = Directory.CreateTempSubdirectory("ui-nupkg-limit-");
        try
        {
            var package = NupkgFixture.WritePackage(root.FullName,
                ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
                ("lib/B.dll", NupkgFixture.PortableExecutable(withSignature: false)),
                ("lib/C.dll", NupkgFixture.PortableExecutable(withSignature: false)));
            var storage = (UiArtifactStorage)context.Services.GetRequiredService<IArtifactStorage>();
            storage.ProcessingPathOverride = package;

            var cut = context.Render<JobsPage>();
            await cut.FindAll("button")
                .Single(button => button.TextContent.Trim() == "New")
                .ClickAsync(new MouseEventArgs());
            var permissionSelect = cut.FindComponents<MudSelect<Guid?>>()
                .Single(select => select.Instance.Label == "Signing Permission");
            using (var db = new SealForgeDbContext(options))
                await cut.InvokeAsync(() => permissionSelect.Instance.ValueChanged.InvokeAsync((Guid?)db.SigningAssignments.Single().Id));
            var upload = cut.FindComponent<MudFileUpload<IReadOnlyList<IBrowserFile>>>();
            await cut.InvokeAsync(() => upload.Instance.FilesChanged.InvokeAsync(
                new IBrowserFile[] { new BrowserFile { Name = "limit-setup.nupkg", Size = 4096 } }));
            var dialog = cut.Find("[role='dialog'][aria-label='New Job']");
            await cut.InvokeAsync(() => dialog.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Next")
                .ClickAsync(new MouseEventArgs()));
            cut.WaitForAssertion(() =>
            {
                var stepTwo = cut.Find("[role='dialog'][aria-label='New Job']");
                Assert.Equal(3, stepTwo.QuerySelectorAll(".sf-nupkg-wizard-candidate").Length);
                Assert.Equal(2, stepTwo.QuerySelectorAll(".sf-nupkg-wizard-candidate input[type='checkbox']")
                    .Count(input => input.HasAttribute("checked") || input.GetAttribute("aria-checked") == "true"));
                Assert.Contains("remain unselected", stepTwo.TextContent);
            });

            await cut.InvokeAsync(() => cut.Find("[role='dialog'][aria-label='New Job']")
                .QuerySelectorAll("button").Single(button => button.TextContent.Trim() == "Sign")
                .ClickAsync(new MouseEventArgs()));
            cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='New Job']")));

            using var committed = new SealForgeDbContext(options);
            var job = committed.SigningJobs.Single();
            Assert.Equal(SigningJobStatus.Queued, job.Status);
            Assert.Equal(2, job.NupkgInnerEntries.Count);
            Assert.Equal(2, job.NupkgInnerMaxTargets);
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    [Theory]
    [InlineData(NupkgInnerLimitPolicy.Allow, false, SigningJobStatus.Queued)]
    [InlineData(NupkgInnerLimitPolicy.Allow, true, SigningJobStatus.PendingApproval)]
    [InlineData(NupkgInnerLimitPolicy.RequireAdminApproval, false, SigningJobStatus.PendingApproval)]
    public async Task JobsPage_NupkgWizard_NonRejectPoliciesSelectUpToHardCeilingAndKeepApproval(
        NupkgInnerLimitPolicy policy, bool requiresAdminApproval, SigningJobStatus expectedStatus)
    {
        await using var context = CreateContext(false, out var options);
        using (var db = new SealForgeDbContext(options))
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=UI nupkg policy fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.3") }, true));
            using var publicCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            var token = new RegisteredToken(48, "/usr/lib/pkcs11/ui-nupkg-policy.so", "UI nupkg policy token", "UI-006", "Test vendor");
            var certificate = new TokenCertificate(token.Id, "UI nupkg policy certificate", publicCertificate.RawData, "eeff");
            var permission = new SigningAssignment("UI nupkg policy permission");
            permission.Configure("UI nupkg policy permission", CurrentUserId, null, certificate.Id, true,
                requiresAdminApproval: requiresAdminApproval,
                nupkgInnerLimitPolicy: policy,
                nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 1));
            db.RegisteredTokens.Add(token);
            db.TokenCertificates.Add(certificate);
            db.SigningAssignments.Add(permission);
            db.SaveChanges();
            context.Services.AddSingleton<ISigningPermissionAuthorizationService>(new UiSigningPermissionAuthorizationService
            {
                Decision = new SigningPermissionDecision(permission, certificate)
            });
        }

        var root = Directory.CreateTempSubdirectory("ui-nupkg-policy-");
        try
        {
            var package = NupkgFixture.WritePackage(root.FullName,
                ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
                ("lib/B.dll", NupkgFixture.PortableExecutable(withSignature: false)),
                ("lib/C.dll", NupkgFixture.PortableExecutable(withSignature: false)));
            var storage = (UiArtifactStorage)context.Services.GetRequiredService<IArtifactStorage>();
            storage.ProcessingPathOverride = package;

            var cut = context.Render<JobsPage>();
            await cut.FindAll("button")
                .Single(button => button.TextContent.Trim() == "New")
                .ClickAsync(new MouseEventArgs());
            var permissionSelect = cut.FindComponents<MudSelect<Guid?>>()
                .Single(select => select.Instance.Label == "Signing Permission");
            using (var db = new SealForgeDbContext(options))
                await cut.InvokeAsync(() => permissionSelect.Instance.ValueChanged.InvokeAsync((Guid?)db.SigningAssignments.Single().Id));
            var upload = cut.FindComponent<MudFileUpload<IReadOnlyList<IBrowserFile>>>();
            await cut.InvokeAsync(() => upload.Instance.FilesChanged.InvokeAsync(
                new IBrowserFile[] { new BrowserFile { Name = "policy-setup.nupkg", Size = 4096 } }));
            var dialog = cut.Find("[role='dialog'][aria-label='New Job']");
            await cut.InvokeAsync(() => dialog.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Next")
                .ClickAsync(new MouseEventArgs()));

            cut.WaitForAssertion(() =>
            {
                var stepTwo = cut.Find("[role='dialog'][aria-label='New Job']");
                Assert.Equal(3, stepTwo.QuerySelectorAll(".sf-nupkg-wizard-candidate input[type='checkbox']")
                    .Count(input => input.HasAttribute("checked") || input.GetAttribute("aria-checked") == "true"));
                Assert.DoesNotContain("remain unselected", stepTwo.TextContent);
            });

            await cut.InvokeAsync(() => cut.Find("[role='dialog'][aria-label='New Job']")
                .QuerySelectorAll("button").Single(button => button.TextContent.Trim() == "Sign")
                .ClickAsync(new MouseEventArgs()));
            cut.WaitForAssertion(() => Assert.Empty(cut.FindAll("[role='dialog'][aria-label='New Job']")));

            using var committed = new SealForgeDbContext(options);
            var job = committed.SigningJobs.Single();
            Assert.Equal(expectedStatus, job.Status);
            Assert.Equal(3, job.NupkgInnerEntries.Count);
            Assert.Equal(RuntimeConfigurationDefaults.NupkgInnerMaxTargetsMaximum, job.NupkgInnerMaxTargets);
            Assert.True(job.NupkgInnerLimitOverride);
            Assert.Equal(requiresAdminApproval || policy == NupkgInnerLimitPolicy.RequireAdminApproval, job.RequiresAdminApproval);
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    [Fact]
    public async Task JobsPage_NupkgWizard_RechecksFreshThresholdAtSubmitAndBlocks()
    {
        await using var context = CreateContext(false, out var options);
        SigningAssignment permission;
        TokenCertificate certificate;
        using (var db = new SealForgeDbContext(options))
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=UI nupkg stale fixture", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.3") }, true));
            using var publicCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
            var token = new RegisteredToken(49, "/usr/lib/pkcs11/ui-nupkg-stale.so", "UI nupkg stale token", "UI-007", "Test vendor");
            certificate = new TokenCertificate(token.Id, "UI nupkg stale certificate", publicCertificate.RawData, "eeff");
            permission = new SigningAssignment("UI nupkg stale permission");
            permission.Configure("UI nupkg stale permission", CurrentUserId, null, certificate.Id, true,
                nupkgInnerLimitPolicy: NupkgInnerLimitPolicy.Reject,
                nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 2));
            db.RegisteredTokens.Add(token);
            db.TokenCertificates.Add(certificate);
            db.SigningAssignments.Add(permission);
            db.SaveChanges();
        }

        var auth = new UiSigningPermissionAuthorizationService
        {
            Decision = new SigningPermissionDecision(permission, certificate)
        };
        context.Services.AddSingleton<ISigningPermissionAuthorizationService>(auth);
        var root = Directory.CreateTempSubdirectory("ui-nupkg-stale-");
        try
        {
            var package = NupkgFixture.WritePackage(root.FullName,
                ("lib/A.dll", NupkgFixture.PortableExecutable(withSignature: false)),
                ("lib/B.dll", NupkgFixture.PortableExecutable(withSignature: false)));
            var storage = (UiArtifactStorage)context.Services.GetRequiredService<IArtifactStorage>();
            storage.ProcessingPathOverride = package;

            var cut = context.Render<JobsPage>();
            await cut.FindAll("button")
                .Single(button => button.TextContent.Trim() == "New")
                .ClickAsync(new MouseEventArgs());
            var permissionSelect = cut.FindComponents<MudSelect<Guid?>>()
                .Single(select => select.Instance.Label == "Signing Permission");
            await cut.InvokeAsync(() => permissionSelect.Instance.ValueChanged.InvokeAsync((Guid?)permission.Id));
            var upload = cut.FindComponent<MudFileUpload<IReadOnlyList<IBrowserFile>>>();
            await cut.InvokeAsync(() => upload.Instance.FilesChanged.InvokeAsync(
                new IBrowserFile[] { new BrowserFile { Name = "stale-setup.nupkg", Size = 4096 } }));
            var dialog = cut.Find("[role='dialog'][aria-label='New Job']");
            await cut.InvokeAsync(() => dialog.QuerySelectorAll("button")
                .Single(button => button.TextContent.Trim() == "Next")
                .ClickAsync(new MouseEventArgs()));
            cut.WaitForAssertion(() =>
            {
                var stepTwo = cut.Find("[role='dialog'][aria-label='New Job']");
                Assert.Equal(2, stepTwo.QuerySelectorAll(".sf-nupkg-wizard-candidate input[type='checkbox']")
                    .Count(input => input.HasAttribute("checked") || input.GetAttribute("aria-checked") == "true"));
            });

            SigningAssignment updated;
            TokenCertificate updatedCertificate;
            using (var db = new SealForgeDbContext(options))
            {
                updated = await db.SigningAssignments
                    .Include(item => item.TokenCertificate)
                    .SingleAsync(item => item.Id == permission.Id);
                updated.Configure(updated.Name, CurrentUserId, null, updated.TokenCertificateId, true,
                    nupkgInnerLimitPolicy: NupkgInnerLimitPolicy.Reject,
                    nupkgInnerLimitOverrides: new NupkgInnerLimitOverrides(MaxTargets: 1));
                await db.SaveChangesAsync();
                updatedCertificate = updated.TokenCertificate;
            }
            auth.Decision = new SigningPermissionDecision(updated, updatedCertificate);

            await cut.InvokeAsync(() => cut.Find("[role='dialog'][aria-label='New Job']")
                .QuerySelectorAll("button").Single(button => button.TextContent.Trim() == "Sign")
                .ClickAsync(new MouseEventArgs()));
            cut.WaitForAssertion(() => Assert.Contains("inner-signing limit is 1",
                cut.Find("[role='dialog'][aria-label='New Job']").TextContent));

            using var committed = new SealForgeDbContext(options);
            Assert.Empty(committed.SigningJobs);
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    private sealed class BrowserFile : IBrowserFile
    {
        public string Name { get; init; } = "new-installer.exe";
        public DateTimeOffset LastModified => DateTimeOffset.UtcNow;
        public long Size { get; init; } = 2;
        public string ContentType => "application/octet-stream";
        public Stream? ContentStream { get; init; }
        public Stream OpenReadStream(long maxAllowedSize = 512000, CancellationToken cancellationToken = default)
            => ContentStream ?? new MemoryStream([0x4d, 0x5a]);
    }

    private sealed record SigningPermissionSeed(Guid PermissionId, string CertificateThumbprint);

    private static SigningPermissionSeed SeedSigningPermission(
        BunitContext context,
        DbContextOptions<SealForgeDbContext> options,
        ulong slotId)
    {
        using var db = new SealForgeDbContext(options);
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=UI signing fixture",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.3") },
            true));
        using var publicCertificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));
        var token = new RegisteredToken(
            slotId,
            "/usr/lib/pkcs11/ui-fixture.so",
            "UI token",
            $"UI-{slotId:000}",
            "Test vendor");
        var certificate = new TokenCertificate(
            token.Id,
            "UI certificate",
            publicCertificate.RawData,
            "aabb");
        var permission = new SigningAssignment("UI permission");
        permission.Configure("UI permission", CurrentUserId, null, certificate.Id, true);
        db.RegisteredTokens.Add(token);
        db.TokenCertificates.Add(certificate);
        db.SigningAssignments.Add(permission);
        db.SaveChanges();
        context.Services.AddSingleton<ISigningPermissionAuthorizationService>(
            new UiSigningPermissionAuthorizationService
            {
                Decision = new SigningPermissionDecision(permission, certificate)
            });
        return new SigningPermissionSeed(permission.Id, certificate.Thumbprint);
    }

    private sealed class PausedProgressStream : Stream
    {
        private readonly TaskCompletionSource _waitingForFinalChunk =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _releaseFinalChunk =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _position;

        public Task WaitingForFinalChunk => _waitingForFinalChunk.Task;

        public void ReleaseFinalChunk() => _releaseFinalChunk.TrySetResult();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
            => _position < 3 ? WriteNextByte(buffer.AsSpan(offset, count)) : 0;

        public override int Read(Span<byte> buffer)
            => _position < 3 ? WriteNextByte(buffer) : 0;

        public override async Task<int> ReadAsync(
            byte[] buffer,
            int offset,
            int count,
            CancellationToken cancellationToken)
            => await ReadAsync(buffer.AsMemory(offset, count), cancellationToken);

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (_position >= 3)
                return 0;
            if (_position == 1)
                await Task.Delay(TimeSpan.FromMilliseconds(200), cancellationToken);
            if (_position == 2)
            {
                _waitingForFinalChunk.TrySetResult();
                await _releaseFinalChunk.Task.WaitAsync(cancellationToken);
            }

            return WriteNextByte(buffer.Span);
        }

        public override long Seek(long offset, SeekOrigin origin)
            => throw new NotSupportedException();

        public override void SetLength(long value)
            => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
            => throw new NotSupportedException();

        private int WriteNextByte(Span<byte> buffer)
        {
            buffer[0] = (byte)(_position + 1);
            _position++;
            return 1;
        }
    }

    private static BunitContext CreateContext(bool isAdmin, out DbContextOptions<SealForgeDbContext> options, bool missingIdentity = false)
    {
        var context = UiRenderTestHelpers.CreateContext();
        var auth = UiRenderTestHelpers.SetUser(context, isAdmin: isAdmin, userId: CurrentUserId);
        if (missingIdentity)
            auth.SetClaims(new Claim(ClaimTypes.Name, "Unresolved user"));
        options = UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddConfiguration(context);
        context.Services.AddLogging();
        context.Services.AddSingleton<IArtifactStorage>(new UiArtifactStorage());
        context.Services.AddSingleton<IArtifactTypeDetector>(new UiArtifactTypeDetector());
        context.Services.AddSingleton<IAuditService>(new UiAuditService());
        context.Services.AddSingleton<ISigningPermissionAuthorizationService>(new UiSigningPermissionAuthorizationService());
        context.Services.AddSingleton<ISessionAuthorizationGuard>(new StubSessionAuthorizationGuard());
        return context;
    }

    private static ApiClient CreateClient(string name, Guid ownerUserId)
    {
        var client = new ApiClient(name, name.ToLowerInvariant().Replace(' ', '-'), "hash", "submit");
        client.AssignOwner(ownerUserId);
        return client;
    }

    private static (SigningJob Job, SigningAssignment Permission) CreateClientJob(
        string externalId,
        string fileName,
        ApiClient client,
        RegisteredToken token,
        TokenCertificate certificate)
    {
        var permission = SigningTestInventory.Permission(certificate, apiClientId: client.Id);
        var job = new SigningJob(fileName, ArtifactType.Exe);
        job.BindPermission(permission, certificate, token);
        job.Enqueue();
        return (job, permission);
    }

    private static SigningJob CreateJob(string fileName, Guid? userId)
    {
        var job = new SigningJob(fileName, ArtifactType.Exe);
        if (userId.HasValue)
            job.AssignToUser(userId.Value);
        job.Enqueue();
        return job;
    }
}
