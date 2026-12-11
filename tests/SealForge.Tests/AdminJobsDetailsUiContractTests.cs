using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Components.Pages.Admin.Jobs;
using JobsPage = SealForge.Web.Components.Pages.Admin.Jobs.Index;

namespace SealForge.Tests;

public sealed class AdminJobsDetailsUiContractTests
{
    [Fact]
    public async Task JobsPage_OpensDetailsOnlyFromActionsButton()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var job = new SigningJob("sample.exe", ArtifactType.Exe);
        job.Enqueue();
        using (var db = new SealForgeDbContext(options))
        {
            db.SigningJobs.Add(job);
            db.SaveChanges();
        }

        var provider = context.Render<MudDialogProvider>();
        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains(job.Id.ToString(), cut.Markup));

        var row = cut.FindAll("tbody tr").Single(item => item.TextContent.Contains(job.Id.ToString(), StringComparison.Ordinal));
        await row.ClickAsync(new MouseEventArgs());
        Assert.DoesNotContain("Signing Job Details", provider.Markup);

        var detailsButton = cut.FindAll("tbody tr")
            .Single(item => item.TextContent.Contains(job.Id.ToString(), StringComparison.Ordinal))
            .QuerySelectorAll("button")
            .Single(button => button.TextContent.Trim() == "Details");
        await detailsButton.ClickAsync(new MouseEventArgs());
        provider.WaitForAssertion(() => Assert.Contains("Signing Job Details", provider.Markup));
        Assert.Contains(job.Id.ToString(), provider.Markup);
    }

    [Fact]
    public async Task JobDetailsDialog_RendersLayeredFailureStoryAndAuditTimeline()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var job = CreateFailureJob();
        var auditEvent = new AuditEvent(
            "SigningLifecycle", "SigningFailed", "Failure", "Worker",
            jobId: job.Id, data: "{\"stage\":\"sign\"}");
        var provider = context.Render<MudDialogProvider>();
        var parameters = new DialogParameters<SigningJobDetailsDialog>
        {
            { component => component.Job, job },
            { component => component.JobEvents, job.Events },
            { component => component.AuditEvents, new[] { auditEvent } },
            { component => component.ErrorCode, job.ErrorCode }
        };

        await context.Services.GetRequiredService<IDialogService>()
            .ShowAsync<SigningJobDetailsDialog>("Signing Job Details", parameters);
        provider.WaitForAssertion(() => Assert.Contains("Signing Job Details", provider.Markup));
        Assert.DoesNotContain("Failure summary (L1)", provider.Markup);

        Assert.Contains("Error code", provider.Markup);
        Assert.Contains("Failure reason", provider.Markup);
        Assert.Contains("Signing permission ID", provider.Markup);
        Assert.Contains("Certificate thumbprint", provider.Markup);
        Assert.True(provider.Markup.IndexOf("Certificate thumbprint", StringComparison.Ordinal) <
                    provider.Markup.IndexOf("Error code", StringComparison.Ordinal));
        Assert.Contains(provider.FindAll(".sf-health-detail-value--error"),
            field => field.TextContent.Contains("Signing failed", StringComparison.Ordinal));
        Assert.DoesNotContain("sanitized diagnostic detail", provider.Markup);

        await provider.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Trim() == "Diagnostics")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        provider.WaitForAssertion(() => Assert.Contains("sanitized diagnostic detail", provider.Markup));
        Assert.DoesNotContain("Diagnostic detail (L2)", provider.Markup);

        await provider.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Trim() == "Events")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        Assert.Contains("SignFailed", provider.Markup);

        await provider.FindAll(".mud-tab")
            .Single(tab => tab.TextContent.Trim() == "Audit")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        Assert.DoesNotContain("Audit records for this job", provider.Markup);
        Assert.DoesNotContain("Filtered by job ID", provider.Markup);
        Assert.DoesNotContain("Download", provider.Markup);

        await provider.Find(".sf-job-details__audit-trigger")
            .ClickAsync(new Microsoft.AspNetCore.Components.Web.MouseEventArgs());
        provider.WaitForAssertion(() => Assert.Contains("Audit Event Data", provider.Markup));
        Assert.Contains("\"stage\": \"sign\"", provider.Markup);
    }

    [Fact]
    public async Task JobDetailsDialog_ShowsNupkgInnerFileSelection()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var job = new SigningJob("package.nupkg", ArtifactType.Nupkg);
        job.SelectNupkgInnerArtifacts(ArtifactType.Exe | ArtifactType.Dll);
        job.Enqueue();

        var provider = context.Render<MudDialogProvider>();
        var parameters = new DialogParameters<SigningJobDetailsDialog>
        {
            { component => component.Job, job },
            { component => component.JobEvents, job.Events },
            { component => component.AuditEvents, Array.Empty<AuditEvent>() },
            { component => component.ErrorCode, null }
        };

        await context.Services.GetRequiredService<IDialogService>()
            .ShowAsync<SigningJobDetailsDialog>("Signing Job Details", parameters);

        provider.WaitForAssertion(() => Assert.Contains("Signing Job Details", provider.Markup));
        Assert.Contains("Inner files", provider.Markup);
        Assert.Contains(".exe, .dll", provider.Markup);
    }

    private static SigningJob CreateFailureJob()
    {
        var job = new SigningJob("failed.exe", ArtifactType.Exe);
        job.Enqueue();
        job.StartProcessing();
        job.RecordSignFailure("Signing failed", "sanitized diagnostic detail", "SIGN_TOOL_FAILED");
        return job;
    }
}
