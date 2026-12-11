using AngleSharp.Dom;
using Bunit;
using Microsoft.AspNetCore.Components.Web;
using MudBlazor;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using JobsPage = SealForge.Web.Components.Pages.Admin.Jobs.Index;

namespace SealForge.Tests;

public sealed class AdminJobsFilterTests
{
    [Fact]
    public async Task UserFilter_QueriesBeforeTheRowLimit_AndAllRestoresTheLimitedList()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var alice = new User("Alice Admin");
        var bob = new User("Bob Builder");
        using (var db = new SealForgeDbContext(options))
        {
            db.Users.AddRange(alice, bob);
            SeedJob(db, "job-alice-old", alice.Id, null, DateTimeOffset.UtcNow.AddDays(-10));
            for (var index = 0; index < 120; index++)
                SeedJob(db, $"job-recent-{index:D3}", bob.Id, null, DateTimeOffset.UtcNow.AddMinutes(-index));
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("job-recent-000", cut.Markup));
        // The older Alice job is outside the latest 100 loaded globally.
        Assert.DoesNotContain("job-alice-old", cut.Markup);

        await FilterToggle(cut).ClickAsync(new MouseEventArgs());
        await SelectOwnerAsync(cut, alice.Id, "Alice Admin", isApiClient: false);

        cut.WaitForAssertion(() => Assert.Contains("job-alice-old", cut.Markup));
        Assert.DoesNotContain("job-recent-000", cut.Markup);
        var ownerRow = cut.FindAll("tbody tr").Single(row => row.TextContent.Contains("job-alice-old", StringComparison.Ordinal));
        Assert.Contains("Alice Admin", ownerRow.TextContent);
        Assert.Contains("User ·", ownerRow.TextContent);

        await SelectOwnerAsync(cut, Guid.Empty, string.Empty, isApiClient: false);

        cut.WaitForAssertion(() => Assert.Contains("job-recent-000", cut.Markup));
        Assert.DoesNotContain("job-alice-old", cut.Markup);
    }

    [Fact]
    public async Task PendingApprovalStatusFilter_FindsJobsOlderThanTheRecentList()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        using (var db = new SealForgeDbContext(options))
        {
            var job = new SigningJob("held.exe", ArtifactType.Exe);
            db.SigningJobs.Add(job);
            db.Entry(job).Property(item => item.Status).CurrentValue = SigningJobStatus.PendingApproval;
            db.Entry(job).Property(item => item.CreatedAt).CurrentValue = DateTimeOffset.UtcNow.AddDays(-10);
            for (var index = 0; index < 105; index++)
                SeedJob(db, $"job-recent-{index:D3}", null, null, DateTimeOffset.UtcNow.AddMinutes(-index));
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("job-recent-000", cut.Markup));
        Assert.DoesNotContain("held.exe", cut.Markup);
        Assert.DoesNotContain("Pending approvals", cut.Markup);
        await FilterToggle(cut).ClickAsync(new MouseEventArgs());
        var statusSelect = cut.FindComponents<MudSelect<SigningJobStatus?>>()
            .Single(select => select.Instance.Label == "Status");
        await cut.InvokeAsync(() => statusSelect.Instance.ValueChanged.InvokeAsync(SigningJobStatus.PendingApproval));
        cut.WaitForAssertion(() => Assert.Contains("held.exe", cut.Markup));
        Assert.DoesNotContain("job-recent-000", cut.Markup);
    }

    [Fact]
    public async Task ApiClientFilter_IsolatesClientJobs_AndClearRestoresTheUnfilteredList()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var ciClient = new ApiClient("CI Pipeline", "sf_ci", "hash-ci");
        var otherClient = new ApiClient("Release Bot", "sf_rel", "hash-release");
        using (var db = new SealForgeDbContext(options))
        {
            db.ApiClients.AddRange(ciClient, otherClient);
            SeedJob(db, "job-ci-old", null, ciClient.Id, DateTimeOffset.UtcNow.AddDays(-10));
            for (var index = 0; index < 120; index++)
                SeedJob(db, $"job-recent-{index:D3}", null, otherClient.Id, DateTimeOffset.UtcNow.AddMinutes(-index));
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("job-recent-000", cut.Markup));
        Assert.DoesNotContain("job-ci-old", cut.Markup);

        await FilterToggle(cut).ClickAsync(new MouseEventArgs());
        await SelectOwnerAsync(cut, ciClient.Id, "CI Pipeline", isApiClient: true);

        cut.WaitForAssertion(() => Assert.Contains("job-ci-old", cut.Markup));
        Assert.DoesNotContain("job-recent-000", cut.Markup);
        var ownerRow = cut.FindAll("tbody tr").Single(row => row.TextContent.Contains("job-ci-old", StringComparison.Ordinal));
        Assert.Contains("CI Pipeline", ownerRow.TextContent);
        Assert.Contains("Client", ownerRow.TextContent);

        await ClearButton(cut).ClickAsync(new MouseEventArgs());

        cut.WaitForAssertion(() => Assert.Contains("job-recent-000", cut.Markup));
        Assert.DoesNotContain("job-ci-old", cut.Markup);
        Assert.DoesNotContain("Filter (", FilterToggle(cut).TextContent);
    }

    [Fact]
    public async Task OwnerFilter_HidesDeletedOwnersUntilRequested_WithoutHidingTheirJobs()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var deletedUser = new User("Archived User");
        var deletedClient = new ApiClient("Archived Client", "sf_old", "hash-old");
        var disabledUser = new User("Disabled User");
        deletedUser.Delete();
        deletedClient.Delete();
        disabledUser.Disable();
        using (var db = new SealForgeDbContext(options))
        {
            db.AddRange(deletedUser, deletedClient, disabledUser);
            SeedJob(db, "job-archived-user", deletedUser.Id, null, DateTimeOffset.UtcNow);
            SeedJob(db, "job-archived-client", null, deletedClient.Id, DateTimeOffset.UtcNow);
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        await FilterToggle(cut).ClickAsync(new MouseEventArgs());
        var owner = OwnerAutocomplete(cut).Instance;
        var toggle = cut.FindComponent<MudCheckBox<bool>>().Instance;
        Assert.Equal("Show deleted", toggle.Label);
        Assert.Equal(disabledUser.Id, Assert.Single(await SearchOwnersAsync(owner)).Id);
        Assert.Contains(deletedUser.DisplayName, cut.Markup);
        Assert.Contains(deletedClient.Name, cut.Markup);

        await cut.InvokeAsync(() => toggle.ValueChanged.InvokeAsync(true));
        var choices = (await SearchOwnersAsync(owner)).ToList();
        var archivedUser = choices.Single(option => option.Id == deletedUser.Id);
        Assert.Equal("Archived User (user, deleted)", archivedUser.DisplayLabel);
        Assert.Contains(choices, option => option.DisplayLabel == "Archived Client (client, deleted)");
        await cut.InvokeAsync(() => owner.ValueChanged.InvokeAsync(archivedUser));
        Assert.DoesNotContain("job-archived-client", cut.Markup);

        await cut.InvokeAsync(() => toggle.ValueChanged.InvokeAsync(false));
        Assert.Contains("job-archived-client", cut.Markup);
        Assert.Equal(disabledUser.Id, Assert.Single(await SearchOwnersAsync(owner)).Id);
    }

    [Fact]
    public async Task NoJobsAtAll_StillReadsAsNoJobsFound_WhenAPrincipalFilterIsSelected()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var alice = new User("Alice Admin");
        using (var db = new SealForgeDbContext(options))
        {
            db.Users.Add(alice);
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("No signing jobs found.", cut.Markup));

        await FilterToggle(cut).ClickAsync(new MouseEventArgs());
        await SelectOwnerAsync(cut, alice.Id, "Alice Admin", isApiClient: false);

        cut.WaitForAssertion(() => Assert.Contains("No signing jobs found.", cut.Markup));
        Assert.DoesNotContain("No signing jobs match the selected filters.", cut.Markup);
    }

    [Fact]
    public async Task PrincipalWithoutJobs_ReadsAsNoFilterMatch()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.SetUser(context, isAdmin: true);
        var options = UiRenderTestHelpers.AddDatabase(context);
        var alice = new User("Alice Admin");
        var bob = new User("Bob Builder");
        using (var db = new SealForgeDbContext(options))
        {
            db.Users.AddRange(alice, bob);
            SeedJob(db, "job-bob-001", bob.Id, null, DateTimeOffset.UtcNow);
            db.SaveChanges();
        }

        var cut = context.Render<JobsPage>();
        cut.WaitForAssertion(() => Assert.Contains("job-bob-001", cut.Markup));

        await FilterToggle(cut).ClickAsync(new MouseEventArgs());
        await SelectOwnerAsync(cut, alice.Id, "Alice Admin", isApiClient: false);

        cut.WaitForAssertion(() => Assert.Contains("No signing jobs match the selected filters.", cut.Markup));
        Assert.DoesNotContain("No signing jobs found.", cut.Markup);
    }

    private static IElement FilterToggle(IRenderedComponent<JobsPage> cut) =>
        cut.FindAll("button").Single(button =>
            button.TextContent.Trim().StartsWith("Filter", StringComparison.Ordinal));

    private static IElement ClearButton(IRenderedComponent<JobsPage> cut) =>
        cut.FindAll("button").Single(button => button.TextContent.Trim() == "Clear");

    private static Task SelectOwnerAsync(
        IRenderedComponent<JobsPage> cut,
        Guid id,
        string label,
        bool isApiClient) =>
        cut.InvokeAsync(() => OwnerAutocomplete(cut).Instance.ValueChanged.InvokeAsync(
            id == Guid.Empty ? null : new SealForge.Web.Ui.JobOwnerOption(id, label, isApiClient)));

    private static IRenderedComponent<MudAutocomplete<SealForge.Web.Ui.JobOwnerOption>> OwnerAutocomplete(
        IRenderedComponent<JobsPage> cut) =>
        cut.FindComponents<MudAutocomplete<SealForge.Web.Ui.JobOwnerOption>>().Single();

    private static async Task<IEnumerable<SealForge.Web.Ui.JobOwnerOption>> SearchOwnersAsync(
        MudAutocomplete<SealForge.Web.Ui.JobOwnerOption> owner)
    {
        var search = owner.SearchFunc
            ?? throw new InvalidOperationException("Owner search is not configured.");
        var searchTask = search(string.Empty, CancellationToken.None)
            ?? throw new InvalidOperationException("Owner search did not start.");
        return await searchTask;
    }

    private static void SeedJob(
        SealForgeDbContext db,
        string fileStem,
        Guid? userId,
        Guid? apiClientId,
        DateTimeOffset createdAt)
    {
        var job = new SigningJob($"{fileStem}.exe", ArtifactType.Exe);
        job.Enqueue();
        db.SigningJobs.Add(job);
        db.Entry(job).Property(item => item.UserId).CurrentValue = userId;
        db.Entry(job).Property(item => item.ApiClientId).CurrentValue = apiClientId;
        db.Entry(job).Property(item => item.CreatedAt).CurrentValue = createdAt;
    }
}
