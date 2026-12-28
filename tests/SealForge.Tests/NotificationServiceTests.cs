using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class NotificationServiceTests
{
    [Fact]
    public async Task RefreshAsync_IncludesOnlyActiveCriticalHealthWarnings()
    {
        var userId = Guid.NewGuid();
        var health = new StubHealthWarningService
        {
            Warnings =
            [
                new HealthWarning
                {
                    Code = "CRITICAL_ACTIVE",
                    Message = "Critical message",
                    Severity = HealthWarningSeverity.Critical
                },
                new HealthWarning
                {
                    Code = "WARNING_ONLY",
                    Message = "Warning message",
                    Severity = HealthWarningSeverity.Warning
                },
                new HealthWarning
                {
                    Code = "INFO_ONLY",
                    Message = "Info message",
                    Severity = HealthWarningSeverity.Info
                }
            ]
        };
        using var fixture = CreateFixture(userId, health, isAdmin: true);

        await fixture.Service.RefreshAsync();

        var notification = Assert.Single(fixture.Service.Notifications);
        Assert.Equal(NotificationSource.Health, notification.Source);
        Assert.Equal(NotificationKind.Critical, notification.Kind);
        Assert.Equal("Critical message", notification.Message);
        Assert.Equal("/admin/health", notification.TargetUrl);
    }

    [Fact]
    public async Task RefreshAsync_IncludesTokenCommunicationWarningAsWarningKind()
    {
        var health = new StubHealthWarningService
        {
            Warnings =
            [
                new HealthWarning
                {
                    Code = "TOKEN_STATUS_UNAVAILABLE",
                    Message = "Token status endpoint is unreachable.",
                    Severity = HealthWarningSeverity.Warning
                }
            ]
        };
        using var fixture = CreateFixture(Guid.NewGuid(), health, isAdmin: true);

        await fixture.Service.RefreshAsync();

        var notification = Assert.Single(fixture.Service.Notifications);
        Assert.Equal(NotificationSource.Health, notification.Source);
        Assert.Equal(NotificationKind.Warning, notification.Kind);
        Assert.Equal("TOKEN_STATUS_UNAVAILABLE", notification.Key);
    }

    [Fact]
    public async Task RefreshAsync_AdminGetsAttentionNoticeForAnotherUsersPinHold()
    {
        var adminId = Guid.NewGuid();
        var ownerId = Guid.NewGuid();
        using var fixture = CreateFixture(adminId, new StubHealthWarningService(), isAdmin: true);
        var job = CreateQueuedJob(ownerId, "pin-held.exe");
        job.AwaitPin("PIN required.");
        fixture.Database.SigningJobs.Add(job);
        await fixture.Database.SaveChangesAsync();

        await fixture.Service.RefreshAsync();

        var notification = Assert.Single(fixture.Service.Notifications);
        Assert.Equal(NotificationSource.AdminJob, notification.Source);
        Assert.Equal(NotificationKind.Warning, notification.Kind);
        Assert.Contains("awaiting PIN", notification.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal($"/admin/jobs?jobId={job.Id}", notification.TargetUrl);

        job.RequeueAfterPin();
        await fixture.Database.SaveChangesAsync();
        await fixture.Service.RefreshAsync();

        Assert.DoesNotContain(fixture.Service.Notifications,
            item => item.Source == NotificationSource.AdminJob);
    }

    [Fact]
    public async Task RefreshAsync_RemovesResolvedHealthWarnings_AndMarkAllAsReadUpdatesUnreadCount()
    {
        var health = new StubHealthWarningService
        {
            Warnings =
            [
                new HealthWarning
                {
                    Code = "CRITICAL_ACTIVE",
                    Message = "Critical message",
                    Severity = HealthWarningSeverity.Critical
                }
            ]
        };
        using var fixture = CreateFixture(Guid.NewGuid(), health, isAdmin: true);

        await fixture.Service.RefreshAsync();
        Assert.Equal(1, fixture.Service.UnreadCount);

        await fixture.Service.MarkAllAsReadAsync();
        Assert.Equal(0, fixture.Service.UnreadCount);

        health.Warnings = [];
        await fixture.Service.RefreshAsync();

        Assert.Empty(fixture.Service.Notifications);
        Assert.Equal(0, fixture.Service.UnreadCount);
        var historyItem = Assert.Single((await fixture.Service.GetHistoryAsync(0, 20)).Items);
        Assert.True(historyItem.IsRead);
        Assert.True(historyItem.IsResolved);
    }

    [Fact]
    public async Task MarkAllAsRead_PersistsHealthAcknowledgement_AcrossCircuitReload()
    {
        var health = new StubHealthWarningService
        {
            Warnings =
            [
                new HealthWarning
                {
                    Code = "CRITICAL_ACTIVE",
                    Message = "Critical message",
                    Severity = HealthWarningSeverity.Critical
                }
            ]
        };
        using var fixture = CreateFixture(Guid.NewGuid(), health, isAdmin: true);
        await fixture.Service.RefreshAsync();
        Assert.Equal(1, fixture.Service.UnreadCount);

        await fixture.Service.MarkAllAsReadAsync();

        // A page reload creates a new circuit-scoped service on the same DB.
        var reloaded = fixture.CreateService();
        await reloaded.RefreshAsync();

        Assert.Empty(reloaded.Notifications);
        Assert.Equal(0, reloaded.UnreadCount);
        Assert.NotNull((await fixture.Database.Notifications.SingleAsync()).ReadAt);
    }

    [Fact]
    public async Task ResolvedHealthNotice_StaysInHistory_AndRecurrenceNotifiesAgain()
    {
        var health = new StubHealthWarningService
        {
            Warnings =
            [
                new HealthWarning
                {
                    Code = "CRITICAL_ACTIVE",
                    Message = "Critical message",
                    Severity = HealthWarningSeverity.Critical
                }
            ]
        };
        using var fixture = CreateFixture(Guid.NewGuid(), health, isAdmin: true);
        await fixture.Service.RefreshAsync();
        await fixture.Service.MarkAllAsReadAsync();

        health.Warnings = [];
        var resolved = fixture.CreateService();
        await resolved.RefreshAsync();
        Assert.NotNull((await fixture.Database.Notifications.AsNoTracking().SingleAsync()).ResolvedAt);

        health.Warnings =
        [
            new HealthWarning
            {
                Code = "CRITICAL_ACTIVE",
                Message = "Critical message",
                Severity = HealthWarningSeverity.Critical
            }
        ];
        var recurring = fixture.CreateService();
        await recurring.RefreshAsync();

        var notification = Assert.Single(recurring.Notifications);
        Assert.Equal("CRITICAL_ACTIVE", notification.Key);
        var history = await recurring.GetHistoryAsync(0, 20);
        Assert.Equal(2, history.Total);
        Assert.Contains(history.Items, item => item.IsRead && item.IsResolved && item.Id != notification.Id);
    }

    [Fact]
    public async Task GetHistoryAsync_AppliesSearchReadStateDateBoundsAndFilteredCount()
    {
        var userId = Guid.NewGuid();
        using var fixture = CreateFixture(userId, new StubHealthWarningService(), isAdmin: true);
        var from = new DateTimeOffset(2026, 4, 2, 0, 0, 0, TimeSpan.Zero);
        var to = new DateTimeOffset(2026, 4, 3, 0, 0, 0, TimeSpan.Zero);
        var alpha = NotificationEntry.ForHealth(userId, "alpha", "Signing completed: Alpha.exe", from.AddHours(12));
        var delta = NotificationEntry.ForHealth(userId, "delta", "Signing completed: Delta.exe", from.AddHours(10));
        var beta = NotificationEntry.ForHealth(userId, "beta", "Signing failed: Beta.exe", from.AddHours(11));
        var gamma = NotificationEntry.ForHealth(userId, "gamma", "Other notice", to.AddHours(1));
        var old = NotificationEntry.ForHealth(userId, "old", "Signing completed: Old.exe", from.AddDays(-1));
        var otherUser = NotificationEntry.ForHealth(Guid.NewGuid(), "owner", "Signing completed: Owner.exe", from.AddHours(13));
        beta.SetRead(true, from.AddHours(14));
        fixture.Database.Notifications.AddRange(alpha, delta, beta, gamma, old, otherUser);
        await fixture.Database.SaveChangesAsync();

        var unread = await fixture.Service.GetHistoryAsync(
            0, 1, searchText: "SIGNING", isRead: false, fromUtc: from, toUtc: to);
        Assert.Equal(2, unread.Total);
        Assert.Equal("Signing completed: Alpha.exe", Assert.Single(unread.Items).Message);

        var read = await fixture.Service.GetHistoryAsync(
            0, 20, searchText: "SIGNING", isRead: true, fromUtc: from, toUtc: to);
        Assert.Equal("Signing failed: Beta.exe", Assert.Single(read.Items).Message);
        Assert.Equal(1, read.Total);
    }

    [Fact]
    public async Task GetHistoryAsync_MatchesLocalizedSigningPrefix()
    {
        var userId = Guid.NewGuid();
        var localizer = new ServiceCollection()
            .AddLogging()
            .AddLocalization(options => options.ResourcesPath = "Resources")
            .BuildServiceProvider()
            .GetRequiredService<Microsoft.Extensions.Localization.IStringLocalizer<SealForge.Web.SharedResource>>();
        using var fixture = CreateFixture(
            userId,
            new StubHealthWarningService(),
            isAdmin: true,
            messageFormatter: new NotificationMessageFormatter(localizer));
        var job = CreateReadyJob(userId, "tamam.exe");
        var otherJob = CreateReadyJob(userId, "other.exe");
        var dashedJob = CreateReadyJob(userId, "-app.exe");
        var colonJob = CreateReadyJob(userId, "report: final.exe");
        fixture.Database.Notifications.Add(NotificationEntry.ForSigning(
            userId, job, "Signing completed: tamam.exe"));
        fixture.Database.Notifications.Add(NotificationEntry.ForSigning(
            userId, otherJob, "Signing completed: other.exe"));
        fixture.Database.Notifications.Add(NotificationEntry.ForSigning(
            userId, dashedJob, "Signing completed: -app.exe"));
        fixture.Database.Notifications.Add(NotificationEntry.ForSigning(
            userId, colonJob, "Signing completed: report: final.exe"));
        await fixture.Database.SaveChangesAsync();

        var previous = System.Globalization.CultureInfo.CurrentUICulture;
        System.Globalization.CultureInfo.CurrentUICulture =
            System.Globalization.CultureInfo.GetCultureInfo("tr");
        try
        {
            var prefixOnly = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandı");
            Assert.Equal(4, prefixOnly.Total);

            var displayed = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandı: tamam.exe");
            Assert.Equal("Signing completed: tamam.exe",
                Assert.Single(displayed.Items).Message);

            var lowerCase = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "imzalama");
            Assert.Equal(4, lowerCase.Total);

            var filename = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandı: tamam.exe");
            Assert.Equal("Signing completed: tamam.exe",
                Assert.Single(filename.Items).Message);

            var otherFilename = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandı: other");
            Assert.Equal("Signing completed: other.exe",
                Assert.Single(otherFilename.Items).Message);

            var colonOnly = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandı:");
            Assert.Equal(4, colonOnly.Total);

            var wrongFile = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandı: signing");
            Assert.Empty(wrongFile.Items);

            var dashed = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandı: -app.exe");
            Assert.Equal("Signing completed: -app.exe",
                Assert.Single(dashed.Items).Message);

            var suffix = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "tamamlandı: -app.exe");
            Assert.Equal("Signing completed: -app.exe",
                Assert.Single(suffix.Items).Message);

            var partialPrefix = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama:");
            Assert.Empty(partialPrefix.Items);

            var missingColon = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandıapp.exe");
            Assert.Empty(missingColon.Items);

            var secondColon = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandı: final.exe");
            Assert.Empty(secondColon.Items);

            var fullColonName = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "İmzalama tamamlandı: report: final.exe");
            Assert.Equal("Signing completed: report: final.exe",
                Assert.Single(fullColonName.Items).Message);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public async Task GetHistoryAsync_LocalizedSearchMatchesEveryStatus()
    {
        var userId = Guid.NewGuid();
        var localizer = new ServiceCollection()
            .AddLogging()
            .AddLocalization(options => options.ResourcesPath = "Resources")
            .BuildServiceProvider()
            .GetRequiredService<Microsoft.Extensions.Localization.IStringLocalizer<SealForge.Web.SharedResource>>();
        using var fixture = CreateFixture(
            userId,
            new StubHealthWarningService(),
            isAdmin: true,
            messageFormatter: new NotificationMessageFormatter(localizer));
        var pinJob = CreateQueuedJob(userId, "app.exe");
        pinJob.AwaitPin("pin required");
        var approvalJob = new SigningJob("app.nupkg", ArtifactType.Nupkg);
        approvalJob.AssignToUser(userId);
        approvalJob.AuthorizeNupkgInnerLimitOverride(requireAdminApproval: true);
        approvalJob.Enqueue();
        fixture.Database.Notifications.Add(NotificationEntry.ForSigning(
            userId, pinJob, "Job awaiting PIN: app.exe"));
        fixture.Database.Notifications.Add(NotificationEntry.ForSigning(
            userId, approvalJob, "Job awaiting approval: app.exe"));
        await fixture.Database.SaveChangesAsync();

        var previous = System.Globalization.CultureInfo.CurrentUICulture;
        System.Globalization.CultureInfo.CurrentUICulture =
            System.Globalization.CultureInfo.GetCultureInfo("tr");
        try
        {
            var history = await fixture.Service.GetHistoryAsync(
                0, 20, searchText: "bekliyor: app.exe");
            Assert.Equal(2, history.Total);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentUICulture = previous;
        }
    }

    [Fact]
    public async Task RefreshAsync_HidesAdminOnlyHealthWarningsFromNonAdminUsers()
    {
        var health = new StubHealthWarningService
        {
            Warnings =
            [
                new HealthWarning
                {
                    Code = "CRITICAL_ACTIVE",
                    Message = "Critical message",
                    Severity = HealthWarningSeverity.Critical
                }
            ]
        };
        using var fixture = CreateFixture(Guid.NewGuid(), health);

        await fixture.Service.RefreshAsync();

        Assert.Empty(fixture.Service.Notifications);
    }

    [Fact]
    public async Task RefreshAsync_CreatesSigningNotificationsForAllTerminalStatuses_AndExcludesOtherUsers()
    {
        var userId = Guid.NewGuid();
        using var fixture = CreateFixture(userId, new StubHealthWarningService());
        var jobs = new[]
        {
            CreateReadyJob(userId, "ready.exe"),
            CreateFailedJob(userId, "failed.dll"),
            CreateCancelledJob(userId, "cancelled.msi"),
            CreateBlockedJob(userId, "blocked.nupkg"),
            CreateExpiredJob(userId, "expired.exe"),
            CreateFailedJob(Guid.NewGuid(), "other-user.exe")
        };
        fixture.Database.SigningJobs.AddRange(jobs);
        await fixture.Database.SaveChangesAsync();

        await fixture.Service.RefreshAsync();

        var notifications = fixture.Service.Notifications
            .Where(notification => notification.Source == NotificationSource.Signing)
            .ToList();
        Assert.Equal(5, notifications.Count);
        Assert.Contains(notifications, notification => notification.Message == "Signing completed: ready.exe");
        Assert.Contains(notifications, notification => notification.Message == "Signing failed: failed.dll");
        Assert.Contains(notifications, notification => notification.Message == "Signing cancelled: cancelled.msi");
        Assert.Contains(notifications, notification => notification.Message == "Blocked by token state: blocked.nupkg");
        Assert.Contains(notifications, notification => notification.Message == "Signing expired: expired.exe");
        Assert.DoesNotContain(notifications, notification => notification.Message.Contains("other-user.exe", StringComparison.Ordinal));
        Assert.All(notifications, notification => Assert.StartsWith("/jobs?jobId=", notification.TargetUrl));
    }

    [Fact]
    public async Task RefreshAsync_DeduplicatesUnchangedSigningStatus_AndAddsNotificationWhenStatusChanges()
    {
        var userId = Guid.NewGuid();
        using var fixture = CreateFixture(userId, new StubHealthWarningService());
        var job = CreateReadyJob(userId, "sample.exe");
        fixture.Database.SigningJobs.Add(job);
        await fixture.Database.SaveChangesAsync();

        await fixture.Service.RefreshAsync();
        await fixture.Service.RefreshAsync();
        Assert.Single(fixture.Service.Notifications);

        job = fixture.Database.SigningJobs.Single();
        job.Expire();
        await fixture.Database.SaveChangesAsync();
        await fixture.Service.RefreshAsync();

        var signingNotifications = fixture.Service.Notifications
            .Where(notification => notification.Source == NotificationSource.Signing)
            .ToList();
        Assert.Equal(2, signingNotifications.Count);
        Assert.Contains(signingNotifications, notification => notification.Message == "Signing completed: sample.exe");
        Assert.Contains(signingNotifications, notification => notification.Message == "Signing expired: sample.exe");
    }

    [Fact]
    public async Task RefreshAsync_RetainsOnlyTheNewestTwentyNotifications()
    {
        var userId = Guid.NewGuid();
        using var fixture = CreateFixture(userId, new StubHealthWarningService());
        for (var index = 0; index < 25; index++)
            fixture.Database.SigningJobs.Add(CreateFailedJob(userId, $"sample-{index}.exe"));
        await fixture.Database.SaveChangesAsync();

        await fixture.Service.RefreshAsync();

        Assert.Equal(NotificationService.MaxNotificationCount, fixture.Service.Notifications.Count);
        Assert.Equal(25, fixture.Service.UnreadCount);
        var history = await fixture.Service.GetHistoryAsync(20, 20);
        Assert.Equal(25, history.Total);
        Assert.Equal(5, history.Items.Count);
    }

    [Fact]
    public async Task ExpiredNotice_StaysReadAfterReload_AndCanBeOpenedOrMarkedUnreadFromHistory()
    {
        await using var container = PostgreSqlFixture.CreateContainer();
        await container.StartAsync();
        var user = new User("Notification owner");
        using var fixture = CreateFixture(user.Id, new StubHealthWarningService(), connectionString: container.GetConnectionString());
        await fixture.Database.Database.EnsureCreatedAsync();
        fixture.Database.Users.Add(user);
        var job = CreateExpiredJob(user.Id, "sample.exe");
        fixture.Database.SigningJobs.Add(job);
        await fixture.Database.SaveChangesAsync();

        await fixture.Service.RefreshAsync();
        var expired = Assert.Single(fixture.Service.Notifications);
        Assert.Equal($"/jobs?jobId={job.Id}", expired.TargetUrl);
        Assert.True(await fixture.Service.SetReadAsync(expired.Id, isRead: true));
        Assert.Empty(fixture.Service.Notifications);
        Assert.True(await fixture.Service.SetReadAsync(expired.Id, isRead: true));

        using var reloaded = fixture.CreateService();
        await reloaded.RefreshAsync();
        Assert.Empty(reloaded.Notifications);
        var historyItem = Assert.Single((await reloaded.GetHistoryAsync(0, 20)).Items);
        Assert.Equal(expired.Id, historyItem.Id);
        Assert.True(historyItem.IsRead);
        Assert.True(await reloaded.SetReadAsync(expired.Id, isRead: false));
        Assert.False(Assert.Single(reloaded.Notifications).IsRead);
    }

    [Fact]
    public async Task DismissAsync_HidesMatchingRows_ButKeepsThemForDeduplication()
    {
        var userId = Guid.NewGuid();
        using var fixture = CreateFixture(userId, new StubHealthWarningService());
        var job = CreateReadyJob(userId, "dismiss.exe");
        fixture.Database.SigningJobs.Add(job);
        await fixture.Database.SaveChangesAsync();

        await fixture.Service.RefreshAsync();
        Assert.Single(fixture.Service.Notifications);
        Assert.Equal(1, await fixture.Service.DismissAsync(null));

        Assert.Empty(fixture.Service.Notifications);
        Assert.Equal(0, fixture.Service.UnreadCount);

        // The row is kept: a refresh must not recreate the same notice.
        await fixture.Service.RefreshAsync();
        Assert.Empty(fixture.Service.Notifications);
        Assert.Equal(0, (await fixture.Service.GetHistoryAsync(0, 20)).Total);
        Assert.NotNull((await fixture.Database.Notifications.AsNoTracking().SingleAsync()).DismissedAt);
    }

    [Fact]
    public async Task DismissAsync_SelectedIdsOverrideTheActiveFilter()
    {
        var userId = Guid.NewGuid();
        using var fixture = CreateFixture(userId, new StubHealthWarningService(), isAdmin: true);
        var alpha = NotificationEntry.ForHealth(userId, "alpha", "Signing failed: Alpha.exe", DateTimeOffset.UtcNow);
        var beta = NotificationEntry.ForHealth(userId, "beta", "Signing failed: Beta.exe", DateTimeOffset.UtcNow.AddMinutes(-1));
        var gamma = NotificationEntry.ForHealth(userId, "gamma", "Signing failed: Gamma.exe", DateTimeOffset.UtcNow.AddMinutes(-2));
        fixture.Database.Notifications.AddRange(alpha, beta, gamma);
        await fixture.Database.SaveChangesAsync();

        // A filtered delete would match Alpha and Beta only.
        var filter = new NotificationFilter("Alpha");
        Assert.Equal(1, await fixture.Service.DismissAsync([beta.Id], filter));

        var remaining = await fixture.Service.GetHistoryAsync(0, 20);
        Assert.Equal(2, remaining.Total);
        Assert.DoesNotContain(remaining.Items, item => item.Id == beta.Id);
        Assert.Contains(remaining.Items, item => item.Id == alpha.Id);
        Assert.Contains(remaining.Items, item => item.Id == gamma.Id);
    }

    [Fact]
    public async Task MarkAllAsReadAsync_AppliesTheFilter()
    {
        var userId = Guid.NewGuid();
        using var fixture = CreateFixture(userId, new StubHealthWarningService(), isAdmin: true);
        var failed = NotificationEntry.ForHealth(userId, "alpha", "Signing failed: Alpha.exe", DateTimeOffset.UtcNow);
        var completed = NotificationEntry.ForHealth(userId, "beta", "Signing completed: Beta.exe", DateTimeOffset.UtcNow.AddMinutes(-1));
        fixture.Database.Notifications.AddRange(failed, completed);
        await fixture.Database.SaveChangesAsync();

        await fixture.Service.MarkAllAsReadAsync(new NotificationFilter("failed"));

        var history = await fixture.Service.GetHistoryAsync(0, 20);
        Assert.True(history.Items.Single(item => item.Id == failed.Id).IsRead);
        Assert.False(history.Items.Single(item => item.Id == completed.Id).IsRead);
    }

    [Fact]
    public async Task DismissedHealthNotice_ReappearsWhenWarningIsRaisedAgain()
    {
        var health = new StubHealthWarningService
        {
            Warnings = [new HealthWarning { Code = "CRITICAL_ACTIVE", Message = "Critical message", Severity = HealthWarningSeverity.Critical }]
        };
        using var fixture = CreateFixture(Guid.NewGuid(), health, isAdmin: true);
        await fixture.Service.RefreshAsync();
        Assert.Equal(1, await fixture.Service.DismissAsync(null));
        Assert.Empty(fixture.Service.Notifications);

        health.Warnings = [];
        await fixture.Service.RefreshAsync();
        health.Warnings = [new HealthWarning { Code = "CRITICAL_ACTIVE", Message = "Critical again", Severity = HealthWarningSeverity.Critical }];
        await fixture.Service.RefreshAsync();

        var visible = Assert.Single(fixture.Service.Notifications);
        Assert.Equal("Critical again", visible.Message);
    }

    private static SigningJob CreateReadyJob(Guid userId, string fileName)
    {
        var job = CreateQueuedJob(userId, fileName);
        job.StartProcessing();
        job.RecordSignSuccess();
        job.RecordTimestampSuccess();
        job.RecordVerifySuccess();
        job.MarkReadyForDownload($"output/{fileName}");
        return job;
    }

    private static SigningJob CreateExpiredJob(Guid userId, string fileName)
    {
        var job = CreateReadyJob(userId, fileName);
        job.Expire();
        return job;
    }

    private static SigningJob CreateFailedJob(Guid userId, string fileName)
    {
        var job = CreateQueuedJob(userId, fileName);
        job.StartProcessing();
        job.RecordSignFailure("test failure");
        return job;
    }

    private static SigningJob CreateCancelledJob(Guid userId, string fileName)
    {
        var job = CreateQueuedJob(userId, fileName);
        job.Cancel();
        return job;
    }

    private static SigningJob CreateBlockedJob(Guid userId, string fileName)
    {
        var job = CreateQueuedJob(userId, fileName);
        job.BlockByTokenState();
        return job;
    }

    private static SigningJob CreateQueuedJob(Guid userId, string fileName)
    {
        var job = new SigningJob(fileName, ArtifactType.Exe);
        job.AssignToUser(userId);
        job.Enqueue();
        return job;
    }

    private static NotificationFixture CreateFixture(
        Guid userId,
        StubHealthWarningService health,
        bool isAdmin = false,
        string? connectionString = null,
        NotificationMessageFormatter? messageFormatter = null)
    {
        var databaseName = $"NotificationService-{Guid.NewGuid()}";
        var services = new ServiceCollection();
        services.AddSingleton<IHealthWarningService>(health);
        var options = new DbContextOptionsBuilder<SealForgeDbContext>();
        if (connectionString is null)
            options.UseSealForgeInMemoryDatabase(databaseName);
        else
            options.UseNpgsql(connectionString);
        services.AddScoped(_ => new SealForgeDbContext(options.Options));
        var provider = services.BuildServiceProvider();
        var database = new SealForgeDbContext(options.Options);
        var authentication = new FixedAuthenticationStateProvider(userId, isAdmin);
        var service = new NotificationService(
            authentication,
            provider.GetRequiredService<IServiceScopeFactory>(),
            messageFormatter);
        return new NotificationFixture(provider, database, service, authentication);
    }

    private sealed class NotificationFixture : IDisposable
    {
        private readonly FixedAuthenticationStateProvider _authentication;

        public NotificationFixture(
            ServiceProvider provider,
            SealForgeDbContext database,
            NotificationService service,
            FixedAuthenticationStateProvider authentication)
        {
            Provider = provider;
            Database = database;
            Service = service;
            _authentication = authentication;
        }

        public ServiceProvider Provider { get; }
        public SealForgeDbContext Database { get; }
        public NotificationService Service { get; }

        public NotificationService CreateService() => new(
            _authentication,
            Provider.GetRequiredService<IServiceScopeFactory>());

        public void Dispose()
        {
            Service.Dispose();
            Database.Dispose();
            Provider.Dispose();
        }
    }

    private sealed class FixedAuthenticationStateProvider : AuthenticationStateProvider
    {
        private readonly AuthenticationState _state;

        public FixedAuthenticationStateProvider(Guid userId, bool isAdmin)
        {
            List<Claim> claims =
            [
                new(ClaimTypes.NameIdentifier, userId.ToString()),
                new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
                new(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue),
                new(ClaimTypes.Role, "InteractiveUser")
            ];
            if (isAdmin)
                claims.Add(new Claim(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue));

            var identity = new ClaimsIdentity(claims, "Test");
            _state = new AuthenticationState(new ClaimsPrincipal(identity));
        }

        public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
            Task.FromResult(_state);
    }

    private sealed class StubHealthWarningService : IHealthWarningService
    {
        public List<HealthWarning> Warnings { get; set; } = [];

        public Task<List<HealthWarning>> GetWarningsAsync() =>
            Task.FromResult(Warnings);
    }
}
