using System.Reflection;
using System.Security.Claims;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using MudBlazor;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;
using SealForge.Web.Auth;
using SealForge.Web.Components.Pages;
using SealForge.Web.Components.Shared;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class EnrollmentTransitionLockTests
{
    [Fact]
    public async Task Reenroll_SuccessEnablesRecoveryViewButLocksItsContinueDuringNavigation()
    {
        await using var context = CreateContext();
        var cut = context.Render<MfaReenroll>();
        await Update(cut, "verificationCode", "123456");
        var oldVerify = FindButton(cut, "sf-mfa-verify");
        await Click(cut, oldVerify);

        Assert.Contains("MFA Setup Complete", cut.Markup);
        var proceed = FindButton(cut, "sf-mfa-proceed");
        Assert.False(proceed.Disabled);
        var db = context.Services.GetRequiredService<SealForgeDbContext>();
        var recoveryIds = await db.RecoveryCodes.Select(code => code.Id).ToArrayAsync();
        await Click(cut, oldVerify);
        Assert.Equal(recoveryIds.Order(), (await db.RecoveryCodes.Select(code => code.Id).ToArrayAsync()).Order());

        await Click(cut, proceed);
        Assert.All(cut.FindComponents<MudButton>(), button => Assert.True(button.Instance.Disabled));
        await Click(cut, proceed);
        Assert.Equal(new[] { "/auth/signout" },
            ((PendingNavigation)context.Services.GetRequiredService<NavigationManager>()).Requests);
    }

    [Fact]
    public async Task Reenroll_WritesOneCompleteAuditEventWithActorAndOutcome()
    {
        await using var context = CreateContext();
        var cut = context.Render<MfaReenroll>();
        await Update(cut, "verificationCode", "123456");
        await Click(cut, FindButton(cut, "sf-mfa-verify"));

        var db = context.Services.GetRequiredService<SealForgeDbContext>();
        var userId = (await db.Users.SingleAsync()).Id;
        var auditEvent = Assert.Single(await db.AuditEvents.ToListAsync());
        Assert.Equal("MfaEnrollment", auditEvent.Category);
        Assert.Equal(AuditEventTypes.MfaEnrollmentSuccess, auditEvent.EventType);
        Assert.Equal(AuditOutcomes.Success, auditEvent.Outcome);
        Assert.Equal(AuditActorTypes.User, auditEvent.ActorType);
        Assert.Equal(userId, auditEvent.ActorUserId);
        Assert.DoesNotContain(await db.AuditEvents.ToListAsync(),
            entry => entry.Category == "MfaReenroll");
    }

    [Fact]
    public async Task Reenroll_DoesNotReplaceAnEnrollmentCommittedByAnotherRequest()
    {
        await using var context = CreateContext();
        var cut = context.Render<MfaReenroll>();
        await Update(cut, "verificationCode", "123456");

        // A second tab completes enrollment after this page loaded.
        var db = context.Services.GetRequiredService<SealForgeDbContext>();
        var state = await db.MfaStates.SingleAsync();
        var protectedData = new TestSecretProtector().Protect("JBSWY3DPEHPK3PXP");
        state.MarkEnrolled(protectedData);
        await db.SaveChangesAsync();

        await Click(cut, FindButton(cut, "sf-mfa-verify"));

        Assert.Contains("MFA is already configured", cut.Markup);
        Assert.Empty(await db.RecoveryCodes.ToListAsync());
        await db.Entry(state).ReloadAsync();
        Assert.Equal(protectedData, state.MfaProtectedData);
    }

    [Fact]
    public async Task Reenroll_LogoutCannotBeRepeatedWhileTheDestinationIsPending()
    {
        await using var context = CreateContext(enrolled: true);
        var cut = context.Render<MfaReenroll>();
        var logout = FindButton(cut, "sf-mfa-logout");
        await Click(cut, logout);
        Assert.True(FindButton(cut, "sf-mfa-logout").Disabled);
        await Click(cut, logout);
        Assert.Equal(new[] { "/auth/signout" },
            ((PendingNavigation)context.Services.GetRequiredService<NavigationManager>()).Requests);
    }

    [Fact]
    public async Task Reenroll_NavigationFailureRestoresTheRecoveryActions()
    {
        await using var context = CreateContext();
        var navigation = (PendingNavigation)context.Services.GetRequiredService<NavigationManager>();
        var cut = context.Render<MfaReenroll>();
        await Update(cut, "verificationCode", "123456");
        await Click(cut, FindButton(cut, "sf-mfa-verify"));
        navigation.Fail = true;
        await Click(cut, FindButton(cut, "sf-mfa-proceed"));

        Assert.Contains("Unable to start navigation", cut.Markup);
        Assert.False(FindButton(cut, "sf-mfa-proceed").Disabled);
        navigation.Fail = false;
        await Click(cut, FindButton(cut, "sf-mfa-proceed"));
        Assert.Single(navigation.Requests);
    }

    [Fact]
    public async Task EnrollmentPanel_StartOverIsUnavailableDuringVerification()
    {
        await using var context = UiRenderTestHelpers.CreateContext();
        var cut = context.Render<MfaEnrollmentPanel>(parameters => parameters
            .Add(panel => panel.IsVerifying, true)
            .Add(panel => panel.OnStartOver, () => { }));
        Assert.True(FindButton(cut, "sf-mfa-start-over").Disabled);
    }

    private static MudButton FindButton<T>(IRenderedComponent<T> cut, string cssClass) where T : ComponentBase
        => cut.FindComponents<MudButton>().Single(button =>
            (button.Instance.Class ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Contains(cssClass, StringComparer.Ordinal)).Instance;

    private static Task Click<T>(IRenderedComponent<T> cut, MudButton button) where T : ComponentBase
        => cut.InvokeAsync(() => button.OnClick.InvokeAsync());

    private static async Task Update<T>(IRenderedComponent<T> cut, string name, object value) where T : ComponentBase
    {
        await cut.InvokeAsync(() =>
        {
            var property = typeof(T).GetProperty(name, BindingFlags.Instance | BindingFlags.NonPublic);
            if (property is not null)
                property.SetValue(cut.Instance, value);
            else
                typeof(T).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(cut.Instance, value);
        });
        cut.Render();
    }

    private static BunitContext CreateContext(bool enrolled = false)
    {
        var context = UiRenderTestHelpers.CreateContext();
        var options = UiRenderTestHelpers.AddDatabase(context);
        var user = new User("Enrollment Test");
        Guid realmId;
        using (var db = new SealForgeDbContext(options))
        {
            var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
            db.AuthRealms.Add(realm);
            db.Users.Add(user);
            var identity = new UserIdentity("etest", realm, "hashed");
            user.AddIdentity(identity);
            db.SaveChanges();
            realmId = realm.Id;
            var mfa = new MfaState(user.Id);
            if (enrolled)
                mfa.MarkEnrolled(new TestSecretProtector().Protect("JBSWY3DPEHPK3PXP"));
            db.MfaStates.Add(mfa);
            db.SaveChanges();
        }
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(AuthConstants.AdminUserIdClaim, user.Id.ToString()),
                new Claim(AuthConstants.RealmIdClaim, realmId.ToString())
            ], "SyntheticTest"));
        UiRenderTestHelpers.AddHttpContext(context, principal);
        context.Services.AddSingleton<NavigationManager>(new PendingNavigation());
        context.Services.AddSingleton<ISecretProtector>(new TestSecretProtector());
        context.Services.AddSingleton<ITotpVerificationService>(new AcceptingTotp());
        context.Services.AddSingleton<IAuditService>(new UiAuditService());
        return context;
    }

    private sealed class AcceptingTotp : ITotpVerificationService
    {
        public TotpVerificationResult VerifyEnrollmentCode(string secret, string code)
            => new(TotpVerificationOutcome.Accepted, 1);
        public Task<TotpVerificationResult> VerifyAndConsumeAsync(Guid id, string code, CancellationToken cancellationToken = default)
            => Task.FromResult(new TotpVerificationResult(TotpVerificationOutcome.Accepted, 1));
    }

    private sealed class PendingNavigation : NavigationManager
    {
        public List<string> Requests { get; } = [];
        public bool Fail { get; set; }
        public PendingNavigation() => Initialize("http://localhost/", "http://localhost/setup");
        protected override void NavigateToCore(string uri, bool forceLoad)
        {
            if (Fail)
                throw new InvalidOperationException("Navigation could not be started");
            Requests.Add(uri);
        }
    }
}
