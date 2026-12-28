using System.Reflection;
using System.Security.Claims;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using MudBlazor;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Components.Pages;

namespace SealForge.Tests;

public sealed class SuccessfulTransitionLockTests
{
    [Theory]
    [InlineData("totp", "/dashboard")]
    [InlineData("recovery", "/mfa-reenroll")]
    [InlineData("enrollment", "/mfa-reenroll")]
    [InlineData("reset", "/mfa-reenroll")]
    [InlineData("recovery-reset", "/mfa-reenroll")]
    public async Task Login_SuccessKeepsSourceLockedWhileNavigationIsPending(string flow, string destination)
    {
        await using var fixture = new LoginFixture(enrolled: flow != "enrollment", reset: flow);
        var cut = fixture.Render();
        var passwordSubmit = Button(cut, "Sign In");
        await Click(cut, passwordSubmit);

        if (flow is not ("enrollment" or "reset" or "recovery-reset"))
        {
            if (flow is "recovery")
            {
                await Click(cut, Button(cut, "Use recovery code instead"));
                await Set(cut, "RecoveryCode", LoginFixture.Recovery);
                await Click(cut, Button(cut, "Use Recovery Code"));
            }
            else
            {
                await Set(cut, "TotpCode", "123456");
                await Click(cut, Button(cut, "Verify & Sign In"));
            }
        }

        var request = Assert.Single(fixture.Navigation.Requests);
        Assert.Equal(destination, QueryHelpers.ParseQuery(new Uri(request, UriKind.Absolute).Query)["destination"]);
        Assert.All(cut.FindComponents<MudButton>(), button => Assert.True(button.Instance.Disabled));
        var completedAudits = fixture.Audit.AuditRecords.Count;

        // A callback already queued by the old DOM must not start a second login.
        await Click(cut, passwordSubmit);
        if (flow == "totp")
        {
            await Click(cut, Button(cut, "Verifying..."));
            await Click(cut, Button(cut, "Back to Credentials"));
            await Click(cut, Button(cut, "Use recovery code instead"));
        }

        Assert.Single(fixture.Navigation.Requests);
        Assert.Equal(completedAudits, fixture.Audit.AuditRecords.Count);
    }

    [Fact]
    public async Task Login_FailedTotpReleasesSourceForRetry()
    {
        await using var fixture = new LoginFixture();
        fixture.Totp.Outcome = TotpVerificationOutcome.InvalidCode;
        var cut = fixture.Render();
        await Click(cut, Button(cut, "Sign In"));
        await Set(cut, "TotpCode", "123456");
        await Click(cut, Button(cut, "Verify & Sign In"));

        Assert.Empty(fixture.Navigation.Requests);
        Assert.Contains("Invalid TOTP code", cut.Markup);
        Assert.False(Button(cut, "Verify & Sign In").Disabled);
        fixture.Totp.Outcome = TotpVerificationOutcome.Accepted;
        await Click(cut, Button(cut, "Verify & Sign In"));
        Assert.Single(fixture.Navigation.Requests);
        Assert.True(Button(cut, "Verifying...").Disabled);
    }

    [Fact]
    public async Task Login_NavigationFailureReleasesSourceForRetry()
    {
        await using var fixture = new LoginFixture();
        fixture.Navigation.Fail = true;
        var cut = fixture.Render();
        await Click(cut, Button(cut, "Sign In"));
        await Set(cut, "TotpCode", "123456");
        await Click(cut, Button(cut, "Verify & Sign In"));

        Assert.Contains("Navigation could not be started", cut.Markup);
        Assert.False(Button(cut, "Verify & Sign In").Disabled);
        fixture.Navigation.Fail = false;
        await Click(cut, Button(cut, "Verify & Sign In"));
        Assert.Single(fixture.Navigation.Requests);
        Assert.True(Button(cut, "Verifying...").Disabled);
    }

    [Fact]
    public async Task Login_MissingSessionCacheReleasesSourceWithoutNavigation()
    {
        await using var fixture = new LoginFixture(withCache: false);
        var cut = fixture.Render();
        await Click(cut, Button(cut, "Sign In"));
        await Set(cut, "TotpCode", "123456");
        await Click(cut, Button(cut, "Verify & Sign In"));

        Assert.Contains("unable to create session", cut.Markup);
        Assert.Empty(fixture.Navigation.Requests);
        Assert.False(Button(cut, "Verify & Sign In").Disabled);
    }

    [Fact]
    public async Task Login_InFlightTotpRejectsAnotherQueuedSubmit()
    {
        await using var fixture = new LoginFixture();
        fixture.Totp.HoldFirst = true;
        var cut = fixture.Render();
        await Click(cut, Button(cut, "Sign In"));
        await Set(cut, "TotpCode", "123456");
        var submit = Button(cut, "Verify & Sign In");
        var first = Click(cut, submit);
        await fixture.Totp.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        try
        {
            await Click(cut, submit);
            Assert.Equal(1, fixture.Totp.Calls);
        }
        finally
        {
            fixture.Totp.Release.TrySetResult();
            await first;
        }
        Assert.Single(fixture.Navigation.Requests);
    }

    [Fact]
    public async Task Login_CredentialsSuccessLeavesNewMfaViewReadyButRejectsOldSubmit()
    {
        await using var fixture = new LoginFixture();
        var cut = fixture.Render();
        var oldSubmit = Button(cut, "Sign In");
        await Click(cut, oldSubmit);
        Assert.False(Button(cut, "Verify & Sign In").Disabled);
        await Set(cut, "TotpCode", "123456");

        await Click(cut, oldSubmit);
        await Click(cut, Button(cut, "Verify & Sign In"));

        Assert.Single(fixture.Navigation.Requests);
        Assert.Equal(1, fixture.Totp.Calls);
    }

    [Fact]
    public async Task Login_PasswordVisibilityToggle_SwitchesInputType()
    {
        await using var fixture = new LoginFixture();
        var cut = fixture.Render();
        const string passwordSelector = "input[autocomplete='current-password']";
        const string toggleSelector = "button.mud-input-adornment-icon-button";

        Assert.Equal("password", cut.Find(passwordSelector).GetAttribute("type"));
        cut.Find(toggleSelector).Click();
        Assert.Equal("text", cut.Find(passwordSelector).GetAttribute("type"));
        cut.Find(toggleSelector).Click();
        Assert.Equal("password", cut.Find(passwordSelector).GetAttribute("type"));
    }

    private static MudButton Button(IRenderedComponent<Login> cut, string text)
        => cut.FindComponents<MudButton>().Single(button => button.Markup.Contains($">{text}<", StringComparison.Ordinal)
            || button.Find("span.mud-button-label").TextContent.Trim() == text).Instance;

    private static Task Click(IRenderedComponent<Login> cut, MudButton button)
        => cut.InvokeAsync(() => button.OnClick.InvokeAsync());

    private static Task Set(IRenderedComponent<Login> cut, string name, object? value)
        => cut.InvokeAsync(() => typeof(Login).GetProperty(name, BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(cut.Instance, value));

    private sealed class LoginFixture : IAsyncDisposable
    {
        private const string Password = "Synthetic-Password-123!";
        public const string Recovery = "synthetic-recovery-code";
        private readonly BunitContext _context = UiRenderTestHelpers.CreateContext();
        public PendingNavigationManager Navigation { get; } = new();
        public ControlledTotpService Totp { get; } = new();
        public UiAuditService Audit { get; } = new();
        private readonly Guid _realmId;

        public LoginFixture(bool enrolled = true, bool withCache = true, string? reset = null)
        {
            var options = UiRenderTestHelpers.AddDatabase(_context);
            using (var db = new SealForgeDbContext(options))
            {
                var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
                var user = new User("Transition Test", isAdmin: true);
                db.AuthRealms.Add(realm);
                db.Users.Add(user);
                db.SaveChanges();
                var hasher = new PasswordHasher<User>();
                var identity = new UserIdentity("transition", realm, hasher.HashPassword(user, Password));
                user.AddIdentity(identity);
                db.UserIdentities.Add(identity);
                var mfa = new MfaState(user.Id);
                if (enrolled)
                    mfa.MarkEnrolled(new TestSecretProtector().Protect("JBSWY3DPEHPK3PXP"));
                if (reset == "reset")
                    mfa.MarkResetRequired();
                else if (reset == "recovery-reset")
                    mfa.MarkRecoveryCodeReenrollRequired();
                db.MfaStates.Add(mfa);
                db.RecoveryCodes.Add(new RecoveryCode(user.Id, hasher.HashPassword(user, Recovery)));
                db.RuntimeConfigurations.Add(new RuntimeConfiguration("SetupCompleted", "true"));
                db.SaveChanges();
                _realmId = realm.Id;
            }
            _context.Services.AddSingleton<NavigationManager>(Navigation);
            _context.Services.AddSingleton<IAuditService>(Audit);
            _context.Services.AddScoped(sp => new InteractiveLoginService(
                sp.GetRequiredService<SealForgeDbContext>(),
                new TestInteractiveMfaPolicy(), new TestSecretProtector(),
                NullLogger<InteractiveLoginService>.Instance, Audit,
                totpVerificationService: Totp));
            _context.Services.AddSingleton<LoginResultCache>(
                withCache ? new LoginResultCache() : new ThrowingLoginResultCache());
            var httpContext = new DefaultHttpContext { RequestServices = _context.Services };
            httpContext.Connection.RemoteIpAddress = System.Net.IPAddress.Loopback;
            httpContext.Request.Headers.UserAgent = "bUnit-Test";
            _context.Services.AddSingleton<IHttpContextAccessor>(new HttpContextAccessor
            {
                HttpContext = httpContext
            });
        }

        public IRenderedComponent<Login> Render()
        {
            var cut = _context.Render<Login>();
            typeof(Login).GetProperty("SelectedRealmId", BindingFlags.Instance | BindingFlags.NonPublic)!
                .SetValue(cut.Instance, _realmId);
            typeof(Login).GetProperty("Username", BindingFlags.Instance | BindingFlags.NonPublic)!
                .SetValue(cut.Instance, "transition");
            typeof(Login).GetProperty("Password", BindingFlags.Instance | BindingFlags.NonPublic)!
                .SetValue(cut.Instance, Password);
            return cut;
        }

        public ValueTask DisposeAsync() => _context.DisposeAsync();
    }

    private sealed class ThrowingLoginResultCache : LoginResultCache
    {
        public override string Store(ClaimsPrincipal principal, string clientBinding) =>
            throw new InvalidOperationException("Login result cache unavailable.");
    }

    private sealed class PendingNavigationManager : NavigationManager
    {
        public List<string> Requests { get; } = [];
        public bool Fail { get; set; }
        public PendingNavigationManager() => Initialize("http://localhost/", "http://localhost/login");
        protected override void NavigateToCore(string uri, bool forceLoad)
        {
            if (Fail)
                throw new InvalidOperationException("Navigation could not be started");
            Requests.Add(ToAbsoluteUri(uri).ToString());
            // Deliberately leave the original component alive: the new page is not ready yet.
        }
    }

    private sealed class ControlledTotpService : ITotpVerificationService
    {
        public TotpVerificationOutcome Outcome { get; set; } = TotpVerificationOutcome.Accepted;
        public bool HoldFirst { get; set; }
        public int Calls { get; private set; }
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TotpVerificationResult VerifyEnrollmentCode(string secret, string code) => new(Outcome, 1);
        public async Task<TotpVerificationResult> VerifyAndConsumeAsync(Guid id, string code, CancellationToken cancellationToken = default)
        {
            Calls++;
            if (HoldFirst && Calls == 1)
            {
                Started.TrySetResult();
                await Release.Task.WaitAsync(cancellationToken);
            }
            return new(Outcome, 1);
        }
    }
}
