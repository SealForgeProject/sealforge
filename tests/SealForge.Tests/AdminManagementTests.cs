using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.Caching.Memory;
using SealForge.Domain.Entities;
using SealForge.Web.Auth;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class UserDomainManagementTests
{
    [Fact]
    public void Disable_DisablesUserAndRotatesSecurityStamp()
    {
        var user = new User("Test User");
        var originalStamp = user.SecurityStamp;

        user.Disable();

        Assert.False(user.Enabled);
        Assert.NotEqual(originalStamp, user.SecurityStamp);
    }

    [Fact]
    public void Enable_EnablesUserAndRotatesSecurityStamp()
    {
        var user = new User("Test User");
        user.Disable();
        var disabledStamp = user.SecurityStamp;

        user.Enable();

        Assert.True(user.Enabled);
        Assert.NotEqual(disabledStamp, user.SecurityStamp);
    }

    [Fact]
    public void RepeatingSameSecurityState_DoesNotRotateSecurityStamp()
    {
        var user = new User("Test User");

        user.Enable();
        var enabledStamp = user.SecurityStamp;
        user.Enable();
        Assert.Equal(enabledStamp, user.SecurityStamp);

        user.SetIsAdmin(false);
        Assert.Equal(enabledStamp, user.SecurityStamp);
    }

    [Fact]
    public void SetIsAdmin_WhenRoleChanges_RotatesSecurityStamp()
    {
        var user = new User("Test User");
        var originalStamp = user.SecurityStamp;

        user.SetIsAdmin(true);

        Assert.True(user.IsAdmin);
        Assert.NotEqual(originalStamp, user.SecurityStamp);
    }
}

public sealed class SigningAssignmentDomainManagementTests
{
    [Fact]
    public void Configure_ForUser_SetsUserAndClearsApiClient()
    {
        var assignment = new SigningAssignment("Windows signing");
        var userId = Guid.NewGuid();
        var certificateId = Guid.NewGuid();

        assignment.Configure(" Windows signing ", userId, null, certificateId, enabled: true);

        Assert.Equal(userId, assignment.UserId);
        Assert.Null(assignment.ApiClientId);
        Assert.Equal("Windows signing", assignment.Name);
        Assert.Equal(certificateId, assignment.TokenCertificateId);
        Assert.NotEqual(Guid.Empty, assignment.Revision);
        Assert.True(assignment.Enabled);
    }

    [Fact]
    public void Configure_ReassignsUserAssignmentToApiClient()
    {
        var assignment = new SigningAssignment("Windows signing");
        var firstCertificateId = Guid.NewGuid();
        var firstRevision = Guid.Empty;
        assignment.Configure("Windows signing", Guid.NewGuid(), null, firstCertificateId, enabled: true);
        firstRevision = assignment.Revision;
        var apiClientId = Guid.NewGuid();
        var secondCertificateId = Guid.NewGuid();

        assignment.Configure("Release signing", null, apiClientId, secondCertificateId, enabled: false);

        Assert.Equal("Release signing", assignment.Name);
        Assert.Null(assignment.UserId);
        Assert.Equal(apiClientId, assignment.ApiClientId);
        Assert.Equal(secondCertificateId, assignment.TokenCertificateId);
        Assert.NotEqual(firstCertificateId, assignment.TokenCertificateId);
        Assert.NotEqual(firstRevision, assignment.Revision);
        Assert.False(assignment.Enabled);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public void Configure_RequiresExactlyOnePrincipal(bool hasUser, bool hasApiClient)
    {
        var assignment = new SigningAssignment("Windows signing");
        Guid? userId = hasUser ? Guid.NewGuid() : null;
        Guid? apiClientId = hasApiClient ? Guid.NewGuid() : null;

        Assert.Throws<ArgumentException>(() =>
            assignment.Configure("Windows signing", userId, apiClientId, Guid.NewGuid(), enabled: true));
    }

    [Fact]
    public void Configure_RejectsBlankName()
    {
        var assignment = new SigningAssignment("Windows signing");

        Assert.Throws<ArgumentException>(() =>
            assignment.Configure(" ", Guid.NewGuid(), null, Guid.NewGuid(), enabled: true));
    }

    [Fact]
    public void Configure_RejectsMissingEnrolledCertificate()
    {
        var assignment = new SigningAssignment("Windows signing");

        Assert.Throws<ArgumentException>(() =>
            assignment.Configure("Windows signing", Guid.NewGuid(), null, Guid.Empty, enabled: true));
    }

    [Fact]
    public void Configure_RejectsEmptyPrincipalId()
    {
        var assignment = new SigningAssignment("Windows signing");

        Assert.Throws<ArgumentException>(() =>
            assignment.Configure("Windows signing", Guid.Empty, null, Guid.NewGuid(), enabled: true));
    }
}

public sealed class AdminMutationAuthorizationTests
{
    [Fact]
    public async Task InteractiveMfaUserWithoutAdminClaim_IsDenied()
    {
        var (service, _, _) = CreateService(
            isAdmin: false,
            mfaVerifiedAt: DateTimeOffset.UtcNow);

        var result = await service.GetCurrentAsync();

        Assert.False(result.IsAdmin);
        Assert.False(result.IsMfaAuthenticated);
        Assert.False(result.IsMfaFresh);
        Assert.Null(result.AdminUserId);
    }

    [Fact]
    public async Task FreshInteractiveAdmin_IsAuthorizedForHighRiskMutation()
    {
        var (service, _, _) = CreateService(
            isAdmin: true,
            mfaVerifiedAt: DateTimeOffset.UtcNow);

        var result = await service.GetCurrentAsync();

        Assert.True(result.IsAdmin);
        Assert.True(result.IsMfaAuthenticated);
        Assert.True(result.IsMfaFresh);
        Assert.True(Guid.TryParse(result.AdminUserId, out _));
    }

    [Fact]
    public async Task StaleInteractiveAdmin_UsesSessionBoundReVerificationTicket()
    {
        var (service, ticketStore, principal) = CreateService(
            isAdmin: true,
            mfaVerifiedAt: DateTimeOffset.UtcNow.Subtract(
                AuthConstants.HighRiskActionMfaFreshnessWindow + TimeSpan.FromSeconds(1)));

        var result = await service.GetCurrentAsync();

        Assert.True(result.IsAdmin);
        Assert.True(result.IsMfaAuthenticated);
        Assert.False(result.IsMfaFresh);

        ticketStore.MarkVerified(principal, DateTimeOffset.UtcNow);
        result = await service.GetCurrentAsync();

        Assert.True(result.IsMfaFresh);
        var userId = Guid.Parse(result.AdminUserId!);
        Assert.False(ticketStore.IsFresh(userId, "another-session"));

        ticketStore.Remove(principal);
        result = await service.GetCurrentAsync();

        Assert.False(result.IsMfaFresh);

        ticketStore.MarkVerified(principal, DateTimeOffset.UtcNow);
        Assert.True((await service.GetCurrentAsync()).IsMfaFresh);

        ticketStore.MarkVerified(
            principal,
            DateTimeOffset.UtcNow.Subtract(
                AuthConstants.HighRiskActionMfaFreshnessWindow + TimeSpan.FromSeconds(1)));
        result = await service.GetCurrentAsync();

        Assert.False(result.IsMfaFresh);
    }

    private static (
        DefaultAdminActionAuthorizationService Service,
        MfaReVerificationTicketStore TicketStore,
        ClaimsPrincipal Principal) CreateService(
        bool isAdmin,
        DateTimeOffset? mfaVerifiedAt)
    {
        var claims = new List<Claim>
        {
            new(AuthConstants.AuthMethodClaim, AuthConstants.AuthMethodInteractive),
            new(AuthConstants.AdminUserIdClaim, Guid.NewGuid().ToString()),
            new(ClaimTypes.Role, "InteractiveUser"),
            new(AuthConstants.MfaAuthenticatedClaim, AuthConstants.MfaAuthenticatedValue),
            new(AuthConstants.SessionIdClaim, "test-admin-sid-" + Guid.NewGuid().ToString("N")[..8]),
            new(AuthConstants.SessionCreatedAtClaim, DateTimeOffset.UtcNow.ToString("O")),
        };

        if (isAdmin)
            claims.Add(new Claim(AuthConstants.AdminRoleClaim, AuthConstants.AdminRoleValue));
        if (mfaVerifiedAt.HasValue)
            claims.Add(new Claim(AuthConstants.MfaVerifiedAtClaim, mfaVerifiedAt.Value.ToString("O")));

        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "InteractiveCookie"));
        var ticketStore = new MfaReVerificationTicketStore(
            new MemoryCache(new MemoryCacheOptions()),
            TimeProvider.System);
        var service = new DefaultAdminActionAuthorizationService(
            new StaticAuthStateProvider(principal),
            ticketStore);
        return (service, ticketStore, principal);
    }

    private sealed class StaticAuthStateProvider(ClaimsPrincipal principal) : AuthenticationStateProvider
    {
        public override Task<AuthenticationState> GetAuthenticationStateAsync() =>
            Task.FromResult(new AuthenticationState(principal));
    }
}
