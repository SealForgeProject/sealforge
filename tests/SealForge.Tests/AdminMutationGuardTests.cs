using System.Security.Claims;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class AdminMutationGuardTests
{
    [Fact]
    public async Task RateLimitUnlock_NonFreshGuard_DeniedBeforePersistence()
    {
        var persistence = new RecordingRateLimitPersistence();
        var service = new RateLimitAdminService(
            new StaticAdminAuthorization(FreshAdmin()),
            new DeniedSessionGuard("MFA re-verification is required for this action."),
            persistence,
            new StaticClientIpAccessor(),
            new UiApiClientRateLimitAdministration());

        var result = await service.UnlockAsync(RateLimitKind.LoginIp, "203.0.113.9");

        Assert.False(result.Succeeded);
        Assert.True(result.RequiresFreshMfa);
        Assert.Equal(0, persistence.UnlockCalls);
    }

    [Fact]
    public async Task PinProvisioning_NonFreshGuard_DeniedBeforeWorkerCall()
    {
        var handler = new CountingHandler();
        var service = new WorkerPinSecretService(
            new HttpClient(handler),
            new StaticAdminAuthorization(FreshAdmin()),
            new DeniedSessionGuard("MFA re-verification is required for this action."));

        var result = await service.StoreEncryptedBlobAsync(new EncryptedPinBlob(
            "key", "wrapped", "nonce", "cipher"));

        Assert.False(result.Success);
        Assert.Contains("Fresh MFA", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, handler.Calls);
    }

    [Fact]
    public async Task RuntimeConfiguration_NavigationlessCaller_DeniedBeforeWrite()
    {
        var inner = new RecordingRuntimeConfigurationService();
        var service = new AdminRuntimeConfigurationService(
            inner,
            new DeniedSessionGuard("MFA re-verification is required for this action."),
            new StaticAdminAuthorization(FreshAdmin()));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.SetValueAsync("artifacts.debug_retention", "true"));

        Assert.Equal(0, inner.SetValueCalls);
    }

    private static AdminActionAuthorization FreshAdmin() => new()
    {
        IsAdmin = true,
        IsMfaAuthenticated = true,
        IsMfaFresh = true,
        AdminUserId = Guid.NewGuid().ToString()
    };

    private sealed class StaticAdminAuthorization(AdminActionAuthorization authorization)
        : IAdminActionAuthorizationService
    {
        public Task<AdminActionAuthorization> GetCurrentAsync() => Task.FromResult(authorization);
    }

    private sealed class DeniedSessionGuard(string reason) : ISessionAuthorizationGuard
    {
        public Task<SessionGuardResult> AuthorizeAsync(
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new SessionGuardResult(false, reason));

        public Task<SessionGuardResult> AuthorizeAsync(
            ClaimsPrincipal principal,
            string category,
            bool requireAdmin = true,
            bool requireMfaFresh = true,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new SessionGuardResult(false, reason));
    }

    private sealed class StaticClientIpAccessor : IClientIpAccessor
    {
        public string? ClientIp => "203.0.113.9";
    }

    private sealed class RecordingRateLimitPersistence : IRateLimitBlockPersistence
    {
        public int UnlockCalls { get; private set; }

        public Task HydrateAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task PersistNewBlocksAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task UnlockAsync(
            RateLimitKind kind,
            string key,
            AuditRecord auditRecord,
            CancellationToken cancellationToken = default)
        {
            UnlockCalls++;
            return Task.CompletedTask;
        }
    }

    private sealed class CountingHandler : HttpMessageHandler
    {
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK));
        }
    }

    private sealed class RecordingRuntimeConfigurationService : IRuntimeConfigurationService
    {
        public int SetValueCalls { get; private set; }

        public RuntimeConfigurationSnapshot Current => RuntimeConfigurationDefaults.DefaultSnapshot;

        public Task<RuntimeConfigurationSnapshot> RefreshAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Current);

        public Task<RuntimeConfigurationChange> SetValueAsync(
            string key,
            string value,
            CancellationToken cancellationToken = default)
        {
            SetValueCalls++;
            return Task.FromResult(new RuntimeConfigurationChange(key, "old", value, true));
        }
    }
}
