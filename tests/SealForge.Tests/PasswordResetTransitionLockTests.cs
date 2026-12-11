using System.Net;
using System.Reflection;
using System.Security.Claims;
using Bunit;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;
using SealForge.Infrastructure.Persistence;
using SealForge.Web.Auth;
using SealForge.Web.Components.Pages;

namespace SealForge.Tests;

public sealed class PasswordResetTransitionLockTests
{
    [Fact]
    public async Task PasswordReset_SuccessViewRejectsTheOldSubmitWithoutConsumingAgain()
    {
        await using var context = CreateContext();
        var db = context.Services.GetRequiredService<SealForgeDbContext>();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        var user = new User("Reset Test", isAdmin: true);
        db.AuthRealms.Add(realm);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var identity = new UserIdentity("reset-test", realm, new PasswordHasher<User>().HashPassword(user, "Synthetic-Old-Password-123!"));
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        await db.SaveChangesAsync();
        var generated = await context.Services.GetRequiredService<AdminPasswordResetService>()
            .GenerateOperatorResetCodeAsync(user.Id, user.Id);
        var cut = context.Render<PasswordReset>();
        Set(cut, "resetCodeInput", generated.PlaintextCode);
        Set(cut, "newPasswordInput", "Synthetic-New-Password-123!");
        Set(cut, "confirmPasswordInput", "Synthetic-New-Password-123!");
        var oldSubmit = cut.FindComponent<MudButton>().Instance;
        await cut.InvokeAsync(() => oldSubmit.OnClick.InvokeAsync());
        Assert.Contains("Password has been successfully reset!", cut.Markup);
        var audit = (UiAuditService)context.Services.GetRequiredService<IAuditService>();
        var records = audit.AuditRecords.Count;
        await cut.InvokeAsync(() => oldSubmit.OnClick.InvokeAsync());
        Assert.Equal(records, audit.AuditRecords.Count);
        Assert.All(cut.FindComponents<MudAlert>(), alert => Assert.Equal(Severity.Success, alert.Instance.Severity));
        Assert.Contains("href=\"/login\"", cut.Markup);
    }

    [Fact]
    public async Task SuccessfulPasswordReset_ClearsDurableConsumeBlock()
    {
        await using var context = CreateContext();
        var persistence = new RecordingRateLimitBlockPersistence();
        context.Services.AddSingleton<IRateLimitBlockPersistence>(persistence);
        context.Services.GetRequiredService<IHttpContextAccessor>().HttpContext!
            .Connection.RemoteIpAddress = IPAddress.Parse("198.51.100.22");

        var db = context.Services.GetRequiredService<SealForgeDbContext>();
        var realm = new AuthRealm("Local", AuthRealmProviderType.Local);
        var user = new User("Reset Test", isAdmin: true);
        db.AuthRealms.Add(realm);
        db.Users.Add(user);
        await db.SaveChangesAsync();
        var identity = new UserIdentity(
            "reset-test",
            realm,
            new PasswordHasher<User>().HashPassword(user, "Synthetic-Old-Password-123!"));
        user.AddIdentity(identity);
        db.UserIdentities.Add(identity);
        await db.SaveChangesAsync();
        var generated = await context.Services.GetRequiredService<AdminPasswordResetService>()
            .GenerateOperatorResetCodeAsync(user.Id, user.Id);
        var cut = context.Render<PasswordReset>();
        Set(cut, "resetCodeInput", generated.PlaintextCode);
        Set(cut, "newPasswordInput", "Synthetic-New-Password-123!");
        Set(cut, "confirmPasswordInput", "Synthetic-New-Password-123!");

        await cut.InvokeAsync(() => cut.FindComponent<MudButton>().Instance.OnClick.InvokeAsync());

        Assert.Contains("Password has been successfully reset!", cut.Markup);
        Assert.Equal(
            [new RateLimitBlockKey(RateLimitKind.PasswordResetConsume, "198.51.100.22")],
            persistence.ClearedBlocks);
    }

    [Fact]
    public async Task PasswordReset_InvalidInputLeavesTheSourceReadyToRetry()
    {
        await using var context = CreateContext();
        var cut = context.Render<PasswordReset>();
        await cut.InvokeAsync(() => cut.FindComponent<MudButton>().Instance.OnClick.InvokeAsync());
        Assert.Contains("Reset code is required.", cut.Markup);
        Assert.False(cut.FindComponent<MudButton>().Instance.Disabled);
    }

    private static void Set(IRenderedComponent<PasswordReset> cut, string name, string value)
        => typeof(PasswordReset).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(cut.Instance, value);

    private static BunitContext CreateContext()
    {
        var context = UiRenderTestHelpers.CreateContext();
        UiRenderTestHelpers.AddDatabase(context);
        UiRenderTestHelpers.AddHttpContext(context, new ClaimsPrincipal(new ClaimsIdentity()));
        context.Services.AddSingleton<IAuditService>(new UiAuditService());
        context.Services.AddScoped<AdminPasswordResetService>();
        context.Services.AddSingleton<IPasswordResetRateLimiter>(new UiPasswordResetRateLimiter());
        if (context.Services.All(descriptor => descriptor.ServiceType != typeof(IRateLimitBlockPersistence)))
            context.Services.AddSingleton<IRateLimitBlockPersistence>(new UiRateLimitBlockPersistence());
        return context;
    }

    private sealed class RecordingRateLimitBlockPersistence : IRateLimitBlockPersistence
    {
        public IReadOnlyList<RateLimitBlockKey> ClearedBlocks { get; private set; } = [];

        public Task HydrateAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task PersistNewBlocksAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task ClearAfterSuccessAsync(
            IReadOnlyCollection<RateLimitBlockKey> blocks,
            CancellationToken cancellationToken = default)
        {
            ClearedBlocks = blocks.ToList();
            return Task.CompletedTask;
        }

        public Task UnlockAsync(
            RateLimitKind kind,
            string key,
            AuditRecord auditRecord,
            CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
