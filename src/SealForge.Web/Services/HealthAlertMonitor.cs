using Microsoft.EntityFrameworkCore;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Services;

/// <summary>
/// Evaluates notifiable health warnings in the background and keeps one open
/// notification per enabled administrator. Critical warnings and selected
/// operational/security warnings are included; recovery resolves the
/// notification without an administrator having the UI open.
/// </summary>
public sealed class HealthAlertMonitor : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<HealthAlertMonitor> _logger;

    public HealthAlertMonitor(
        IServiceScopeFactory scopeFactory,
        ILogger<HealthAlertMonitor> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await timer.WaitForNextTickAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }

            try
            {
                await SynchronizeAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Health alert synchronization failed");
            }
        }
    }

    private async Task SynchronizeAsync(CancellationToken cancellationToken)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var adminIds = await db.Users
            .AsNoTracking()
            .Where(user => user.IsAdmin && user.Enabled && user.DeletedAt == null)
            .Select(user => user.Id)
            .ToListAsync(cancellationToken);
        if (adminIds.Count == 0)
            return;

        var health = scope.ServiceProvider.GetRequiredService<IHealthWarningService>();
        var warnings = await health.GetWarningsAsync();
        await HealthNotificationSynchronizer.SynchronizeAsync(
            db, adminIds, warnings, cancellationToken);
    }
}
