using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Worker.Jsign;

/// <summary>Refreshes status metadata and timestamp policy only from PostgreSQL.</summary>
public sealed class WorkerTokenConfigurationResolver(JsignOptions options, IServiceScopeFactory scopeFactory)
{
    private readonly SemaphoreSlim _refreshGate = new(1, 1);

    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        await _refreshGate.WaitAsync(cancellationToken);
        try
        {
            var token = await ReadActiveRegistrationAsync(cancellationToken);
            options.RegisteredTokenId = token?.Id;
            var configuredModulePath = token?.ModulePath?.Trim();
            options.Pkcs11ModulePath =
                !string.IsNullOrWhiteSpace(configuredModulePath) &&
                Pkcs11ModuleCatalog.IsTrustedModulePath(configuredModulePath)
                    ? Pkcs11ModuleCatalog.ResolveTrustedModulePath(configuredModulePath)
                    : null;
            options.Pkcs11Slot = token?.SlotId.ToString(CultureInfo.InvariantCulture);
            options.RegisteredTokenSerial = string.IsNullOrWhiteSpace(token?.Serial)
                ? null
                : token.Serial.Trim();
            options.RegisteredTokenManufacturer = string.IsNullOrWhiteSpace(token?.Manufacturer)
                ? null
                : token.Manufacturer.Trim();
            options.TimestampUrl = TimestampAuthorityUrl.TryNormalize(token?.TimestampUrl, out var timestampUrl, out _) &&
                !string.IsNullOrWhiteSpace(timestampUrl)
                    ? timestampUrl
                    : null;
        }
        catch
        {
            options.RegisteredTokenId = null;
            options.Pkcs11ModulePath = null;
            options.Pkcs11Slot = null;
            options.RegisteredTokenSerial = null;
            options.RegisteredTokenManufacturer = null;
            options.TimestampUrl = null;
            throw;
        }
        finally { _refreshGate.Release(); }
    }

    public async Task<bool> ReadPinPersistencePolicyAsync(CancellationToken cancellationToken = default)
    {
        await _refreshGate.WaitAsync(cancellationToken);
        try
        {
            var token = await ReadActiveRegistrationAsync(cancellationToken);
            return token?.PinPersist ?? false;
        }
        finally { _refreshGate.Release(); }
    }

    public async Task<bool> ReadPinSingleUsePolicyAsync(CancellationToken cancellationToken = default)
    {
        await _refreshGate.WaitAsync(cancellationToken);
        try
        {
            var token = await ReadActiveRegistrationAsync(cancellationToken);
            return token?.PinSingleUse ?? false;
        }
        finally { _refreshGate.Release(); }
    }

    /// <summary>
    /// Records the slot where the registered token currently appears. The slot
    /// is diagnostic metadata only; signing resolves it live from the serial
    /// and manufacturer and never trusts this value.
    /// </summary>
    public async Task UpdateLastSeenSlotAsync(
        Guid tokenId,
        ulong slotId,
        CancellationToken cancellationToken = default)
    {
        await _refreshGate.WaitAsync(cancellationToken);
        try
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var token = await db.RegisteredTokens
                .SingleOrDefaultAsync(
                    candidate => candidate.Enabled && candidate.Id == tokenId,
                    cancellationToken);
            if (token is null || token.SlotId == slotId)
                return;

            token.UpdateLastSeenSlot(slotId);
            await db.SaveChangesAsync(cancellationToken);
        }
        finally { _refreshGate.Release(); }
    }

    private async Task<ActiveRegistration?> ReadActiveRegistrationAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        return await db.RegisteredTokens.AsNoTracking()
            .Where(token => token.Enabled)
            .Select(token => new ActiveRegistration(
                token.Id,
                token.ModulePath,
                token.SlotId,
                token.Serial,
                token.Manufacturer,
                token.TimestampUrl,
                token.PinPersist,
                token.PinSingleUse))
            .SingleOrDefaultAsync(cancellationToken);
    }

    private sealed record ActiveRegistration(
        Guid Id,
        string ModulePath,
        ulong SlotId,
        string Serial,
        string Manufacturer,
        string TimestampUrl,
        bool PinPersist,
        bool PinSingleUse);
}
