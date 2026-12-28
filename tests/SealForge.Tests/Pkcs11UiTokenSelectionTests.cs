using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Entities;
using SealForge.Infrastructure.Persistence;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>
/// The removed legacy model let an administrator "select" a certificate at runtime
/// (selected slot/label/thumbprint runtime keys, startup selectors, environment
/// overrides). The current contract has no selection at all: the worker resolves the
/// token and timestamp policy from PostgreSQL only, and every signing step must match
/// an exact authorized target, failing closed on any mismatch before a PIN lease exists.
/// </summary>
public sealed class Pkcs11UiTokenSelectionTests
{
    private const string SelectedThumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

    [Fact]
    public async Task MissingPermissionModule_FailsClosedWithoutAcquiringAPinLease()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sf-ui-token-test-{Guid.NewGuid():N}");
        var missingModule = Path.Combine(root, "missing-pkcs11.so");
        try
        {
            var leaseProvider = new RecordingLeaseProvider();
            var keyAccess = new Pkcs11KeyAccessProvider(leaseProvider);

            var result = await keyAccess.SelectKeyAsync(Target(missingModule));

            Assert.False(result.Success);
            Assert.Contains("unavailable", result.Message ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, leaseProvider.AcquireCalls);
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task InvalidTargetIdentity_FailsClosedBeforeAnyPinLease()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sf-ui-token-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var modulePath = Path.Combine(root, "vendor-pkcs11.so");
        await File.WriteAllTextAsync(modulePath, "fixture");
        try
        {
            var leaseProvider = new RecordingLeaseProvider();
            var keyAccess = new Pkcs11KeyAccessProvider(leaseProvider);

            var result = await keyAccess.SelectKeyAsync(Target(modulePath) with
            {
                CertificateThumbprint = "ABCD",
                CertificateFingerprint = "ABCD"
            });

            Assert.False(result.Success);
            Assert.Contains("thumbprint", result.Message ?? string.Empty, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, leaseProvider.AcquireCalls);
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task WorkerResolvesTokenAndTimestampOnlyFromPostgreSql()
    {
        var databaseName = $"token-ui-selection-{Guid.NewGuid():N}";
        var services = new ServiceCollection();
        services.AddDbContext<SealForgeDbContext>(options =>
            options.UseSealForgeInMemoryDatabase(databaseName));
        await using var provider = services.BuildServiceProvider();

        var token = SigningTestInventory.Token();
        const string canonicalTimestampUrl = "https://tsa.example.invalid/";
        token.SetOperationalSettings(canonicalTimestampUrl, false);
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            db.RegisteredTokens.Add(token);
            // Legacy global rows must not influence the worker.
            db.RuntimeConfigurations.Add(
                new RuntimeConfiguration("signing.timestamp_url", "http://legacy-env.example/"));
            db.RuntimeConfigurations.Add(
                new RuntimeConfiguration("token.selected.thumbprint", SelectedThumbprint));
            await db.SaveChangesAsync();
        }

        var options = new JsignOptions
        {
            Pkcs11ModulePath = "/legacy/env/module.so",
            Pkcs11Slot = "9",
            TimestampUrl = "http://legacy-env.example/"
        };
        var resolver = new WorkerTokenConfigurationResolver(
            options, provider.GetRequiredService<IServiceScopeFactory>());

        await resolver.RefreshAsync();

        Assert.Equal(token.ModulePath, options.Pkcs11ModulePath);
        Assert.Equal(token.SlotId.ToString(), options.Pkcs11Slot);
        Assert.Equal(canonicalTimestampUrl, options.TimestampUrl);
        Assert.DoesNotContain(SelectedThumbprint, options.Pkcs11ModulePath ?? string.Empty);
    }

    [Fact]
    public async Task WorkerWithoutRegisteredToken_ClearsModuleAndSlotInsteadOfSelectingADefault()
    {
        var databaseName = $"token-ui-selection-{Guid.NewGuid():N}";
        var services = new ServiceCollection();
        services.AddDbContext<SealForgeDbContext>(options =>
            options.UseSealForgeInMemoryDatabase(databaseName));
        await using var provider = services.BuildServiceProvider();

        var options = new JsignOptions
        {
            Pkcs11ModulePath = "/usr/lib/pkcs11/first-present.so",
            Pkcs11Slot = "0",
            TimestampUrl = "http://legacy-env.example/"
        };
        var resolver = new WorkerTokenConfigurationResolver(
            options, provider.GetRequiredService<IServiceScopeFactory>());

        await resolver.RefreshAsync();

        Assert.Null(options.Pkcs11ModulePath);
        Assert.Null(options.Pkcs11Slot);
        // No TSA is configured and there is no fallback URL: signing stays blocked.
        Assert.Null(options.TimestampUrl);
    }

    [Fact]
    public async Task WorkerRejectsNonHttpTimestampConfiguration()
    {
        var databaseName = $"token-ui-selection-{Guid.NewGuid():N}";
        var services = new ServiceCollection();
        services.AddDbContext<SealForgeDbContext>(options =>
            options.UseSealForgeInMemoryDatabase(databaseName));
        await using var provider = services.BuildServiceProvider();
        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
            var token = SigningTestInventory.Token();
            token.SetOperationalSettings("file:///etc/shadow", false);
            db.RegisteredTokens.Add(token);
            await db.SaveChangesAsync();
        }

        var options = new JsignOptions { TimestampUrl = "https://before.example/" };
        var resolver = new WorkerTokenConfigurationResolver(
            options, provider.GetRequiredService<IServiceScopeFactory>());

        await resolver.RefreshAsync();

        Assert.Null(options.TimestampUrl);
    }

    private static SigningTarget Target(string modulePath) => new(
        RegisteredTokenId: Guid.NewGuid(),
        TokenCertificateId: Guid.NewGuid(),
        ModulePath: modulePath,
        SlotId: 7,
        TokenSerial: "TOKEN-SERIAL-1",
        TokenManufacturer: "Vendor",
        CertificateThumbprint: SelectedThumbprint,
        CertificateFingerprint: new string('B', 64),
        CertificateLabel: "token-label",
        KeyId: "A1B2");

    /// <summary>
    /// Records secret-file lease requests so a fail-closed target validation can be
    /// proven never to touch (or materialize) the PIN secret.
    /// </summary>
    private sealed class RecordingLeaseProvider : ISecretFileLeaseProvider
    {
        public int AcquireCalls { get; private set; }

        public Task<SecretFileLease?> AcquireLeaseAsync(
            string secretName,
            Guid? registeredTokenId = null,
            CancellationToken cancellationToken = default)
        {
            AcquireCalls++;
            return Task.FromResult<SecretFileLease?>(
                new SecretFileLease(Path.Combine(Path.GetTempPath(), $"sf-lease-{Guid.NewGuid():N}")));
        }

        public Task<SecretFileLeaseStatus> GetStatusAsync(
            string secretName,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new SecretFileLeaseStatus(
                Configured: true,
                Exists: true,
                Readable: true,
                OwnerOnly: true,
                HasContent: true,
                Available: true,
                IsEncryptedStore: true,
                IsZeroized: false));

        public Task<bool> ZeroizeAsync(string secretName, CancellationToken cancellationToken = default)
            => Task.FromResult(true);

        public Task<SecretFileLease> MaterializeAsync(
            ReadOnlyMemory<byte> secret,
            string purpose,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new SecretFileLease(Path.Combine(Path.GetTempPath(), $"sf-lease-{Guid.NewGuid():N}")));
    }
}
