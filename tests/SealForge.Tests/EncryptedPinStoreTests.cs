using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

public sealed class EncryptedPinStoreTests
{
    [Fact]
    public async Task StoreAndAcquire_UsesAuthenticatedEncryptedBlobAndDeletesLease()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-test-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            var leaseDirectory = Path.Combine(root.FullName, "leases");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                LeaseDirectory = leaseDirectory
            });
            var expectedPin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            var blob = Encrypt(store.PublicKey, expectedPin);

            await store.StoreEncryptedBlobAsync(blob);

            Assert.True(File.Exists(blobPath));
            var storedBlobBytes = await File.ReadAllBytesAsync(blobPath);
            Assert.DoesNotContain(expectedPin, Encoding.UTF8.GetString(storedBlobBytes));
            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                var mode = File.GetUnixFileMode(blobPath);
                Assert.Equal(UnixFileMode.UserRead, mode &
                    (UnixFileMode.UserRead | UnixFileMode.UserWrite |
                     UnixFileMode.GroupRead | UnixFileMode.GroupWrite |
                     UnixFileMode.OtherRead | UnixFileMode.OtherWrite));
            }

            var status = await store.GetStatusAsync("token_pin");
            Assert.True(status.Available);
            Assert.True(status.IsEncryptedStore);
            Assert.False(status.IsZeroized);

            var lease = await store.AcquireLeaseAsync("token_pin");
            Assert.NotNull(lease);
            Assert.True(File.Exists(lease!.FilePath));
            Assert.Equal(expectedPin, await File.ReadAllTextAsync(lease.FilePath));
            await lease.DisposeAsync();
            Assert.False(File.Exists(lease.FilePath));

            await store.ZeroizeAsync("token_pin");
            Assert.False(File.Exists(blobPath));
            var zeroized = await store.GetStatusAsync("token_pin");
            Assert.True(zeroized.IsZeroized);
            Assert.False(zeroized.Available);
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task Lease_RejectsPinBoundToAnotherToken()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-binding-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            var firstTokenId = Guid.NewGuid();
            var secondTokenId = Guid.NewGuid();
            var pin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            await store.StoreEncryptedBlobAsync(
                Encrypt(store.PublicKey, pin) with { RegisteredTokenId = firstTokenId });

            Assert.Null(await store.AcquireLeaseAsync("token_pin", secondTokenId));

            var lease = await store.AcquireLeaseAsync("token_pin", firstTokenId);
            Assert.NotNull(lease);
            Assert.Equal(pin, await File.ReadAllTextAsync(lease!.FilePath));
            await lease.DisposeAsync();

            await store.StoreEncryptedBlobAsync(
                Encrypt(store.PublicKey, pin) with { RegisteredTokenId = null });
            var unbound = await store.AcquireLeaseAsync("token_pin", secondTokenId);
            Assert.NotNull(unbound);
            await unbound!.DisposeAsync();
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task PrepareAndActivate_ChangesActiveBlobOnlyAtActivation()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-prepare-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            var activePin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            var preparedPin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            await store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, activePin));

            var migrationId = Guid.NewGuid();
            await store.PrepareEncryptedBlobAsync(Encrypt(store.PublicKey, preparedPin), migrationId);

            var before = await store.AcquireLeaseAsync("token_pin");
            Assert.NotNull(before);
            Assert.Equal(activePin, await File.ReadAllTextAsync(before!.FilePath));
            await before.DisposeAsync();
            var preparedPath = blobPath + ".migration.pending." + migrationId.ToString("N");
            Assert.True(File.Exists(preparedPath));

            await store.InvalidateActiveBlobAsync();
            Assert.Null(await store.AcquireLeaseAsync("token_pin"));
            await store.ActivatePreparedBlobAsync(migrationId);

            Assert.False(File.Exists(preparedPath));
            var after = await store.AcquireLeaseAsync("token_pin");
            Assert.NotNull(after);
            Assert.Equal(preparedPin, await File.ReadAllTextAsync(after!.FilePath));
            await after.DisposeAsync();
            Assert.True((await store.GetStatusAsync("token_pin")).Available);
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task ActivatePreparedBlob_AfterAnotherPinAppeared_DoesNotOverwrite()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-stale-activation-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            await store.StoreEncryptedBlobAsync(
                Encrypt(store.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));
            var migrationId = Guid.NewGuid();
            await store.PrepareEncryptedBlobAsync(
                Encrypt(store.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))),
                migrationId);
            await store.InvalidateActiveBlobAsync();
            var newerPin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            await store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, newerPin));

            await Assert.ThrowsAsync<InvalidOperationException>(
                () => store.ActivatePreparedBlobAsync(migrationId));

            var lease = await store.AcquireLeaseAsync("token_pin");
            Assert.NotNull(lease);
            Assert.Equal(newerPin, await File.ReadAllTextAsync(lease!.FilePath));
            await lease.DisposeAsync();
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task InvalidateActiveBlob_BlocksLeasesButKeepsPreparedBlobActivatable()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-invalidate-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            await store.StoreEncryptedBlobAsync(
                Encrypt(store.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));
            var migrationId = Guid.NewGuid();
            var preparedPin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            await store.PrepareEncryptedBlobAsync(
                Encrypt(store.PublicKey, preparedPin),
                migrationId);

            await store.InvalidateActiveBlobAsync();

            Assert.False(File.Exists(blobPath));
            Assert.Null(await store.AcquireLeaseAsync("token_pin"));

            await store.ActivatePreparedBlobAsync(migrationId);

            var lease = await store.AcquireLeaseAsync("token_pin");
            Assert.NotNull(lease);
            Assert.Equal(preparedPin, await File.ReadAllTextAsync(lease!.FilePath));
            await lease.DisposeAsync();
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task DiscardPreparedBlob_LeavesActivePinUnchanged()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-discard-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            var activePin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            await store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, activePin));
            var migrationId = Guid.NewGuid();
            await store.PrepareEncryptedBlobAsync(
                Encrypt(store.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))),
                migrationId);

            await store.DiscardPreparedBlobAsync(migrationId);

            Assert.False(File.Exists(blobPath + ".migration.pending." + migrationId.ToString("N")));
            var lease = await store.AcquireLeaseAsync("token_pin");
            Assert.NotNull(lease);
            Assert.Equal(activePin, await File.ReadAllTextAsync(lease!.FilePath));
            await lease.DisposeAsync();
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task ActivatePreparedBlob_WithoutPreparation_FailsAndKeepsActivePin()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-activate-missing-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            var activePin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            await store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, activePin));

            await Assert.ThrowsAsync<InvalidOperationException>(
                () => store.ActivatePreparedBlobAsync(Guid.NewGuid()));

            var lease = await store.AcquireLeaseAsync("token_pin");
            Assert.NotNull(lease);
            Assert.Equal(activePin, await File.ReadAllTextAsync(lease!.FilePath));
            await lease.DisposeAsync();
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task PrepareEncryptedBlob_InvalidBlob_DoesNotChangeActiveOrStage()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-prepare-invalid-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            var activePin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            await store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, activePin));

            await Assert.ThrowsAnyAsync<Exception>(() => store.PrepareEncryptedBlobAsync(
                new EncryptedPinBlob("wrong-key", "wrapped", "nonce", "cipher"),
                Guid.NewGuid()));

            Assert.Empty(Directory.GetFiles(
                Path.GetDirectoryName(blobPath)!, "*.migration.pending.*"));
            var lease = await store.AcquireLeaseAsync("token_pin");
            Assert.NotNull(lease);
            Assert.Equal(activePin, await File.ReadAllTextAsync(lease!.FilePath));
            await lease.DisposeAsync();
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task MaterializeEncryptedBlob_UsesProvidedPinWithoutChangingActiveBlob()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-transient-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            var activePin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            var transientPin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            await store.StoreEncryptedBlobAsync(Encrypt(store.PublicKey, activePin));

            await using var transientLease = await store.MaterializeEncryptedBlobAsync(
                Encrypt(store.PublicKey, transientPin),
                "migration-preview");

            Assert.True(File.Exists(transientLease.FilePath));
            Assert.Equal(transientPin, await File.ReadAllTextAsync(transientLease.FilePath));

            await using var activeLease = await store.AcquireLeaseAsync("token_pin");
            Assert.NotNull(activeLease);
            Assert.Equal(activePin, await File.ReadAllTextAsync(activeLease!.FilePath));
            Assert.True((await store.GetStatusAsync("token_pin")).Available);
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task FailedZeroize_StillBlocksNewLeaseAndReportsFailure()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        var root = Directory.CreateTempSubdirectory("sealforge-pin-zeroize-fail-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            var markerPath = Path.Combine(root.FullName, "state", "zeroized");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                ZeroizedMarkerPath = markerPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            await store.StoreEncryptedBlobAsync(
                Encrypt(store.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));

            var backing = Path.Combine(root.FullName, "pin", "backing.blob");
            File.Move(blobPath, backing);
            File.CreateSymbolicLink(blobPath, backing);

            var removed = await store.ZeroizeAsync("token_pin");

            Assert.False(removed);
            Assert.True(File.Exists(backing));
            Assert.True(File.Exists(markerPath));
            Assert.Null(await store.AcquireLeaseAsync("token_pin"));
            var status = await store.GetStatusAsync("token_pin");
            Assert.True(status.IsZeroized);
            Assert.False(status.Available);
            Assert.Contains(status.FailureCode, new[] { "PIN_ZEROIZED", "SYMLINK_NOT_ALLOWED" });

            store.Dispose();
            using var restarted = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                ZeroizedMarkerPath = markerPath,
                LeaseDirectory = Path.Combine(root.FullName, "restarted-leases")
            });
            Assert.Null(await restarted.AcquireLeaseAsync("token_pin"));
            Assert.True((await restarted.GetStatusAsync("token_pin")).IsZeroized);
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task FailedZeroize_WithUndeletableKey_WritesAnIndependentDurableMarker()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS())
            return;

        var root = Directory.CreateTempSubdirectory("sealforge-pin-zeroize-independent-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            var keyPath = Path.Combine(root.FullName, "pin", "private-key.der");
            var markerDirectory = Path.Combine(root.FullName, "state");
            var markerPath = Path.Combine(markerDirectory, "zeroized");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                ZeroizedMarkerPath = markerPath,
                KeyPath = keyPath,
                PersistKey = true,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            await store.StoreEncryptedBlobAsync(
                Encrypt(store.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));

            // The blob cannot be removed and the persisted key cannot be
            // deleted; the pin-state volume is also unwritable.
            var backingBlob = Path.Combine(root.FullName, "pin", "backing.blob");
            File.Move(blobPath, backingBlob);
            File.CreateSymbolicLink(blobPath, backingBlob);
            var backingKey = Path.Combine(root.FullName, "pin", "backing-key.der");
            File.Move(keyPath, backingKey);
            File.CreateSymbolicLink(keyPath, backingKey);
            Directory.Delete(markerDirectory);
            await File.WriteAllTextAsync(markerDirectory, "not-a-directory");

            var removed = await store.ZeroizeAsync("token_pin");

            Assert.False(removed);
            var legacyMarker = blobPath + ".zeroized";
            Assert.True(File.Exists(legacyMarker));
            Assert.Null(await store.AcquireLeaseAsync("token_pin"));

            // A restart migrates the fallback marker and stays zeroized.
            File.Delete(markerDirectory);
            Directory.CreateDirectory(markerDirectory);
            store.Dispose();
            using var restarted = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                ZeroizedMarkerPath = markerPath,
                KeyPath = keyPath,
                PersistKey = true,
                LeaseDirectory = Path.Combine(root.FullName, "restarted-leases")
            });
            Assert.True(File.Exists(markerPath));
            Assert.False(File.Exists(legacyMarker));
            Assert.Null(await restarted.AcquireLeaseAsync("token_pin"));
            Assert.True((await restarted.GetStatusAsync("token_pin")).IsZeroized);
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task KeyAreaZeroizationMarker_BlocksLeasesAndReportsZeroized()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-key-marker-");
        try
        {
            var keyPath = Path.Combine(root.FullName, "pin", "private-key.der");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob"),
                KeyPath = keyPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            await File.WriteAllTextAsync(keyPath + ".zeroized", "zeroized");

            Assert.Null(await store.AcquireLeaseAsync("token_pin"));
            Assert.True((await store.GetStatusAsync("token_pin")).IsZeroized);
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task StoringANewPin_ClearsLegacyAndKeyAreaZeroizationMarkers()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-clear-markers-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            var keyPath = Path.Combine(root.FullName, "pin", "private-key.der");
            var fallbackMarker = Path.Combine(root.FullName, "processing", "pin-zeroized");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                KeyPath = keyPath,
                FallbackZeroizedMarkerPath = fallbackMarker,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });

            await store.StoreEncryptedBlobAsync(
                Encrypt(store.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));
            await File.WriteAllTextAsync(blobPath + ".zeroized", "zeroized");
            await File.WriteAllTextAsync(keyPath + ".zeroized", "zeroized");
            await File.WriteAllTextAsync(fallbackMarker, "zeroized");

            await store.StoreEncryptedBlobAsync(
                Encrypt(store.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));

            Assert.False(File.Exists(blobPath + ".zeroized"));
            Assert.False(File.Exists(keyPath + ".zeroized"));
            Assert.False(File.Exists(fallbackMarker));
            Assert.NotNull(await store.AcquireLeaseAsync("token_pin"));
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task LegacyZeroizedMarker_IsMigratedToTheSeparateMarkerVolume()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-legacy-marker-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            var markerPath = Path.Combine(root.FullName, "state", "zeroized");
            Directory.CreateDirectory(Path.GetDirectoryName(blobPath)!);
            await File.WriteAllTextAsync(blobPath, "legacy");
            await File.WriteAllTextAsync(blobPath + ".zeroized", "zeroized");

            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                ZeroizedMarkerPath = markerPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });

            Assert.True(File.Exists(markerPath));
            Assert.False(File.Exists(blobPath + ".zeroized"));
            Assert.True((await store.GetStatusAsync("token_pin")).IsZeroized);
            Assert.Null(await store.AcquireLeaseAsync("token_pin"));
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task TamperedCiphertext_IsRejectedWithoutExposingPlaintext()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-tamper-");
        try
        {
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob"),
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            var blob = Encrypt(
                store.PublicKey,
                Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));
            var ciphertext = Convert.FromBase64String(blob.Ciphertext);
            ciphertext[^1] ^= 0x01;
            var tampered = blob with
            {
                Ciphertext = Convert.ToBase64String(ciphertext)
            };

            await Assert.ThrowsAnyAsync<CryptographicException>(
                () => store.StoreEncryptedBlobAsync(tampered));
            var status = await store.GetStatusAsync("token_pin");
            Assert.False(status.Available);
            Assert.Equal("BLOB_MISSING", status.FailureCode);
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task BlobEncryptedForAnotherWorkerKey_IsUnavailable()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-key-");
        try
        {
            using var original = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = Path.Combine(root.FullName, "original", "encrypted-pin.blob"),
                LeaseDirectory = Path.Combine(root.FullName, "original-leases")
            });
            var blob = Encrypt(
                original.PublicKey,
                Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));
            await original.StoreEncryptedBlobAsync(blob);

            using var restarted = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = Path.Combine(root.FullName, "original", "encrypted-pin.blob"),
                LeaseDirectory = Path.Combine(root.FullName, "restarted-leases")
            });
            var status = await restarted.GetStatusAsync("token_pin");

            Assert.False(status.Available);
            Assert.Equal("BLOB_INVALID_OR_TAMPERED", status.FailureCode);
            Assert.Null(await restarted.AcquireLeaseAsync("token_pin"));
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task ZeroizedStore_PreventsJsignFromStarting()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-sign-");
        try
        {
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob"),
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            });
            await store.StoreEncryptedBlobAsync(
                Encrypt(store.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));
            await store.ZeroizeAsync("token_pin");

            const string timestampUrl = "https://tsa.invalid/";
            var options = new JsignOptions
            {
                ExecutablePath = "/bin/true",
                Pkcs11ModulePath = "/bin/true",
                TimestampUrl = timestampUrl
            };
            var target = new SealForge.Application.Dtos.SigningTarget(
                RegisteredTokenId: Guid.NewGuid(),
                TokenCertificateId: Guid.NewGuid(),
                ModulePath: "/bin/true",
                SlotId: 7,
                TokenSerial: "TOKEN-SERIAL-1",
                TokenManufacturer: "Vendor",
                CertificateThumbprint: new string('A', 40),
                CertificateFingerprint: new string('B', 64),
                CertificateLabel: "token-label",
                KeyId: "A1B2",
                TimestampUrl: timestampUrl);
            var tool = new JsignSigningTool(
                options,
                new JsignCommandBuilder(),
                keyAccessProvider: new ZeroizedLeaseTestKeyAccessProvider(),
                secretFileLeaseProvider: store);
            var result = await tool.SignAsync(
                Path.Combine(root.FullName, "artifact.exe"),
                SealForge.Domain.Enums.ArtifactType.Exe,
                target);

            Assert.False(result.Success);
            Assert.Contains("PIN secret provider", result.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }
    private sealed class ZeroizedLeaseTestKeyAccessProvider : SealForge.Application.Interfaces.IKeyAccessProvider
    {
        public Task<SealForge.Application.Interfaces.KeyAccessResult> SelectKeyAsync(
            SealForge.Application.Dtos.SigningTarget target,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new SealForge.Application.Interfaces.KeyAccessResult(
                true, target.KeyId, "validated for test", target.CertificateLabel, target.SlotId));
    }

    [Fact]
    public async Task PersistEnabled_RestartRetainsPrivateKeyAndEncryptedBlob()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-persist-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            var keyPath = Path.Combine(root.FullName, "pin", "private-key.der");
            var pin = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            string keyId;

            using (var first = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                KeyPath = keyPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases-1"),
                PersistKey = true
            }))
            {
                keyId = first.PublicKey.KeyId;
                await first.StoreEncryptedBlobAsync(Encrypt(first.PublicKey, pin));
            }

            Assert.True(File.Exists(keyPath));
            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
                Assert.Equal(UnixFileMode.UserRead, File.GetUnixFileMode(keyPath));

            using var restarted = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                KeyPath = keyPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases-2"),
                PersistKey = true
            });
            Assert.Equal(keyId, restarted.PublicKey.KeyId);
            var status = await restarted.GetStatusAsync("token_pin");
            Assert.True(status.Available);
            Assert.True(status.IsPersistent);
            await using var lease = await restarted.AcquireLeaseAsync("token_pin");
            Assert.NotNull(lease);
            Assert.Equal(pin, await File.ReadAllTextAsync(lease!.FilePath));
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task PersistDisabled_RestartRequiresAdminReentryWithNewWorkerKey()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-ephemeral-");
        try
        {
            var blobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob");
            var keyPath = Path.Combine(root.FullName, "pin", "private-key.der");
            string firstKeyId;

            using (var first = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                KeyPath = keyPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases-1")
            }))
            {
                firstKeyId = first.PublicKey.KeyId;
                await first.StoreEncryptedBlobAsync(
                    Encrypt(first.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));
            }

            Assert.False(File.Exists(keyPath));
            using var restarted = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = blobPath,
                KeyPath = keyPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases-2")
            });
            Assert.NotEqual(firstKeyId, restarted.PublicKey.KeyId);
            var awaiting = await restarted.GetStatusAsync("token_pin");
            Assert.False(awaiting.Available);
            Assert.False(awaiting.IsPersistent);
            Assert.Equal("BLOB_INVALID_OR_TAMPERED", awaiting.FailureCode);

            await restarted.StoreEncryptedBlobAsync(
                Encrypt(restarted.PublicKey, Convert.ToHexString(RandomNumberGenerator.GetBytes(16))));
            Assert.True((await restarted.GetStatusAsync("token_pin")).Available);
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    [Fact]
    public async Task TokenPinPersistenceToggle_WritesAndRemovesPrivateKeyWithoutRestartingWorker()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-pin-toggle-");
        try
        {
            var databaseName = $"pin-policy-{Guid.NewGuid():N}";
            var services = new ServiceCollection();
            services.AddDbContext<SealForgeDbContext>(options =>
                options.UseSealForgeInMemoryDatabase(databaseName));
            await using var provider = services.BuildServiceProvider();
            await using (var scope = provider.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
                db.RegisteredTokens.Add(SigningTestInventory.Token());
                await db.SaveChangesAsync();
            }

            var resolver = new WorkerTokenConfigurationResolver(
                new JsignOptions(),
                provider.GetRequiredService<IServiceScopeFactory>());
            var keyPath = Path.Combine(root.FullName, "pin", "private-key.der");
            using var store = new EncryptedPinStore(new EncryptedPinStoreOptions
            {
                BlobPath = Path.Combine(root.FullName, "pin", "encrypted-pin.blob"),
                KeyPath = keyPath,
                LeaseDirectory = Path.Combine(root.FullName, "leases")
            }, resolver);

            Assert.False((await store.GetStatusAsync("token_pin")).IsPersistent);

            await SetPinPersistAsync(provider, true);
            Assert.True((await store.GetStatusAsync("token_pin")).IsPersistent);
            Assert.True(File.Exists(keyPath));

            await SetPinPersistAsync(provider, false);
            Assert.False((await store.GetStatusAsync("token_pin")).IsPersistent);
            Assert.False(File.Exists(keyPath));
        }
        finally
        {
            TryDeleteDirectory(root.FullName);
        }
    }

    private static async Task SetPinPersistAsync(IServiceProvider provider, bool value)
    {
        await using var scope = provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var token = await db.RegisteredTokens.SingleAsync();
        token.SetOperationalSettings(token.TimestampUrl, value);
        await db.SaveChangesAsync();
    }

    private static EncryptedPinBlob Encrypt(PinPublicKeyResponse publicKey, string pin)
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(
            Convert.FromBase64String(publicKey.PublicKeySpkiBase64),
            out _);

        var aesKey = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = Encoding.UTF8.GetBytes(pin);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        try
        {
            using var aes = new AesGcm(aesKey, 16);
            aes.Encrypt(nonce, plaintext, ciphertext, tag);
            var authenticatedCiphertext = new byte[ciphertext.Length + tag.Length];
            Buffer.BlockCopy(ciphertext, 0, authenticatedCiphertext, 0, ciphertext.Length);
            Buffer.BlockCopy(tag, 0, authenticatedCiphertext, ciphertext.Length, tag.Length);
            return new EncryptedPinBlob(
                publicKey.KeyId,
                Convert.ToBase64String(rsa.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256)),
                Convert.ToBase64String(nonce),
                Convert.ToBase64String(authenticatedCiphertext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aesKey);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(ciphertext);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch
        {
            // Test cleanup only.
        }
    }
}
