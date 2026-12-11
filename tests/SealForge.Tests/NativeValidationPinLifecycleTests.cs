using System.Runtime.Versioning;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

/// <summary>Failed native validation must clear the PIN before another queued validation can lease it.</summary>
[SupportedOSPlatform("linux")]
public sealed class NativeValidationPinLifecycleTests
{
    [Fact]
    public async Task FailedSession_PreventsAnotherPinLeaseBeforeReturningToCaller()
    {
        var root = Directory.CreateTempSubdirectory("sealforge-failed-native-session-").FullName;
        try
        {
            var module = Path.Combine(root, "invalid.so");
            var pinPath = Path.Combine(root, "unit-test-lease");
            await File.WriteAllTextAsync(module, "deliberately not a PKCS11 module");
            await File.WriteAllTextAsync(pinPath, "unit-test-value");
            var leases = new RecordingLeases(pinPath);
            var provider = new Pkcs11KeyAccessProvider(leases);
            var target = new SigningTarget(Guid.NewGuid(), Guid.NewGuid(), module, 0, "serial", "vendor",
                new string('A', 40), new string('B', 64), "leaf", "01");

            Assert.False((await provider.SelectKeyAsync(target)).Success);
            Assert.False((await provider.SelectKeyAsync(target)).Success);
            Assert.Equal(1, leases.MaterializedLeases);
            Assert.False(leases.Available);
        }
        finally { Directory.Delete(root, true); }
    }

    private sealed class RecordingLeases(string path) : ISecretFileLeaseProvider
    {
        public bool Available { get; private set; } = true;
        public int MaterializedLeases { get; private set; }
        public Task<SecretFileLease?> AcquireLeaseAsync(string name, Guid? registeredTokenId = null, CancellationToken ct = default)
        {
            if (!Available) return Task.FromResult<SecretFileLease?>(null);
            MaterializedLeases++;
            return Task.FromResult<SecretFileLease?>(new SecretFileLease(path));
        }
        public Task<bool> ZeroizeAsync(string name, CancellationToken ct = default)
        {
            Available = false;
            return Task.FromResult(true);
        }
        public Task<SecretFileLeaseStatus> GetStatusAsync(string name, CancellationToken ct = default) =>
            Task.FromResult(new SecretFileLeaseStatus(true, true, true, true, true, Available, true, !Available));
        public Task<SecretFileLease> MaterializeAsync(ReadOnlyMemory<byte> secret, string purpose, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}
