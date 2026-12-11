using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Worker.Jsign;

namespace SealForge.Tests;

public sealed class SigningNativeBoundaryTests
{
    [Theory]
    [InlineData("thumbprint")]
    [InlineData("fingerprint")]
    [InlineData("keyid")]
    public async Task MalformedHex_IsRejectedBeforeAnyPinLease(string field)
    {
        var leases = new CountingLeaseProvider();
        var target = new SigningTarget(Guid.NewGuid(), Guid.NewGuid(), "/usr/lib/softhsm/libsofthsm2.so", 0,
            "serial", "vendor", new string('A', 40), new string('B', 64), "release", "01");
        target = field switch
        {
            "thumbprint" => target with { CertificateThumbprint = "-" + target.CertificateThumbprint },
            "fingerprint" => target with { CertificateFingerprint = " " + target.CertificateFingerprint },
            _ => target with { KeyId = "0:1" }
        };
        var result = await new Pkcs11KeyAccessProvider(leases).SelectKeyAsync(target);
        Assert.False(result.Success);
        Assert.Equal(0, leases.Calls);
    }

    private sealed class CountingLeaseProvider : ISecretFileLeaseProvider
    {
        public int Calls { get; private set; }
        public Task<SecretFileLease?> AcquireLeaseAsync(string secretName, Guid? registeredTokenId = null, CancellationToken cancellationToken = default)
        { Calls++; return Task.FromResult<SecretFileLease?>(null); }
        public Task<SecretFileLeaseStatus> GetStatusAsync(string secretName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public Task<bool> ZeroizeAsync(string secretName, CancellationToken cancellationToken = default) => Task.FromResult(true);
        public Task<SecretFileLease> MaterializeAsync(ReadOnlyMemory<byte> secret, string purpose, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }
}
