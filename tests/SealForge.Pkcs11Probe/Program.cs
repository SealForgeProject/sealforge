using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Worker.Jsign;

namespace SealForge.Pkcs11Probe;

public sealed class Pkcs11ProbeMarker;

internal static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private static async Task<int> Main(string[] args)
    {
        var trustedRoots = new List<string>();
        var remaining = new List<string>(args.Length);
        for (var index = 0; index < args.Length; index++)
        {
            if (string.Equals(args[index], "--trusted-root", StringComparison.Ordinal) &&
                index + 1 < args.Length)
            {
                trustedRoots.Add(args[++index]);
                continue;
            }

            remaining.Add(args[index]);
        }

        foreach (var root in trustedRoots)
            Pkcs11ModuleCatalog.AddTrustedRootForTests(root);

        if (remaining.Count == 3 && string.Equals(remaining[0], "--status", StringComparison.Ordinal))
            return await RunStatusProbeAsync(remaining[1], remaining[2]);

        if (remaining.Count == 3 && string.Equals(remaining[0], "--target", StringComparison.Ordinal))
            return await RunTargetValidationAsync(remaining[1], remaining[2]);

        return 2;
    }

    /// <summary>
    /// Validates one authorized SigningTarget held in a JSON file. args[1] is
    /// the raw PIN VALUE (never a file path — the legacy plaintext token_pin
    /// file flow was removed); the probe wraps it in an EncryptedPinStore so
    /// consumers exercise the production lease path.
    /// </summary>
    private static async Task<int> RunTargetValidationAsync(string targetJsonPath, string pinValue)
    {
        var target = JsonSerializer.Deserialize<SigningTarget>(
            await File.ReadAllTextAsync(targetJsonPath), JsonOptions);
        if (target is null)
            return 2;

        using var store = CreatePinStore();
        await StorePinAsync(store, pinValue);

        var provider = new Pkcs11KeyAccessProvider(store);
        var result = await provider.SelectKeyAsync(target, CancellationToken.None);

        Console.WriteLine(JsonSerializer.Serialize(result, JsonOptions));
        return result.Success ? 0 : 1;
    }

    private static async Task<int> RunStatusProbeAsync(
        string modulePath,
        string pinValue)
    {
        var services = new ServiceCollection();
        services.AddHttpClient("TimestampProbe");
        using var serviceProvider = services.BuildServiceProvider();

        ISecretFileLeaseProvider leaseProvider = CreatePinStore();
        if (!string.IsNullOrWhiteSpace(pinValue))
        {
            await StorePinAsync((EncryptedPinStore)leaseProvider, pinValue);
        }

        var probe = new HardwareTokenStatusProbe(
            new JsignOptions
            {
                Pkcs11ModulePath = modulePath
            },
            new AuthenticodeVerificationOptions(),
            serviceProvider.GetRequiredService<IHttpClientFactory>(),
            serviceProvider.GetRequiredService<IServiceScopeFactory>(),
            leaseProvider,
            new WorkerTokenConfigurationResolver(
                new JsignOptions { Pkcs11ModulePath = modulePath },
                serviceProvider.GetRequiredService<IServiceScopeFactory>()));

        var status = await probe.GetStatusAsync();
        Console.WriteLine(JsonSerializer.Serialize(status, JsonOptions));
        return 0;
    }

    private static EncryptedPinStore CreatePinStore()
    {
        var root = Path.Combine(Path.GetTempPath(), $"sealforge-probe-{Guid.NewGuid():N}");
        return new EncryptedPinStore(new EncryptedPinStoreOptions
        {
            BlobPath = Path.Combine(root, "pin", "encrypted-pin.blob"),
            LeaseDirectory = Path.Combine(root, "leases")
        });
    }

    private static async Task StorePinAsync(EncryptedPinStore store, string pin)
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(
            Convert.FromBase64String(store.PublicKey.PublicKeySpkiBase64),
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
            var blob = new EncryptedPinBlob(
                store.PublicKey.KeyId,
                Convert.ToBase64String(rsa.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256)),
                Convert.ToBase64String(nonce),
                Convert.ToBase64String(authenticatedCiphertext));
            await store.StoreEncryptedBlobAsync(blob, CancellationToken.None);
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
}
