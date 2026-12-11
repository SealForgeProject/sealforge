using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using SealForge.Infrastructure.Security;

namespace SealForge.Tests;

public class SecretProtectorTests
{
    [Fact]
    public void MissingKey_WithFailOnMissingKey_ThrowsImmediately()
    {
        var missingPath = Path.Combine(Path.GetTempPath(), $"sealforge-missing-key-{Guid.NewGuid():N}");

        var exception = Assert.Throws<InvalidOperationException>(() =>
            new FileBasedSecretProtector(missingPath, failOnMissingKey: true));

        Assert.Contains("required in production", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void MissingKey_WithoutExplicitFallback_ThrowsImmediately()
    {
        var missingPath = Path.Combine(Path.GetTempPath(), $"sealforge-missing-key-{Guid.NewGuid():N}");

        var exception = Assert.Throws<InvalidOperationException>(() =>
            new FileBasedSecretProtector(missingPath, failOnMissingKey: false));

        Assert.Contains("required", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MissingKey_WithExplicitDevelopmentFallback_UsesDevelopmentFallback()
    {
        var missingPath = Path.Combine(Path.GetTempPath(), $"sealforge-missing-key-{Guid.NewGuid():N}");

        var protector = new FileBasedSecretProtector(
            missingPath,
            failOnMissingKey: false,
            allowDevelopmentFallback: true);

        var protectedValue = protector.Protect("test-secret");

        Assert.Equal("test-secret", protector.Unprotect(protectedValue));
    }

    [Fact]
    public void ProductionWebHost_WithMissingKey_FailsBeforeHostStarts()
    {
        var missingPath = Path.Combine(Path.GetTempPath(), $"sealforge-missing-key-{Guid.NewGuid():N}");
        using var factory = new WebApplicationFactory<Program>()
            .WithWebHostBuilder(builder =>
            {
                builder.UseEnvironment("Production");
                builder.ConfigureAppConfiguration((_, configuration) =>
                {
                    configuration.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["SecretProtector:KeyFilePath"] = missingPath
                    });
                });
            });

        var exception = Assert.ThrowsAny<Exception>(() => _ = factory.Services);

        Assert.Contains("required in production", exception.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void KeyFile_WithExactly32RawBytes_RoundTripsWithRandomizedCiphertext()
    {
        var keyPath = CreateKeyFile(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

        try
        {
            var protector = new FileBasedSecretProtector(keyPath, failOnMissingKey: true);
            const string plaintext = "test-secret";

            var firstCiphertext = protector.Protect(plaintext);
            var secondCiphertext = protector.Protect(plaintext);

            Assert.NotEqual(plaintext, firstCiphertext);
            Assert.NotEqual(firstCiphertext, secondCiphertext);
            Assert.Equal(plaintext, protector.Unprotect(firstCiphertext));
            Assert.Equal(plaintext, protector.Unprotect(secondCiphertext));
        }
        finally
        {
            File.Delete(keyPath);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void KeyFile_WithInvalidLength_FailsClosed(int length)
    {
        var keyPath = CreateKeyFile(new byte[length]);

        try
        {
            Assert.Throws<InvalidOperationException>(() =>
                new FileBasedSecretProtector(keyPath, failOnMissingKey: true));
        }
        finally
        {
            File.Delete(keyPath);
        }
    }

    [Fact]
    public void KeyFile_WithWeakTextEncodedMaterial_FailsClosed()
    {
        var keyPath = CreateKeyFile(
            System.Text.Encoding.ASCII.GetBytes("0123456789abcdef0123456789abcdef"));

        try
        {
            Assert.Throws<InvalidOperationException>(() =>
                new FileBasedSecretProtector(keyPath, failOnMissingKey: true));
        }
        finally
        {
            File.Delete(keyPath);
        }
    }

    [Fact]
    public void KeyFile_WithAllZeroMaterial_FailsClosed()
    {
        var keyPath = CreateKeyFile(new byte[32]);

        try
        {
            Assert.Throws<InvalidOperationException>(() =>
                new FileBasedSecretProtector(keyPath, failOnMissingKey: true));
        }
        finally
        {
            File.Delete(keyPath);
        }
    }

    [Fact]
    public void Unprotect_WithWrongKey_FailsClosedWithoutReturningPlaintext()
    {
        var firstKeyPath = CreateKeyFile(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        var secondKeyPath = CreateKeyFile(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

        try
        {
            var firstProtector = new FileBasedSecretProtector(firstKeyPath, failOnMissingKey: true);
            var secondProtector = new FileBasedSecretProtector(secondKeyPath, failOnMissingKey: true);
            var ciphertext = firstProtector.Protect("test-secret");

            Assert.ThrowsAny<Exception>(() => secondProtector.Unprotect(ciphertext));
        }
        finally
        {
            File.Delete(firstKeyPath);
            File.Delete(secondKeyPath);
        }
    }

    [Fact]
    public void Unprotect_WithTruncatedPayload_FailsClosed()
    {
        var keyPath = CreateKeyFile(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

        try
        {
            var protector = new FileBasedSecretProtector(keyPath, failOnMissingKey: true);
            var truncatedPayload = Convert.ToBase64String(new byte[27]);

            Assert.ThrowsAny<Exception>(() => protector.Unprotect(truncatedPayload));
        }
        finally
        {
            File.Delete(keyPath);
        }
    }

    [Fact]
    public void Unprotect_WithMalformedBase64_FailsClosed()
    {
        var keyPath = CreateKeyFile(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

        try
        {
            var protector = new FileBasedSecretProtector(keyPath, failOnMissingKey: true);

            Assert.Throws<FormatException>(() => protector.Unprotect("not-base64"));
        }
        finally
        {
            File.Delete(keyPath);
        }
    }

    [Fact]
    public void Unprotect_WithTamperedPayload_FailsClosed()
    {
        var keyPath = CreateKeyFile(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

        try
        {
            var protector = new FileBasedSecretProtector(keyPath, failOnMissingKey: true);
            var protectedBytes = Convert.FromBase64String(protector.Protect("test-secret"));
            protectedBytes[^1] ^= 0x01;

            Assert.ThrowsAny<Exception>(() =>
                protector.Unprotect(Convert.ToBase64String(protectedBytes)));
        }
        finally
        {
            File.Delete(keyPath);
        }
    }

    private static string CreateKeyFile(byte[] keyMaterial)
    {
        var keyPath = Path.Combine(Path.GetTempPath(), $"sealforge-key-{Guid.NewGuid():N}");
        File.WriteAllBytes(keyPath, keyMaterial);
        return keyPath;
    }
}