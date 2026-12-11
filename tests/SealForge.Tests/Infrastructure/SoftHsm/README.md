# SoftHSM Test Token Setup

SoftHSM-based test token infrastructure for Jsign PKCS#11 signing tests in the test environment.

## Quick Start

```bash
# Token creation (idempotent)
chmod +x setup.sh
eval "$(./setup.sh)"

# Environment variables:
echo "SOFTHSM2_CONF=$SOFTHSM2_CONF"
echo "TOKEN_LABEL=$TOKEN_LABEL"
echo "TOKEN_PIN=$TOKEN_PIN"
echo "CERT_ID=$CERT_ID"
```

## Files

| File | Description |
|-------|----------|
| `setup.sh` | Creates SoftHSM token, generates RSA key + self-signed cert, loads into PKCS#11 token |
| `SoftHsmTokenFixture.cs` | xUnit test fixture — initializes token via `InitializeAsync()`, cleans up via `DisposeAsync()` |
| `SoftHsmTokenSigningTests.cs` | Token accessibility and PKCS#11 signing tests |

## Requirements

- `softhsm2` (libsofthsm2 + softhsm2-util)
- `opensc` (pkcs11-tool)
- `openssl`

Ubuntu/Debian: `sudo apt-get install softhsm2 opensc openssl`

## Token Configuration

- Token label: `SealForgeTest`
- PIN: `12345678`
- Key ID: `A1B2`
- Key type: RSA 2048-bit
- Certificate: Self-signed X.509, valid for 10 years
- Subject: `CN=SealForge Test Signing, O=SealForge Test, OU=Development`

## Test Fixture Usage

```csharp
public class MySigningTests : IAsyncLifetime
{
    private readonly SoftHsmTokenFixture _hsm = new();

    public async Task InitializeAsync() => await _hsm.InitializeAsync();
    public async Task DisposeAsync() => await _hsm.DisposeAsync();

    [Fact]
    public void CanSign()
    {
        // _hsm.Softhsm2Conf, _hsm.TokenPin, _hsm.CertId
    }
}
```

## CI (GitHub Actions)

The test workflow automatically installs `softhsm2` and `opensc` packages and
initializes the token with `setup.sh`. See `.github/workflows/ci.yml`.

## Usage with Jsign

```bash
jsign --storetype PKCS11 \
      --keystore /usr/lib/softhsm/libsofthsm2.so \
      --alias sealforge-test-key \
      --storepass 12345678 \
      myfile.exe
```
