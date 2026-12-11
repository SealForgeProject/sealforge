# PIN protection and lifecycle

The only provisioning path is browser WebCrypto → encrypted envelope → Worker encrypted store → short-lived RAM lease. There is no plaintext PIN file, `secrets/` PIN mount, or development fallback. `token_pin` is only the Worker's logical secret name, not a persistent plaintext file.

## PIN provisioning

1. Open Admin → Tokens over HTTPS. Select the physical identity in Add Token; tokens requiring a PIN or exposing no public certificates remain selectable.
2. Enter the selected token's PKCS#11 user PIN, even if discovery lists public certificates. Add Token requires a new entry rather than reusing the Worker's current PIN. The password input is not bound to a Blazor/.NET model.
3. Before opening Verify & Save, the browser encrypts the PIN with AES-256-GCM and wraps the random AES key with the Worker's RSA-2048 public key using RSA-OAEP-SHA256. The wizard holds only the encrypted envelope and discards it on Back or Cancel.
4. On Save, Web forwards only the encrypted envelope to internal `/api/v1/pin/blob`. Fresh-MFA admin authorization applies; plaintext PIN never reaches the Web backend or PostgreSQL.
5. After provisioning the PIN, Save reads public and PIN-protected certificates through an authenticated Worker session. Permission activation separately requires live certificate/private-key proof.

The wizard does not impose a vendor-specific PIN format. Tokens that require a protected authentication path, such as a hardware PIN pad, need a separate integration; leaving the field blank does not enable that path.

The envelope contains only `keyId`, `version`, `wrappedKey`, `nonce`, and authenticated `ciphertext`. The RSA private key never leaves the Worker. A mismatched key ID or AES-GCM/RSA verification error fails closed.

## Storage and leases

`/var/lib/sealforge/pin` is owner-only `0700`; the encrypted blob uses `0400`, with Worker UID/GID `1654:1654`. A separate `pin-state` volume holds the durable zeroization marker. PIN lifetime is selected per token in Admin → Tokens (Add/Edit) and stored on the token record; key material is not moved into the database.

- **This worker session** (default): the RSA key is process-local. Worker restart generates a new key; envelopes encrypted with the old key are rejected and PIN re-entry is required.
- **One signing job**: the PIN is used for the next processed signing job, then the Worker zeroizes the PIN store automatically. The following job requires PIN re-entry.
- **Across worker restarts**: the RSA key and encrypted blob are stored owner-only in the Worker secret volume. Matching valid key/blob material can be used after restart. Corrupt/missing keys are not silently accepted; re-entry is required.

The Worker holds plaintext in memory only during use and materializes an owner-only lease in tmpfs under `/dev/shm/sealforge-leases`. `Pkcs11KeyAccessProvider` reads the lease during login; `JsignSigningTool` passes `--storepass file:<lease-path>`; `HardwareTokenStatusProbe` reads only sanitized availability metadata. Disposal zeroizes lease bytes and removes the file. The PIN must not appear in DTOs, logs, audit, DB, ENV, API responses, or command arguments.

```bash
docker compose exec -u 1654 sealforge-worker-jsign \
  stat -c '%a %u:%g %n' /var/lib/sealforge/pin/encrypted-pin.blob
```

Do not display contents with `cat`, `strings`, debug logs, or process inspection. Status output exposes no PIN/key/blob content.

## Failure, zeroization, and recovery

A failed native PIN session zeroizes the stored blob before releasing the native session gate. Another queued request cannot automatically lease the same failed PIN again and consume the token's physical retry counter. Polling is PIN-free and does not retry login.

Signing/permission validation failures use token-scoped soft-lock and audit; they do not reset the hardware token. On `PIN_REQUIRED_REENTRY`, provision the PIN again from the Admin → Tokens details modal. Soft-lock recovery requires fresh MFA and an explicit re-enable confirmation phrase. An old registration's lock is not transferred to a new token identity.

## PC/SC restart

USB hotplug directly restarts exactly one running pcscd sidecar through a bounded helper without touching the Worker. A bounded active reachability probe follows. Helper failure reports `failed`/`timeout`; success reports `verified`.

- pcscd-only restart while the Worker is idle: the encrypted blob and process-local key remain; the next operation creates a new PC/SC context.
- pcscd restart during active signing: the context may become invalid; preflight/Jsign failure blocks signing and applies the relevant soft-lock/PIN recovery. No output is published without successful timestamping and final verification.
- Worker restart: the ephemeral key is always lost; a persistent key is reusable only with valid stored material.

```bash
# Sidecar-only maintenance; do not restart the dependent Worker:
docker compose restart --no-deps sealforge-pcscd
```

Plain `docker compose restart sealforge-pcscd` can cascade to the Worker through dependency restart configuration, interrupt active work, and lose the ephemeral key. Use the deployment's same Compose file list.

The [deployment](deployment-docker-compose.md) and [security model](../developer/security-model.md) guides also apply.
