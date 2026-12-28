# SealForge architecture

## System

SealForge is a layered .NET application. The public entry point is Nginx. Web executes authentication, UI, and the API; the Worker executes PKCS#11 access, signing, timestamping, and verification. Both services share PostgreSQL and the artifact volume. The token PIN and the private signing keys are not given to Web.

```text
Browser / API Client → Nginx HTTPS → Web
                                     ├─ PostgreSQL: inventory, permissions, jobs, audit, runtime settings
                                     ├─ Shared artifact volume: upload / owner download
                                     └─ Internal authenticated Worker API
                                              ├─ Encrypted PIN store → RAM lease
                                              └─ PKCS#11 → Jsign → TSA → signature verification
```

## Components

| Component | Responsibility | Access boundary |
|---|---|---|
| `nginx` | HTTPS and Web routing; reads the host-managed `tls/active` store read-only | No token/module/PIN/Jsign access |
| `sealforge-web` | Blazor UI, REST API, auth, upload, ownership-controlled status/download, retention | PostgreSQL, Web-only protection keys; no access to token private keys or TLS key material |
| `sealforge-worker-jsign` | Single leased job, PKCS#11 key proof, Jsign, timestamp, verification | Worker-only module/PIN/trust mounts; no public port |
| `sealforge-worker-ca-init` | Root-only one-shot CA import | No network; only the trust volume |
| `sealforge-secret-init` | Initial provisioning of the internal API secret and SecretProtector key | No network; does not silently replace an existing secret |
| `sealforge-pcscd` | PC/SC resource manager for the physical USB token | USB profile; only USB/CCID, no PIN/module/artifact access |
| `postgres` | Persistent application state | Does not store plaintext PIN, signing private keys, or artifact bytes |

The worker uses the .NET 10 SDK, Java 17, and pinned Jsign 7.5. NUPKG verification is performed with the SDK's `dotnet nuget verify --all` command. For EXE/DLL/MSI, pinned osslsigncode verifies the signer and TSA chains. VSTO `.vsto.zip` bundles are verified by the worker's own ClickOnce verifier (strong-name and inner license signatures, manifest and payload digests, and RFC 3161 timestamps).

## Persistence model

- `registered_tokens`: module, serial, and manufacturer identity of the token record, plus the last-seen slot. One token registration is active at a time.
- `token_certificates`: the full public X.509 inventory on the token; real DER, SHA-1 thumbprint, SHA-256 fingerprint, and CKA_ID. There is no default certificate.
- `signing_permissions`: permission for exactly one user or API Client to use a single inventory certificate. Different principals can be authorized for the same certificate. Each permission carries a NUPKG inner-limit policy: reject, require administrator approval, or allow up to the hard safety ceilings.
- `signing_jobs`: immutable permission revision/token/certificate snapshot with owner. An API job carries `ApiClientId`; a Web job carries `UserId`.
- `key_access_states`: PIN/key failure soft-lock state per registered token.
- `runtime_configuration`: UI-managed settings; the Worker reads them from PostgreSQL.

Certificate validity, code-signing EKU/key usage, and the native private-key match are verified before signing authorization is granted or executed. Token login alone is not proof of the private-key match; the Worker verifies a fresh challenge signature with the certificate's public key.

## Workflow

1. The Web user or API Client explicitly selects the permission granted to it. The API multipart request includes `assignmentId`; scope or the Admin role alone does not grant certificate-use permission.
2. Web validates the upload content, re-authorizes the permission, binds the snapshot and owner to the job, and enqueues it.
3. The Worker takes a job lease. The permission, principal, token, and certificate identity are re-verified before private-key access. A revoke/disable/revision change or a DB access failure is fail-closed.
4. The native serial/manufacturer/DER hash/CKA_ID/alias/private-key proof must match the exact target; the live PKCS#11 slot is resolved from the serial and manufacturer at use time. There is no global thumbprint, first-certificate, or default-slot fallback.
5. Jsign signs with the exact target. Timestamping is mandatory. Final verification also binds the real signer's SHA-256 fingerprint to the permission target; a process exit of 0 alone is not sufficient.
6. The job becomes `ReadyForDownload` only if sign + timestamp + verification all succeed. Failed/blocked jobs are not downloadable.
7. Status and download preserve principal ownership. Knowing the UUID does not grant access; revoking a signing permission does not change the ownership of an artifact completed in the past.

The Worker has concurrency 1 and a job lease duration of five minutes. It renews the lease every minute while processing and bounds each signer/verifier child process with a hard timeout; a lost lease cancels work before a second worker can recover it. The number of certificates/permissions is not part of this limit. If a worker stops mid-job, an expired `Processing` lease is recovered on the next worker poll: recovery claims the still-expired lease atomically before touching storage, the job is re-authorized, a verified artifact is finalized as `ReadyForDownload`, and anything else is failed closed as `WORKER_INTERRUPTED`. A claimed job's processing copy and job-scoped NuGet workspace are deleted once the terminal state is durable. Jobs that requested NuGet inner-file signing always fail closed on recovery: completed inner signatures leave no durable evidence, so a partially rebuilt package is never published as a success. Recovery never replays signing.

## PIN and configuration

PIN provisioning is only the path browser WebCrypto → Worker public key → encrypted envelope → short-lived RAM lease. There is no plaintext PIN ENV, file, or DB flow. A native access failure zeroizes the PIN and requires explicit administrator recovery with fresh MFA; polling does not perform automatic PIN attempts.

Module/slot, certificate permissions, PIN lifetime, timestamp, and other UI-managed runtime settings have no ENV equivalents. Mounting vendor `.so` files read-only is a deployment requirement; which module will be used is determined in the UI. DB connection, internal auth, and secret path bootstrap values are infrastructure settings outside this.

The Worker's DB role reads only the required metadata; it cannot modify job owner/target columns and cannot read API key hashes. Updating lifecycle/lease/storage columns and inserting audit records are permitted.

Details: [security model](security-model.md), [deployment](../operator/deployment-docker-compose.md), [tests](testing.md). SoftHSM simulation is not physical SafeNet E2E evidence.

## Current scope and limitations

SealForge supports EXE, DLL, MSI, NUPKG, and VSTO/ClickOnce `.vsto.zip` bundle
signing, with a single worker on a single Linux host, asynchronous jobs,
explicit certificate-use permissions, TOTP MFA, LDAP realms, and scoped API
keys. Supported token providers depend on compatible host-architecture PKCS#11
modules.

| Area | Current limitation |
|------|---------------|
| Malware scanning | Only `NoOpScanner` is present; no real AV integration. |
| Worker | No multi-worker orchestration. |
| Storage | Local filesystem; no S3/Azure Blob backend. |
| TLS | No mTLS between containers. |
| MFA | No FIDO2/WebAuthn/passkey. |
| Tokens | One active token registration at a time; multiple certificates/permissions on that token. |
| NuGet | Inner `.exe` and `.dll` files can be signed; other package contents are not extracted or signed. |
| VSTO / ClickOnce | Manifests are re-signed with the permission's RSA token certificate; non-RSA certificates are rejected at submission. Payload `.dll`/`.exe` files are signed by their own jobs first, not by the VSTO job. One add-in layout per `.vsto.zip`; no build or packing is performed. |
| CI integrations | No Jenkins/GitLab/TeamCity-specific plugins or endpoints. |
| Signing tools | Windows SignTool is not bundled; Linux worker uses Jsign. |

Future work includes AV integration, remote artifact storage, and hardware
second factors. These are not current features.
