# SealForge security model

## Overview

SealForge uses a security model based on **component isolation**. Docker
Compose service boundaries limit which component can access signing secrets,
cryptographic material, artifacts, state, and general traffic. These
boundaries reduce the blast radius; they are not a sandbox against a
compromised Docker host or a deployment administrator.

This document separates security invariants from known implementation gaps.
A control is not considered effective merely because a domain type or UI
exists.

## Threat model

### Protected assets

- PKCS#11 signing private keys and the token PIN
- The TLS private key used by the reverse proxy
- The SecretProtector key, DataProtection keys, protected MFA/LDAP
  data, password hashes, API-key hashes, recovery-code hashes, and
  setup/reset material
- Input and signed artifacts, artifact hashes, signing permissions, and
  job state
- Audit/access records and PostgreSQL operational data

### Threat actors and entry points

- Unauthenticated network clients targeting the reverse proxy, the
  login/setup flows, and the REST API
- Authenticated API clients that are allowed to submit files but can submit
  malformed or malicious artifacts
- Compromised Web or worker processes attempting to cross component
  boundaries
- Operators or attackers with write access to mounted PIN, middleware,
  trust, TLS, or artifact paths
- Credential-stuffing, API-key abuse, replay, resource exhaustion, and
  artifact tampering attempts

### Trust assumptions and boundaries

- The Docker host, the Docker daemon, the deployment configuration, the
  image supply chain, and host administrators are trusted. Host-root or
  Docker-daemon compromise invalidates container mount boundaries and is out
  of scope.
- The PKCS#11 token, its firmware, and the vendor middleware provided by the
  deployment are trusted. SealForge does not protect against a malicious
  PKCS#11 module or a physically compromised token.
- In physical USB deployments, `sealforge-pcscd` is also part of the signing
  trust chain: token APDUs, including the PIN verification traffic produced
  by the PKCS#11 middleware, pass through its Unix socket. It does not mount
  plaintext PIN material; however, a compromised PC/SC process can observe
  APDU data. The networkless, secretless, read-only, zero-capability
  boundary reduces this risk but does not eliminate it.
- Every CA certificate successfully imported from `trust/tls/` is trusted by
  Web, LDAP clients and the worker's Java TLS paths. Certificates imported from
  `trust/code-signing/` are trusted only by artifact-signature verification.
  Base and production Compose select the host source with
  `${TRUST_DIR:-./trust}`; those who write to either directory are therefore
  security administrators. The two stores are never merged automatically, and
  the importer ignores `trust/*.crt`.
- The current deployment model is single-host, single-worker. API client
  traffic entries and active interactive-login/password-reset blocks are
  stored in PostgreSQL (`rate_limit_entries`) and survive a Web restart;
  successful login or reset-code consumption clears its matching durable
  block. Below-threshold interactive-login/password-reset failure counters
  and the MFA step-up limiter are in-memory and reset when the Web process
  restarts; an MFA lockout additionally persists a per-session revocation
  before the cookie is cleared.
  For the process-local interactive-login/password-reset limiters, a
  multi-instance deployment serializes same-process unlocks, successful
  clears, and block writes, but cross-process fencing is not implemented: one
  instance can delete a persisted row while another keeps its in-memory copy
  until expiry, and an in-flight write on another process can still land after
  deletion. This is a bounded stale-deny, at most the configured block duration;
  immediate cross-instance clearing requires durable cross-process fencing.
  API client traffic and its admin unlock use PostgreSQL directly and are
  shared by all Web instances.
- Disk encryption for the artifact volume and PostgreSQL is a deployment
  responsibility; SealForge does not provide transparent volume/database
  encryption.
- `NoOpScanner` is the default scanner and returns `Skipped`. It is not
  malware protection; authorized senders must be trusted accordingly, or a
  real scanner must be provided.

## Security boundaries

| Component | Can access | Must not access |
|-----------|-----------|----------------|
| `nginx` | Public HTTPS traffic and in-transit uploads; the host-managed `tls/active` certificate store (read-only) | Token PIN, PKCS#11 module, Jsign, signing private keys, PostgreSQL credentials, worker-only trust files |
| `sealforge-web` | REST/Admin UI; PostgreSQL; SecretProtector key; DataProtection keys; shared artifact storage for upload, type detection, retention, and gated download | Token PIN, PKCS#11 module, Jsign, TLS private key, TLS metadata, signing private keys |
| `sealforge-worker-ca-init` | Reviewed public CA input; the generated CA store | PIN (plaintext), PKCS#11 module, token, artifacts, network |
| `sealforge-pcscd` (USB only) | USB/CCID device; trusted PC/SC APDU path; socket volume | Plaintext PIN material, vendor PKCS#11 module, artifacts, network |
| `sealforge-worker-jsign` | PostgreSQL queue/audit state; Jsign; PKCS#11 middleware; encrypted PIN envelope and short-lived PIN lease; worker trust store; shared artifact storage; signing operations through the token | Public network ports, interactive session secrets, API-key creation, SecretProtector key, DataProtection keys, TLS private key |
| `postgres` | Jobs, leases, audit/access events, users, API clients, protected MFA/LDAP data, signing permissions, and runtime config | Plaintext PIN, TLS/signing private keys, SecretProtector/DataProtection keys, artifact bytes, plaintext passwords/API keys/MFA or LDAP secrets |

## PIN and secret data protection

- The raw token PIN is **under no circumstances** stored in the database,
  appsettings, an environment variable value, Web/API memory, Admin UI
  state, logs, audit records, or API responses.
- **PIN storage:** The PIN is held as a browser-side encrypted AES-GCM
  envelope (`/var/lib/sealforge/pin/encrypted-pin.blob`). Encryption is done
  with the RSA-2048 key generated inside `EncryptedPinStore`; the private key
  stays in worker memory for session/one-job modes and is stored owner-only in
  the worker secret volume only in across-restart mode. The token-owned PIN
  lifetime policy is worker-session, one-job, or across-restart; one-job
  zeroizes the PIN store after the next processed signing job.
- **PIN materialization:** The plaintext PIN is decrypted on demand into a
  short-lived, owner-only (0400) lease file under `/dev/shm`. The lease
  directory lives on tmpfs (`size=16m`). `SecretFileMaterializer`
  zero-overwrites the lease bytes before deleting them.
- **At runtime** the plaintext PIN exists only in worker process memory and
  the transient `/dev/shm` lease. The application never writes the plaintext
  PIN to a persistent filesystem, a snapshot, or a database surface.
- **Host root / same-UID access:** The threat model accepts that host root or
  a process with the worker UID can read process memory and `/dev/shm`
  contents — absolute PIN secrecy from these actors is not guaranteed and
  has never been claimed. The security goal is visibility and documented
  behavior, not physical impossibility.
- **Swap risk:** If swap is enabled on the deployment host, kernel memory
  pressure can move worker process pages (including the plaintext PIN) to
  the swap device. Worker container swap is blocked at the cgroup level
  (`mem_limit` = `memswap_limit` in `docker-compose.yml`), but host swap is a
  deployment concern. The worker reads `/proc/swaps` on every state poll;
  when host swap is detected, the health endpoint publishes a `SWAP_DETECTED`
  warning (severity `Warning`, not `Critical` — advisory only, it does not
  block signing).
- **Jsign integration:** The Jsign command receives `--storepass file:<lease-path>`;
  the raw PIN is never placed in process arguments.
- See the [PIN guide](../operator/pin-protection.md) for the encrypted envelope
  deployment flow.

## Token / key protection

- Signing private keys remain in the PKCS#11 token; Jsign requests signing
  operations through the middleware provided by the deployment.
- Compose mounts the host directory read-only under `/usr/lib/pkcs11/` using
  only `PKCS11_DIR`; module selection is not an environment variable. The
  worker scans the OpenSC default together with the modules in the
  `pkcs11.modules` runtime registry (the registry is managed from
  Admin → Settings → PKCS#11 Modules). The Settings page may list `.so` candidates
  from the mount, but discovery never loads a library; only selected paths
  are scanned.
- The SunPKCS11 configuration is passed to Jsign as `--keystore` (the worker
  generates it as a short-lived file), and the certificate's PKCS#11
  `CKA_LABEL` is passed as `--alias`. Module and token identity come from the
  Admin UI and PostgreSQL; the slot is resolved from the token serial and
  manufacturer at signing time. The target certificate comes from per-job
  authorization and cannot be silently replaced with another certificate.
- Before signing, `Pkcs11KeyAccessProvider` loads the authorized module,
  opens an authenticated PKCS#11 session, and closes the session. Because
  the worker runs a single job and some modules reject OS-locking
  initialization, it uses single-job (single-threaded) initialization.
- `KeyAccessState` keeps a sanitized admin-review soft-lock and presents an
  MFA-fresh re-enable UI that requires the exact confirmation phrase. An
  already-locked state blocks the next job before artifact preparation or a
  new token session.
- The worker persists `Processing` before signing, not only after completion.
  A crash therefore cannot leave the row `Queued` with a live lease and let the
  same job be signed again. `ReadyForDownload`, its completion audit event and
  the key-access changes are saved in one transaction; uploaded input deletion
  follows that commit. Before that write the worker locks the signing-assignment
  row, re-authorizes the immutable target and saves either readiness or a
  denial audit, so a concurrent revoke cannot land inside the final window. The
  job row is locked first (`FOR UPDATE`); the worker then calls
  `sealforge_lock_signing_authorization`, which takes `FOR SHARE` locks in a
  fixed order: permission, its user or API client, certificate, token. The
  worker role has only `EXECUTE` on that `SECURITY DEFINER` function and no
  table `UPDATE` privilege. The locks are held until commit, so a concurrent
  revoke, certificate retirement or principal disable either commits before
  the final authorization reads it or waits until publication commits. A denial
  clears the output reference and deletes the stored artifact. Output
  references are attempt-unique, so a stale worker cannot overwrite a recovery
  winner's bytes. Both download endpoints still re-authorize the job as
  defence in depth. Attempt-unique output files left by a crash before the
  terminal write are swept after 24 hours unless a durable job still
  references them.
- A token or certificate migration locks the acting administrator row and
  re-checks the session, MFA state, role and enabled flag after taking its
  database locks, immediately before saving. A role or session revoked while
  the request was waiting aborts the change. Both commit paths serialize with
  permission creation on a per-source transaction advisory lock, revalidate the
  preview snapshot including certificate retirement state, and take exclusive
  assignment locks plus the worker's principal, certificate and token locks
  before changing permissions, certificates or token state. A token replacement
  clears the worker's active PIN blob before the database commit, so a missing
  or failed activation cannot fall back to the previous token's PIN. Activation
  refuses to overwrite a PIN stored by another operation after that clear, and
  a PIN envelope is bound to the registration it was provisioned for, so a job
  for a different token receives no lease.
- Migration retires missing or superseded certificates instead of deleting them.
  Authorization denies a retired certificate even when its permission row is
  still enabled. Mapping is explicit by SHA-256 DER fingerprint, transactional
  and revision-bumping; labels are display-only. It never transfers authority
  without an operator mapping. The Add Token path is unchanged. A
  migration-specific worker check validates certificates that are not persisted
  yet or are retired, while ordinary permission validation keeps requiring an
  active enrolled certificate.
- PIN zeroization is fail-closed. If the worker cannot delete the encrypted
  blob, it tries to truncate the file, reports failure if both operations fail,
  keeps the in-memory zeroized barrier closed, and refuses new leases until a
  new PIN is explicitly stored. If deletion and truncation both fail, a durable
  zeroized marker continues to block leases after a worker restart.
- A failed preflight session soft-locks the key. After preflight, a Jsign
  error classified by an explicit PKCS#11/session code, a PIN or password
  authentication term, or a provider identity immediately applies a
  soft-lock without reopening the token; an unclassifiable signing error
  performs a session re-check and applies a soft-lock only if that check also
  fails. There is no automatic retry; an MFA-fresh admin re-enable is
  required.

## API traffic, idempotency, and output digest controls

- API traffic is rate-limited per API client ID in a 60-second sliding window
  (default 100 requests/minute, bounded 1–10,000; zero is not unlimited). Each
  client may set an optional override; an explicit override remains
  authoritative even when equal to the system setting. Counters are stored in
  PostgreSQL and shared by all Web instances and all authenticated API scopes
  (including authenticated `/health`), so accepted-request history survives
  Web restarts. Key rotation or limit changes retain that client's
  accepted-request history; denied requests are not stored and cannot extend
  the window. Invalid keys (`401`), missing scopes (`403`), and anonymous health
  probes do not consume quota. Exceeded requests return `429`,
  `API_RATE_LIMITED`, and a rounded-up `Retry-After` of at least one second.
  Accepted request timestamps are pruned from `rate_limit_entries` once they
  leave the window.
- Runtime configuration batch saves validate every edit before writing,
  serialize with a PostgreSQL transaction advisory lock, write only changed
  keys, and commit their audit rows in the same transaction. A stale form
  comparing against a changed expected value receives a conflict instead of
  overwriting the other administrator's change. Admin UI settings saves reload
  effective values after success.
- API client settings forms send only changed fields with the values loaded
  when the dialog opened. Saves lock the client row (and the selected
  owner row), compare each changed field under that lock, and commit settings,
  owner assignment, and all audit records in one transaction; a same-field
  concurrent edit conflicts, unrelated field edits are preserved, and an
  ineligible owner or audit failure rolls the whole form back.
- The optional `Idempotency-Key` is a canonical quoted lowercase UUID scoped to
  one API client. The server stores it with a versioned canonical request
  digest (streamed file-byte SHA-256, accepted filename, assignment ID,
  selection mode, and normalized selection; multipart boundaries, field order,
  and `clientCorrelationId` excluded) on the job row under a partial unique
  index `(ApiClientId, IdempotencyKey)`. Raw API keys and idempotency keys are
  never logged. Early lookup avoids duplicate storage/inspection; lost races
  are cleaned up and the winner is loaded from a fresh context. A replay
  reauthorizes the current permission, survives pending approval, and returns
  only immutable first-submission fields (`200`, `Idempotency-Replayed: true`).
  Conflicting requests return `422 IDEMPOTENCY_KEY_REUSED`; a bounded wait on
  a PostgreSQL transaction advisory lock scoped to the exact client/key pair
  returns `409 IDEMPOTENCY_IN_PROGRESS` with short `Retry-After`. Only that
  key-specific lock timeout maps to `409`; unrelated database or connection
  errors follow normal failure handling. Definite losers clean up their input;
  an ambiguous commit (for example a dropped connection during `COMMIT`) keeps
  the input for the durable reference check and orphan sweep instead of
  deleting it from a negative read. Supported single-Web deployments advertise
  `SealForge-Job-Idempotency: v1`; operators suppress the header with
  `SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE=off` during a mixed rollout and enable it
  only after every Web instance that can receive `POST /api/v1/jobs` enforces
  the same unique-index and replay contract. Clients must not assume support on
  older or mixed deployments.
- The CI download verifier’s shared lock serializes only cooperating verifier
  runs for the same resolved output path; it is not an exclusion lock against
  unrelated writers. Callers that may race with another producer use a
  build/artifact-specific output path. The verifier captures target identity
  before waiting for the lock, revalidates it after acquiring the lock, before
  and after the final local digest reads, and immediately before replacement;
  one absolute deadline covers local hashing as well as network waits.
- `SigningJob.OutputSha256` stores the lowercase SHA-256 of the exact published
  output bytes. Normal completion and stale recovery compute it from the same
  verified file they store and persist it with the output reference,
  `ReadyForDownload` status, and completion audit `fileHash` in one transaction;
  a new job cannot become ready without a digest. Late publish denial and
  output-reference cleanup clear the digest. Legacy rows remain null and are
  never backfilled by scanning storage or audit rows. Status responses include
  `outputSha256` only for an owned `ReadyForDownload` job with a live output
  reference, unexpired retention, and a valid digest; responses elsewhere omit
  the field. Status queries do not read storage or alter retention, and the
  digest does not grant download authority. Submit, cancel, and idempotent
  replay responses never expose it. The worker database role's column-level
  `UPDATE` grant adds only `OutputSha256`; it cannot rewrite idempotency or
  limit snapshot columns.

## Artifact signature verification

- EXE, DLL, and MSI artifacts are verified with `osslsigncode verify`. The
  worker passes the isolated `objsign-ca-bundle.pem` as `-CAfile` (signer
  chain) and `timestamp-ca-bundle.pem` as `-TSA-CAfile` (timestamp signer
  chain). The bundles contain the built-in .NET SDK roots plus operator anchors
  from `trust/code-signing/`; neither contains `trust/tls/` anchors.
- Success requires a zero process exit status together with explicit
  successful signer-chain and timestamp verification output. Missing,
  failed, or skipped timestamp verification results in fail-closed; the
  worker never passes `-ignore-timestamp`.
- NUPKG artifacts are verified with `dotnet nuget verify --all <artifact.nupkg>`
  using the isolated code-signing store at the NuGet system bundle path.
  NuGet's CLI accepts a package without a timestamp, so the worker additionally
  parses `.signature.p7s`, decodes the RFC 3161 timestamp unsigned attribute
  (`1.2.840.113549.1.9.16.2.14`), verifies the token over the package signer
  signature and builds the TSA chain against `timestamp-ca-bundle.pem` with
  custom-root trust. The chain is evaluated at the token timestamp, requires
  the time-stamping EKU, uses the token's embedded intermediates and disables
  certificate downloads for that custom chain build, so it does not accept a
  chain that was invalid when the timestamp was issued. The preceding
  `dotnet nuget verify` invocation keeps its normal store and network behavior.
  Missing, malformed or untrusted timestamps fail with `TIMESTAMP_UNTRUSTED`.
  The signing command requests Jsign `--tsmode RFC3161`
  for NUPKG so the timestamp is emitted as that standard unsigned attribute
  instead of a legacy Authenticode counter-signature.
- VSTO `.vsto.zip` bundles require an RSA permission certificate; a non-RSA
  certificate is rejected at submission with `400` before any job is queued
  (the worker also re-validates the certificate as defense in depth). Payload
  `.dll` and `.exe` files are not modified by the VSTO job and must be signed
  by their own jobs first. The worker verifies the bundle with its own ClickOnce
  verifier. The signer certificate is bound to the authorized permission
  SHA-256 fingerprint, never to XML `KeyInfo`; both the outer
  `StrongNameSignature` and the license's inner `AuthenticodeSignature` are
  verified with RSA/SHA-256, and the license `ManifestInformation` hash,
  `publisherIdentity`, `issuerKeyHash`, and `publicKeyToken` must match the
  authorized certificate and manifest. Each manifest must carry an RFC 3161
  SHA-256 timestamp over the inner signature value; timestamp tokens are
  verified against `timestamp-ca-bundle.pem` and signer chains against the
  isolated code-signing bundle. Application payload sizes and SHA-256 hashes
  are recomputed from the final ZIP bytes, and the deployment dependency must
  match the exact signed application manifest bytes. Incomplete, partially
  signed, or interrupted VSTO jobs are never published.
- NUPKG inner signing has two selection modes. Extension mode signs every
  unsigned matching `.exe`/`.dll` and preserves already-signed files without
  touching their publisher signature. Exact-path mode signs only the listed
  unsigned entries and fails closed if a selected entry is already signed.
  SealForge never appends, replaces, or validates the publisher signature of a
  preserved file; the outer NuGet signature still covers the complete package
  content. The Web picker lists both signable and preserved files so the
  operator sees which binaries will carry the authorized signature.
- NUPKG inner-signing limits are enforced before a job is queued. Runtime
  defaults (50,000 ZIP entries, 64 targets recommended, 512 MiB per file, 1 GiB
  total) can be overridden per signing permission for each field independently;
  hard technical ceilings (65,534 entries, 256 targets, 2,048 MiB per file,
  4,096 MiB total) always apply. A signing permission chooses whether an
  exceedance is rejected, held for administrator approval only when still
  within the hard ceilings, or allowed up to those hard ceilings. `Allow` makes
  custom thresholds passive and never removes the permission's normal approval
  requirement. The effective thresholds and override decision are captured on
  the job at enqueue; numeric threshold edits do not bump the permission
  authorization revision and apply only to new jobs. The worker clamps to the
  hard ceilings, uses legacy runtime fallback for old rows with missing fields,
  and re-authorizes every inner-file signing step. The wizard lists candidates
  up to the hard inspection ceiling and applies the policy distinction: Reject
  limits selection to the effective threshold and shows the omitted count,
  while RequireAdminApproval/Allow permit selection up to the hard ceiling and
  the submit-time recheck records approval or rejection against the current
  permission row. Per-file and package-total checks use the same policy
  distinction.
- The NUPKG wizard uploads and inspects selected packages before the final
  Sign action, but does not create a job until that action. At submit it
  re-reads the current permission and evaluates the current thresholds/policy
  even when a numeric threshold edit kept the authorization revision unchanged;
  the resulting decision and thresholds are written to the new job. Cancelling
  deletes the prepared inputs. A lost circuit leaves unreferenced input
  artifacts that the retention sweep removes after 24 hours; job-referenced
  inputs are never removed by that sweep.
- Revocation checking is weak. `dotnet nuget verify` uses its default
  `allowUnknownRevocation` policy, so a revoked certificate can pass when no
  CRL/OCSP response is available; `osslsigncode` is not configured for
  revocation checking. Treat revocation as an external control or accept this
  residual risk explicitly.
- Verifier process output is not copied into audit records. Errors are
  sanitized before being stored, and the job does not become downloadable
  until signing, timestamping, and verification have all succeeded.

## Artifact protection

- The Web service writes uploaded inputs and serves gated outputs; the
  worker reads inputs and writes signed outputs. Both components therefore
  need the same artifact storage; artifact storage is **shared**, not a
  worker-specific secret mount.
- Signed artifacts **cannot be downloaded** unless signing, timestamping,
  and verification have all succeeded.
- `SigningJob.MarkReadyForDownload` and `DownloadGate` fail closed unless
  the job reaches the `ReadyForDownload` state after the three stages. Both
  download endpoints re-authorize the job's signing assignment before serving
  bytes, so a permission revoked after publication still blocks the download.
- A verification/tool error leaves the job non-downloadable; unverified
  output is never served through the download endpoint.
- Failed, cancelled, verification-failed, and partially processed artifacts
  are cleaned up according to the retention policy.
- Artifact bytes are readable by every service that mounts the Docker host
  and the shared volume. Filesystem permissions, host encryption, backup
  management, and volume isolation are deployment responsibilities.

## API security

- There is no concurrent `sign-and-wait` endpoint.
- Status responses must not include convenience fields such as
  `downloadAvailable` or `downloadUrl`.
- API clients authenticate only with the Bearer scheme in the
  `Authorization` header; query-string and alternative-header API keys are
  not accepted.
- Raw API keys are shown only at creation time and stored as hashes. API
  clients never receive an interactive admin claim.
- Authentication checks the key format/hash, enabled state, expiry, the IP
  allowlist, and the per-client API traffic limit (default 100 requests per
  60-second sliding window, stored in PostgreSQL).
- API key authentication success/failure, malformed or missing Bearer
  credentials, rate-limit rejection, and IP allowlist rejection are
  recorded as access events.
- API endpoints declare and enforce the `submit`, `status`, or
  `download` scope required for the operation; an endpoint without scope
  metadata fails closed.
- `X-Forwarded-For` is processed only by ASP.NET Core's trusted-proxy
  middleware. The Web service trusts only loopback and explicitly
  configured proxy addresses/networks; direct Web access does not trust
  private network headers.
- Only the reverse proxy should expose the Web service. Compose assigns a
  fixed internal address to the reverse proxy and configures that address as
  the Web service's trusted proxy.

## Release integrity

SealForge source releases carry two independent authenticity layers:

- The release tag is annotated and GPG-signed. The release builder requires the
  tag to point exactly at the released commit and verifies the configured
  signer fingerprint.
- The release manifest is minisign-signed. `bootstrap.sh` and the TUI embed the
  release public key; the bootstrap verifies the manifest signature and every
  archive path, entry type, mode and SHA-256 digest. The GitHub Release page is
  not the only trust source: the bootstrap SHA-256 is published through a
  separate operator record.

The GPG tag key stays on the operator machine; the tag is signed before it is
pushed. The tag-triggered release workflow receives the minisign release key
only through a protected GitHub environment, builds the signed source bundle
and signed release metadata, pushes multi-architecture images, and creates the
GitHub Release. Branch and pull-request jobs never receive those secrets. The
Docker Hub token is scoped to the release environment. Images are pinned by tag
plus image-index digest in the signed metadata; the production preflight
rejects a missing digest or required platform.

Key rotation records the new public key in the out-of-band register, embeds it
in `bootstrap.sh` and the TUI, and retires the old key. A suspected signing-key
compromise is fail-closed: stop publication, revoke the fingerprint, publish an
incident record and issue a new release. Users should compare the downloaded
bootstrap with the independently published checksum before running it with
elevated privileges.

## Bootstrap and system recovery

- The first Local administrator is created from the host TUI. The command
  reads the password from an interactive terminal only and refuses arguments,
  environment variables, files, restored databases and any existing Local admin.
- Treat the pre-MFA period as a privileged bootstrap window: restrict network
  access. The host manager warns the operator that the password alone can start
  MFA enrollment until it is registered. The enrollment session is not upgraded
  and must sign out before a normal password-plus-TOTP login.
- Backup and restoration require root access to the Linux host. Web and
  bootstrap endpoints do not accept database archives. The [TUI](../operator/tui-installer.md#system-backup-and-recovery)
  encrypts the backup and restores into a separate Compose project.
- The backup contains operational data, credentials and key material. Store
  the archive and passphrase separately. Restore only a backup you trust;
  encryption detects tampering but does not establish who created it.

## Realm-based interactive authentication

- Interactive authentication is selected per `AuthRealm` record; there is no
  global local/LDAP mode switch. Each realm stores an explicit provider type:
  `Local` or `Ldap`. Unknown provider values are refused, never treated as
  either.
- `AuthRealm.Id` is the identity used for selection, relationships, and
  mutations. `Name` is the single human-readable label; renaming a realm does
  not change its ID or unlink identities.
- The built-in Local realm is created/validated at startup by provider type and
  must remain enabled. It cannot be hidden, edited, disabled, or deleted.
- The login page lists only realms that are enabled, not archived, and have a
  supported provider. The selected realm ID is submitted to the server and
  re-validated before authentication. There is no separate login-visibility
  switch.
- LDAP settings (host, port, bind identity, base DN, filter) are managed on the
  same admin surface. Name, host, port, bind identity, and bind secret are
  editable while identities remain linked. A changed destination or bind
  identity requires an explicit new bind secret and a connection check before
  saving; a stored secret is never sent to a different target implicitly. Base
  DN and search filter remain fixed in this scope.
- LDAP transport is explicit: `LDAPS` (recommended default, normally port 636),
  `StartTLS` (normally port 389), or `Insecure` (no transport encryption).
  `Insecure` is a deliberate operator opt-in: the realm form warns that bind
  credentials travel in clear text, the health page raises a critical
  `LDAP_INSECURE_TRANSPORT` warning, and the choice is audited. The default is
  `LDAPS`; no mode is inferred from the port.
- Deleting an LDAP realm archives it, clears its stored bind secret, and
  retires its SealForge identities. Accounts with no other active identity are
  soft-deleted; accounts with another realm identity keep their account and MFA
  state. Sessions for affected users are revoked. The external directory is
  never modified. The confirmation reports the affected account counts without
  exposing persistence mechanics; changes are refused if those counts changed
  since review or if the actor/last administrator would lose all usable access.
- Local identities are verified with the ASP.NET Core password hash. LDAP
  identities are explicit records linked to an existing SealForge user and
  carry a distinguished name and the directory's immutable object ID, never a
  directory password. Keeping the immutable ID (`objectGUID`/`entryUUID`) lets
  a rename update the same identity. Once that ID is stored, sync never falls
  back to a DN or username, so a recreated directory object cannot silently
  take over an existing user.
- Admin-triggered LDAP synchronization is fresh-MFA protected. It updates only
  username, display name, DN, and immutable ID for existing linked identities;
  it never provisions users. Missing or conflicting accounts are counted and
  left unchanged. A synchronized username change rotates the security stamp
  and revokes existing sessions.
- LDAP login requires the existing user and identity to be enabled, then
  delegates the bind operation to `ILdapAuthenticator`. The default provider
  fails closed when LDAP is unreachable; no local-password fallback is
  attempted.
- LDAP users are not automatically provisioned, and local/LDAP identities
  are never merged by username or e-mail. LDAP group membership is not
  converted to SealForge roles; authorization stays in the local `User`
  record.
- Normal access in every realm requires a registered and valid TOTP code.
  Verification accepts the current 30-second step and at most one previous
  step; older and future steps are rejected. The accepted pair covers at most
  about 60 seconds and is phase-dependent. A consumed time step is stored and
  rejected on replay, including concurrent attempts across Web instances.
  Clock drift is not handled by widening the global window.
  Recovery-code login is available for Local and LDAP users, after verifying
  the password through the selected realm. LDAP recovery never bypasses a
  failed or unavailable directory bind. Recovery grants only an MFA
  re-enrollment session, without MFA or administrator claims, and invalidates
  the previous TOTP credential.
- Administrators manage the SealForge TOTP credential and recovery code independently of the
  user's realm; LDAP passwords remain directory-managed. A single MFA reset
  deletes the TOTP credential and the recovery code, revokes sessions, and
  permits only re-enrollment after password validation; re-enrollment then
  issues a new TOTP secret and a new recovery code.
- The login handoff uses a short-lived single-use nonce (30 seconds), bound to
  the initiating client, and accepts only local post-login destinations.
  Normal sign-out persists a per-session revocation without rotating the
  global security stamp. If that durable write fails, the server rotates the
  user's security stamp before clearing the cookie; if both writes fail, the
  sign-out fails with 503 and the cookie is not cleared. Global revocation,
  user disable and realm disable also rotate the stamp so a still-valid cookie
  cannot be revived from a stale in-memory session entry.
- Token/key soft-lock state is unique per token instance and protected by an
  optimistic concurrency token. Re-enable requires fresh MFA and the exact
  confirmation phrase through the guarded token service.
- Recovery-code use forces MFA re-enrollment and clears the TOTP secret; the
  user must complete the limited enrollment session before normal sign-in.
- Administrators cannot disable, delete, or revoke their own administrator role.
  User deletion is soft: the user and identities are disabled and archived,
  sessions and recovery/reset credentials are invalidated, and the username
  becomes reusable in that realm. Re-adding it creates a new user ID with fresh
  MFA enrollment and no inherited permissions, jobs, or client ownership.
  Audit, permission, and job history stays attached to the deleted account.
  Owned clients are independent principals and remain unchanged.
- The realm ID and name are included in successful interactive session
  claims and audit metadata. LDAP bind settings/secrets are never sent to the
  login UI.

## Audit and access events

- Security audit events are stored in the PostgreSQL `audit_events` table.
- Worker signing lifecycle audit records are written in a separate DI scope
  from the job row. A lease heartbeat can therefore renew the job without an
  audit save flushing stale concurrency values or delaying final publication.
- Worker signing lifecycle events are audited for signing attempt start,
  sign/timestamp/verify success or failure, ready-for-download completion,
  token soft-lock, and jobs blocked by token/key state.
- High-volume API/access activity is kept separately in PostgreSQL
  `access_events`.
- `GET /api/v1/jobs/{jobId}` polling is recorded as access activity,
  not skipped.
- A successful signed-artifact download writes an `ArtifactDownload` audit
  event with the user or API client, source IP, job id, file name, request id,
  and download source (`api` or `interactive`). The HTTP access event is still
  recorded separately for request-level telemetry.
- Access events include endpoint, method, status, source IP, request id,
  API client id when authenticated, job id, and client correlation id when
  present.
- Audit/access records must not contain API keys, passwords, token PINs,
  TOTP secrets, recovery code, setup codes, LDAP bind secrets, request
  bodies, private keys, or artifact contents.
- Admin password reset code generation (by an admin) and consumption (by the
  user) are audited with structured audit records. Generation validates the
  live administrator session and fresh MFA inside the service boundary, and
  records `PasswordResetCodeGeneratedDenied` for authorization and rate-limit
  denials.
- Reset-code generation is limited per administrator and consumption per source
  IP. Active blocks are durable; a generation threshold is persisted before the
  plaintext code is created, so a persistence failure cannot leave an unseen
  valid code. Consumption failures are audited without recording the code.
- Issuing a new reset code invalidates every unused code for that user in the
  same transaction. Codes carry a non-secret SHA-256 lookup hash and an
  optimistic concurrency token; consumption claims one row atomically, so two
  concurrent consumers cannot both succeed. Legacy rows without a lookup hash
  remain consumable and adopt the hash on use.
- Admin MFA reset is audited with `IAuditService`; stale-MFA denials are
  recorded as `MfaResetDenied` with a reason.
- High-risk admin operations denied due to stale MFA are audited as
  `PasswordResetCodeGeneratedDenied`.
- Manual rate-limit unlock (`POST /admin/rate-limits/unlock`, and the Admin →
  Rate Limits page) requires a fresh MFA verification: a stale verification is
  rejected and the block is kept. Login and password-reset unlocks publish a
  `LoginRateLimitUnlocked` audit event; API-client traffic unlocks clear the
  client's accepted-request window and publish an `ApiClientRateLimitUnlocked`
  audit event. The page lists and filters login blocks, password-reset blocks,
  and exhausted API-client traffic windows in one table.
- Artifact retention sweeps are audited with system-level
  `RetentionSweepStarted`/`RetentionSweepCompleted` events carrying
  deletion/expiry/stale counts; sweep failures are recorded as
  `RetentionSweepFailed`.
- Interactive password login successes and failures are audited as
  `InteractiveLoginSuccess`/`InteractiveLoginFailure` with reason metadata.
- TOTP verification failures and missing TOTP are audited as
  `InteractiveLoginTotpFailure`.
- Recovery code login successes and failures are audited as
  `InteractiveLoginRecoveryCodeSuccess`/`InteractiveLoginRecoveryCodeFailure`.
- New interactive login blocks are audited as `LoginRateLimitTriggered`
  without containing identity material.
- MFA enrollment/re-enrollment successes and verification failures are
  audited as `MfaEnrollmentSuccess`/`MfaEnrollmentFailure`.
- Backup and restore run outside the application audit store. Operators
  should record the host, archive and outcome in their maintenance log.
- Interactive sessions enforce a 15-minute idle timeout and a 60-minute
  absolute lifetime; persistent login and sliding expiration are disabled.
- Absolute session expiry is audited as `SessionTimeout` and idle expiry as
  `IdleExpiry`; the metadata contains only the safe user ID and the expiry
  reason.
- There is no browser setup code or anonymous account-creation endpoint.
  Bootstrap account creation is audited as `FirstAdminCreated` without any
  password material.

## Web / Admin UI security

- Mandatory MFA for all interactive users: password plus TOTP; a one-time
  recovery-code fallback for Local and LDAP users grants only re-enrollment.
- High-risk operations (token/key re-enable, signing permission
  create/update) have **MFA freshness enforcement**: the admin must have
  completed MFA verification within the last 5 minutes
  (`AuthConstants.HighRiskActionMfaFreshnessWindow`). Non-fresh MFA sessions
  are rejected.
- The PIN is never handled as plaintext on the Web/Admin UI side: the
  browser encrypts the PIN with the worker's RSA public key using WebCrypto,
  and the server only carries the encrypted envelope.
- Runtime settings are managed from the Admin UI: the PKCS#11 module list
  (`pkcs11.modules`) in Admin → Settings → PKCS#11 Modules. Every path
  component, including parent directories, must resolve under `/usr/lib/pkcs11`;
  the worker also rejects any module path outside that fixed mount or the
  bundled OpenSC layouts before loading it. Status, inventory, startup and
  signing use the resolved physical path, so a swapped parent symlink cannot
  redirect the load. Startup also refuses an enabled registered token row that
  points outside those trusted directories.
  token/slot/certificate inventory, the RFC 3161 timestamp URL and PIN
  lifetime in Admin → Tokens; certificate-use permissions in Admin →
  Signing Permissions. Token/slot/certificate selection is not an environment
  variable.
- Token re-enable requires an MFA-verified admin with the exact confirmation
  phrase.
- **Audit sanitization**: All `AuditEvent` records pass through
  `SensitiveDataSanitizer` when created; patterns matching API keys,
  passwords, token PINs, TOTP secrets, LDAP bind secrets,
  recovery/setup/reset codes, private keys, file contents, request bodies,
  and command-line secrets (`--storepass`) are stripped. Sensitive field
  keys in audit dictionaries are additionally removed with
  `AuditEvent.SanitizeFields()`.

## Docker Compose security hardening

- `nginx` is the only service that publishes a port to the host.
- The worker publishes **no public port** and starts directly as UID/GID
  `1654:1654`.
- **The worker internal API is only on the bridge network.** Publishing port
  8081 to the host is not a supported deployment. The Web service reaches
  the worker only over the internal Docker network, authenticating with the
  shared secret (`X-Sealforge-Internal` header). Direct host or external
  access to the worker status API bypasses this boundary and is outside the
  security model.
- **The Web→worker connection is plain HTTP** (no mTLS). A compromised Web
  container can inspect PIN-related traffic on the bridge network; however,
  a fully compromised Web process could already inject a JavaScript
  keylogger into every admin session. Full mTLS between Web and worker is a
  disproportionate cost for the residual risk it would reduce. Shared-secret
  authentication and the bridge-only deployment invariant are the accepted
  level of protection for the current deployment.
- The Web container **must not mount** plaintext PIN material or the encrypted
  PIN store, the PKCS#11 module, the token device, or Jsign.
- No service uses `privileged: true`; this is not an accepted token access
  fallback.
- Physical USB access is isolated to the dedicated `sealforge-pcscd`
  sidecar. The sidecar receives `/dev/bus/usb` and only character-device
  major 189; it has no network, secrets, or artifacts; it enforces a
  read-only rootfs, `cap_drop: ALL`, and `no-new-privileges:true`.
- The worker receives no USB device. It uses the read-only `pcscd-socket`
  volume and waits for the sidecar health check only when
  `docker-compose.usb.yml` is selected.
- The root-only `sealforge-worker-ca-init` service is a one-shot process
  without network or capabilities. It validates the trust input, writes the
  shared `ca-store`, and exits before the worker starts.
- The worker mounts `ca-store` read-only. Imported regular files are
  root-owned mode `0644`; Docker has no portable per-mount `noexec` option
  for named volumes.
- Read-only bind/volume mounts limit container writes; however, they do not
  protect against a compromised host or Docker daemon.

### udev / systemd / Docker hotplug trust boundary

Optional USB token hotplug automation introduces a host-root execution
chain:
`udev → systemd oneshot → helper → Docker socket → direct pcscd container restart`.

- **Boundary:** the udev rule only adds `TAG+="systemd"` and a fixed
  `SYSTEMD_WANTS` unit name. No device property (`%k`, `%p`, serial, model,
  vendor, product) or user-supplied argument is passed to any command line.
  The rule does not use `RUN+=`.
- **Serialization without loss:** the systemd unit sets
  `StartLimitIntervalSec=0`; the helper takes a non-blocking flock on a
  root-owned `/run` path and affects exactly one running pcscd container
  identified by pinned Compose project/service labels. A burst of udev
  events is thus serialized by the helper instead of being dropped by the
  systemd start-rate limit. It calls `docker restart` directly; Compose
  dependency restart propagation cannot restart the signing worker.
- **Timeout and fail-closed:** the helper uses a bounded timeout
  (`TimeoutStartSec=60`); 2 seconds for target discovery, 15 seconds for the
  direct restart, and up to five 5-second active PC/SC probe attempts after a
  2-second grace period. Docker output is suppressed, failed or timed-out
  probes are retried a bounded number of times, and the helper rejects zero or
  more than one matching container (exit 75).
- **Installation:** all artifacts live in root-owned, world-non-writable
  directories (`/usr/local/libexec/sealforge/`, `/etc/udev/rules.d/`,
  `/etc/systemd/system/`). The installer rejects symlink targets,
  group/world-writable parent chains, and helper/rule/unit sources that are
  not root-owned or are writable by another user.
- **Worker/Web isolation:** neither `sealforge-web` nor
  `sealforge-worker-jsign` receives a USB device mapping, Docker socket
  access, or udev event subscription. The signing worker only consumes the
  read-only shared PC/SC Unix socket; the Web service has no PC/SC, USB, or
  Docker access at all.
- **Fake CCID device (DoS):** udev matching uses `ID_SMARTCARD_READER==1`
  plus `DEVTYPE==usb_device`. This is a functional filter based on USB CCID
  interface class advertisement — it is NOT an authorization boundary. A
  physically attached malicious USB device advertising a CCID interface can
  trigger the bounded helper operation. Fixed arguments, no substitution,
  rate limiting, and the lock serialize the response. The helper cannot be
  forced to inject a command, start a new container, or create a Compose
  profile. This is a documented availability risk; it is not a
  confidentiality or signing-authorization bypass.
- **Docker daemon equivalence:** the helper's Docker Unix socket access is
  host-root equivalent. The daemon and helper installation paths are part of
  the host-root trust boundary.

## Sensitive worker, trust, and USB mounts

Host source overrides are defined in `docker-compose.yml`. The sources are
split so that the long-lived worker never needs root or direct device
access:

| Source | Host/source | Service | Container path | Access |
|----------|-------------|---------|----------------|--------|
| Application secrets (automatic) | `app-secrets` (named volume, written by the one-shot `sealforge-secret-init`) | web + worker | `/run/sealforge-secrets/` | init `rw`; web/worker `ro` |
| SecretProtector key (automatic) | `web-secrets` (named volume, written by the one-shot `sealforge-secret-init`) | web only | `/run/sealforge-web-secrets/` | init `rw`; web `ro` |
| DataProtection key ring | `dataprotection-keys` (named volume) | web only | `/var/lib/sealforge/dataprotection-keys/` | `rw`, files `0600` |
| Encrypted PIN store | `pin-store` (named volume) | worker only | `/var/lib/sealforge/pin/` | `rw` |
| PIN zeroization marker | `pin-state` (named volume, separate from `pin-store`) | worker only | `/var/lib/sealforge/pin-state/` | `rw` |
| Worker processing copy | `processing` (named volume) | worker only | `/var/lib/sealforge/processing/` | `rw`; also holds the independent PIN-zeroization marker |
| PIN lease tmpfs | tmpfs (in-memory) | worker only | `/dev/shm/sealforge-leases` | owner-only 0400 |
| PKCS#11 middleware | `${PKCS11_DIR:-./pkcs11}` | worker only | `/usr/lib/pkcs11/` | `ro` |
| Trust input (TLS/LDAP/Java) | `${TRUST_DIR:-./trust}/tls` | CA init only | `/etc/ssl/certs/sealforge/tls/` | `ro` |
| Trust input (artifact verification) | `${TRUST_DIR:-./trust}/code-signing` | CA init only | `/etc/ssl/certs/sealforge/code-signing/` | `ro` |
| Generated trust | `ca-store` | CA init / worker | `/etc/ssl/certs/` | init `rw`; worker `ro` |
| Generated code-signing trust | `code-signing-store` | CA init / worker | `/var/lib/sealforge/code-signing/` and `/etc/pki/ca-trust/extracted/pem/` | init `rw`; worker `ro` |
| Jsign cache | `jsign-cache` | worker only | `/var/cache/jsign/` | `rw`, worker-owned |
| USB bus | `/dev/bus/usb` | pcscd only | `/dev/bus/usb` | device `rwm`, major 189 |
| PC/SC socket | `pcscd-socket` | pcscd / worker | `/run/pcscd` | pcscd `rw`; worker `ro` |

`PKCS11_DIR` only selects the mount source and does not change bind-mount
targets; in-container module paths come from the `pkcs11.modules` runtime
registry. The Web↔worker internal API secret is automatically provisioned
into the `app-secrets` named volume (`/run/sealforge-secrets`) and mounted
read-only into Web and worker. The SecretProtector key is provisioned into
the separate Web-only `web-secrets` volume
(`/run/sealforge-web-secrets`), so a compromised worker cannot decrypt
DB-stored MFA/LDAP secrets. The PIN is never a plaintext
file: production deployments use the browser-encrypted envelope in the
`pin-store` volume; a separate `pin-state` volume keeps the zeroization marker
durable if the PIN volume itself cannot be written, and a marker in the
worker-private `processing` volume is the third independent barrier. Trust input accepts only reviewed CA
material. See the
[Trust Store guide](../operator/trust-store.md) for the one-shot `.crt` import
contract and the
[Deployment guide](../operator/deployment-docker-compose.md#physical-usb-token-passthrough)
for Linux USB procedures.

## Shared artifact storage

Artifact storage crosses the Web/worker boundary by design:

| Component | Required access |
|-----------|-----------------|
| `sealforge-web` | Write uploaded inputs, inspect type, serve gated signed outputs, perform retention cleanup |
| `sealforge-worker-jsign` | Read queued inputs, sign in place, write final outputs, perform retention cleanup |

Both services resolve artifact references through the same `artifacts`
volume at the `/var/lib/sealforge/artifacts` path; artifact storage must not
be defined as a worker-specific secret mount. References are relative,
canonicalized and confined to the storage root. Linux reads, creates and
deletes walk each directory component relative to its parent with
`O_NOFOLLOW`, so a swapped parent symlink cannot escape the root. The worker
copies an input into the worker-only `processing` volume before invoking
Jsign; signing never consumes a path that a shared-volume writer could swap.
NuGet inner-package workspaces also live inside that volume, and the
job-keyed signing copy is kept until the job result is committed so a crash
can recover the already-signed bytes. A client-supplied upload name is never
used as a physical path; the server keeps only a validated short extension on
a generated name.

## TLS private key boundary

**Only the Nginx service can access the TLS private key.** The active pair
lives in the host-managed `<deployment>/tls/active` directory, which is
bind-mounted read-only into `nginx`. The host helper
`deploy/scripts/sealforge-tls.py` is the only writer; no container writes the
store and no environment variable supplies a second copy.

| Container | TLS key access | Mechanism |
|-----------|---------------|-----------|
| `nginx` | **Yes** — reads `tls/active` read-only | Host bind mount |
| `sealforge-web` | **No** — never mounts TLS files | Receives no TLS metadata |
| `sealforge-worker-jsign` | **No** — never mounts TLS files | Has no TLS key access at all |

Web and Worker receive no TLS certificate metadata, proxy headers, or key
material. The private key is never exposed in HTTP headers, environment
variables, or configuration files.

### Certificate rotation

The host helper and the TUI **TLS certificate** menu perform a verified
rotation: validate the candidate pair, stage it, stop only Nginx, switch the
active directory, recreate only the Nginx service, then verify the served
SHA-256 fingerprint and optionally `/health`. A failed verification restores
and verifies the previous pair. Web and Worker are not restarted; the
interruption is Nginx-only.

There is no Web-side fingerprint cache or rotation blocker. The host store
holds at most a pending CSR pair and one validated previous pair for rollback.

## Client trust

SealForge validates that the TLS certificate is internally consistent
(certificate + key match, valid dates, SAN matches the public URL); however,
it cannot verify that clients **trust** the CA that issued the certificate.
In internal deployments with a private/AD CS CA, operators must install the
root certificate of the issuing CA on all client machines (browsers, CI/CD
runners, API consumers).

## Secret and key state kept in Web only

The production deployment keeps the following material only on the Web
side:

| Mount | Path (web) | Purpose |
|-------|-----------|---------|
| SecretProtector key | `/run/sealforge-web-secrets/sealforge_protector_key` (provisioned into `web-secrets` by `sealforge-secret-init`) | AES-256-GCM protection for MFA/LDAP secret material stored in the DB |
| DataProtection key ring | `/var/lib/sealforge/dataprotection-keys` (`dataprotection-keys` volume) | ASP.NET Core cookie/DataProtection continuity across restarts and container recreations |

The worker mounts only `app-secrets` read-only (it requires
`Worker__InternalApiSecret`) and never mounts `web-secrets`. Losing either
volume or rotating these keys without a migration/recovery plan can
invalidate cookies or make protected database values unreadable. Back up
both volumes
([Deployment guide](../operator/deployment-docker-compose.md#secretprotector-key)).

## Legal / packaging

- Jsign is packaged in the worker image with version pinning and a license
  notice.
- No vendor PKCS#11 middleware is **packaged**. The deployment provides it.
- Microsoft SignTool is not included (Linux-only worker).
- `osslsigncode` and the .NET SDK are included for supported artifact
  verification; third-party notices are preserved in the image.

## Related

- [Architecture](architecture.md)
- [Deployment guide](../operator/deployment-docker-compose.md)
- [Operations guide](../operator/operations.md)
- [PIN guide](../operator/pin-protection.md)
- [Trust Store guide](../operator/trust-store.md)
