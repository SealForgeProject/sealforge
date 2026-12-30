# SealForge operations guide

## Health and monitoring

`GET /health` reads a snapshot collected every 30 seconds; requests do not run native probes. Anonymous responses contain `status` and `checkedAt`. An API key with the `health:read` scope can obtain component details from the same endpoint. Healthy/Warning returns HTTP 200; Unhealthy returns HTTP 503. An unauthorized request for details falls back to the minimal response; rate limiting can return 429. Admin → Health refreshes every 25 seconds; Refresh collects a new snapshot.

```bash
curl https://sealforge.example.com/health
# With a private CA:
curl --cacert /path/to/https-ca.pem https://sealforge.example.com/health
```

Healthy status does not grant a signing permission or prove physical-token E2E success. There is no global signing certificate. Do not put a PIN/API key in command arguments, logs, or support output. The [API contract](../developer/api.md) is authoritative.

## API rate limits, idempotency, and output verification

- API clients share a per-client 60-second sliding-window request limit
  (default 100/minute; configured in **Admin → Settings → Limits**, overridable
  per client in **Admin → Clients**). `429` includes `API_RATE_LIMITED` and
  `Retry-After`; honor it. Counters are stored in PostgreSQL, so accepted
  request history survives Web restarts and is shared by every Web instance
  serving the same database. Admin → Rate Limits lists API clients whose window
  is exhausted alongside login and password-reset blocks, and unlocks them with
  fresh MFA after clearing that client's window. Interactive sessions are not
  charged API quota. The authenticated `/health` detail request is charged;
  anonymous probes are not.
- `POST /api/v1/jobs` accepts an optional quoted canonical non-empty UUID
  `Idempotency-Key`. Replays return the original submission snapshot with
  `Idempotency-Replayed: true`; conflicting reuse returns `422`, and a same-key
  in-progress submission can return `409` with a short wait. Clients should
  check `SealForge-Job-Idempotency: v1` on `GET /api/v1/signing-permissions`
  before enabling automatic keyed retries. During a mixed-version Web rollout,
  set `SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE=off` until every Web instance that
  can receive `POST /api/v1/jobs` enforces the same idempotency contract, then
  enable it. Never log raw API keys or idempotency keys.
- `GET /api/v1/jobs/{jobId}` exposes `outputSha256` only for an owned,
  unexpired `ReadyForDownload` output with a verified digest. CI should use
  `scripts/ci/download-verified-artifact.py` (or equivalent logic) to download
  to a same-directory temporary file, verify SHA-256, and atomically replace
  the target only on exact match. The script checks the returned `jobId`, uses
  one absolute timeout covering final local hashing, locks per output path
  (only cooperating verifier runs; use a build-specific output path against
  unrelated writers), detects target creation/deletion/change while waiting and
  revalidates open-file/path identity after reads, and supports
  `--input-sha256` for in-place signing. Failure preserves the existing target
  and never opens a new job. A missing digest from an older server must fail
  closed.
- NUPKG inner-signing thresholds can be overridden per signing permission in
  **Admin → Signing Permissions → Details → Limits**; hard technical ceilings
  still apply to every mode. Numeric threshold changes affect only newly
  submitted jobs; worker token-state locks (`BlockedByTokenState`) require an
  administrator to unlock and should be retried against the same job ID after
  unlock, not converted to a new submission.

## LDAP user synchronization

LDAP owns the username, display name, and distinguished name for its users.
SealForge stores these fields locally but does not provide an edit form for
them. Use **Admin → Users → Sync from realm** for one user, or **Admin →
Realms → Sync users** for every linked identity in a realm.

Choose the LDAP transport explicitly in Add/Edit Realm:
`LDAPS` (recommended, normally port 636), `StartTLS` (normally port 389), or
`Insecure` (no transport encryption). `Insecure` sends the bind identity and
secret in clear text; use it only in an isolated lab, never on a shared
network. The admin health page raises a critical warning while an enabled realm
uses it.

Prefer LDAPS for Active Directory. Some .NET LDAP clients fail the StartTLS
handshake even when the directory and CA are correct.

The first sync stores the directory's immutable object ID (`objectGUID` for
Active Directory, `entryUUID` for OpenLDAP). Later syncs match by that ID, so a
renamed DN or username updates the existing SealForge user instead of creating
a duplicate. A username change rotates the security stamp and revokes the
user's sessions. If the ID is missing, the first sync falls back to the stored
DN, then the stored username.

Sync never provisions a new user. Missing accounts, ambiguous matches, and a
reused DN that points to a different immutable ID are reported as missing or
conflicting and are left unchanged for manual review. Until a rename is synced,
the old username or DN cannot sign in.

## Certificate renewal and token replacement

Use **Admin → Tokens → Migrate** for both cases. The wizard asks whether the
certificates on the current token are changing or the deployment is moving to a
new physical token.

- **Current token:** attach the registered token. The wizard compares the
  authenticated inventory with the known certificates. New certificates are
  added without permissions; missing certificates are retired; permissions move
  only when the operator maps an old certificate to a new one.
- **New token:** attach the new token. The current registration stays visible as
  the source card, and the target list refreshes while the modal is open. Choose
  the new token PIN lifetime (one job, this worker session, or across worker
  restarts), enter the PIN and timestamp settings, then map every old
  certificate that has permissions. A certificate with enabled permissions
  requires a target; disabled permissions are visible and can be moved now.

Certificate mapping uses the SHA-256 DER fingerprint, never the label. A target
must pass code-signing eligibility and live private-key verification. The final
step is one database transaction: the old registration and certificates are
retired, the new registration and certificates are activated, and mapped
permissions are repointed with a revision bump. API clients keep their
`assignmentId`; in-flight jobs bound to the old revision fail closed and must be
resubmitted. Review the result and run a test signature before resuming
production traffic.

The new-token PIN is staged before the commit and activated after it. If
activation fails, the new token is active but blocked; open Token Details and
re-enter the PIN. No permission authority moves without an explicit mapping.

## Startup

1. Verify PostgreSQL is reachable and migrations are current.
2. `sealforge-secret-init` provisions the internal authentication secret. The Worker exposes no public port; every path except exact `/health` requires the shared secret.
3. Provide the vendor `.so` through a read-only mount; manage `pkcs11.modules` and `pkcs11.include_opensc` in Admin → Settings → PKCS#11 Modules. Configure the timestamp URL and PIN lifetime per token in Admin → Tokens. The bundled OpenSC module is enabled by default and can be disabled; it is never a signing target by itself.
4. Select the physical identity in Admin → Tokens → Add Token. A token that requires a PIN or exposes no public certificates remains selectable. Provision the browser-encrypted PIN first; Verify & Save then records the complete authenticated inventory.
5. Select the user/API Client and an enrolled certificate from the dropdown in Admin → Signing Permissions. Activation requires fresh MFA and live private-key proof. Web/API signing requests must explicitly select a permission.
6. Verify PIN availability, Jsign, the final verifier, and timestamp connectivity. An empty timestamp URL blocks signing. Queued revocation/disablement, principal disablement/expiry, and token retirement are re-evaluated.
7. For USB deployments, check the pcscd sidecar and `/run/pcscd/pcscd.comm`. PIN-free smoke tests cover discovery/hardening only.

PostgreSQL is the sole source for UI-managed runtime settings; token/module/slot/certificate/PIN lifetime has no ENV override. Bootstrap values such as DB/auth/secret paths remain. There is no plaintext PIN file or development fallback.

### CA importer failure

Rejected trust input makes `sealforge-worker-ca-init` exit non-zero; the Worker remains behind its dependency gate. A running Web/nginx does not resolve this failure. Keep the deployment's same Compose file list:

```bash
docker compose ps --all
docker compose logs sealforge-worker-ca-init
# After correcting the trust input:
docker compose up --no-deps sealforge-worker-ca-init
docker compose up -d sealforge-worker-jsign
```

Hotplug restarts only the pcscd sidecar; restarting the Worker loses its ephemeral PIN key. Use the [PIN lifecycle](pin-protection.md) and [deployment](deployment-docker-compose.md) guides.

## Interactive jobs

### Worker OOM during signing

The signing service is memory-capped (`WORKER_MEM_LIMIT`, default `2g`) and has
no swap. A large artifact can push `dotnet` plus `osslsigncode` over the limit.
The kernel then kills the service and Docker restarts it. An expired `Processing`
job is recovered on the next worker poll: a verified artifact is finalized;
otherwise the job is failed closed with `WORKER_INTERRUPTED`. NUPKG inner-file
signing jobs always fail closed after an interruption because completed inner
signatures cannot be proven; resubmit them. During normal
processing the Worker renews its lease every minute; a lost lease cancels the
job before another worker can recover it. Signer and verifier child processes
are killed after a hard timeout. Check for an OOM before treating the job as a
signing failure:

```bash
docker inspect -f '{{.State.OOMKilled}} {{.State.ExitCode}}' sealforge-sealforge-worker-jsign-1
journalctl -k --since "1 hour ago" | grep -i 'oom\|killed process'
```

Raise `WORKER_MEM_LIMIT` in `.env` (for example `2g` for a 1 GiB upload limit,
higher for larger artifacts) and recreate the service. The TUI derives this
value from the upload limit and raises it automatically; a larger manual value
is preserved. Host RAM must cover the signing service, Web, PostgreSQL and the
OS; the service is deliberately not allowed to swap.

Open **Jobs** (`/jobs`) to submit and track your own signing work and jobs from
API clients you own. **New Job**
opens the upload modal; choose an explicit Signing Permission and artifact. The
list refreshes its processing status automatically. Use **Filter** to search by
job ID, file name, owner/client name, or status, and **Details** to inspect the
job or cancel it before a worker picks it up.

The personal list includes your own interactive jobs and jobs from API Clients
whose current accountable owner is you. It does not include other users' jobs or
jobs from clients you do not own. Deleted clients' jobs are hidden. Client jobs
can be inspected and cancelled here, but their signed output cannot be downloaded
from this screen. Admin → Jobs remains the separate, administrator-only
system-wide view; administrative diagnostics and audit details are not exposed by
the personal screen.

To require human review for each submission, enable **Require administrator
approval before signing** on its Signing Permission. In **Admin → Jobs**,
use **Pending approvals** and open a job to approve, reject, or cancel it.
Approval queues the job only while its bound permission remains valid.
Admin job actions require fresh MFA. PIN provisioning never approves jobs.

The notification menu lists unread notices. **All notifications** opens the
read and unread history; opening a notice marks it as read before navigating.
Resolved health warnings stay in the history and do not return to the menu.

## Logging and audit

- `ILogger` → stdout/stderr: structured JSON per line; timestamp, level, correlationId, sourceContext, message, and exception when needed. Application requests use Information; framework/static/health noise uses Debug.
- `IAuditService` → PostgreSQL `audit_events`: login/MFA, admin mutations, signing, successful artifact downloads, retention, rate-limit, and session events.
- `IAuditService` → PostgreSQL `access_events`: endpoint, method, HTTP status, IP, request/client/job/correlation identifiers.

Metadata is sanitized. Normal logs contain no API key, password, recovery/TOTP/LDAP secret, PIN, private key, artifact bytes, or complete request body. Explicit operator recovery output is a bootstrap exception outside normal ILogger/audit; do not include it in support logs.

```bash
docker compose logs --follow sealforge-worker-jsign
docker compose logs --follow sealforge-web
```

## Backup, retention, and updates

Use [Backups in the host TUI](tui-installer.md#backups-and-recovery).
Keep an encrypted backup off the host and test recovery into a separate
installation. The encrypted system backup includes the host `tls/` certificate
store (active pair, optional CA, previous pair, and optional pending CSR and
key). A stand-alone database dump does not include signing files, the TLS store,
or the keys that protect stored credentials. `down -v` is not a backup or
maintenance operation.

Manage retention/session thresholds in Admin → Settings. "Disable automatic artifact deletion" (runtime key `artifacts.debug_retention`) stops automatic artifact cleanup. Worker source builds are for development only; production updates require the signed release metadata, exact image digests, and [image preflight](../developer/security-model.md#release-integrity).

Update Web and Worker together when the schema changes. Back up the database and volumes first; there is no supported schema downgrade path.

### Admin recovery

Create the first administrator from the host TUI during installation; if the
first-run step was interrupted, choose **Deployment → Resume installation**.
Alternatively run `docker compose exec sealforge-web dotnet
/app/SealForge.Web.dll setup-admin` in a terminal. The TUI checks the read-only
`setup-status` command to see whether first-administrator setup is still
required.

If the only administrator is lost, an authorized operator runs this in the
environment containing the Web DLL:

```bash
dotnet SealForge.Web.dll recover-admin --user admin
```

With one enabled local admin, `--user` can be omitted; multiple admins require an explicit choice. `--user` matches the admin's local realm username. The command writes a high-entropy, single-use reset code valid for 30 minutes only to operator stdout; PostgreSQL stores its ASP.NET Core PasswordHasher hash. Mandatory MFA re-enrollment, unused recovery-code removal, and security-stamp rotation invalidate existing sessions; the audit event contains no secret. Set a new password/MFA on the reset page.

## Uninstall

Uninstall from the same TUI manager. Create an encrypted system backup first
if needed. Uninstall stops only the selected Compose project and lets you
keep all data, remove only PostgreSQL, or remove all project volumes.
Destructive volume removal requires typing
`DESTROY`; removing the deployment directory separately requires typing
`DELETE`. The signed release bootstrap is the recommended way to reopen the
manager:

```bash
sudo bash -c "$(curl -fsSL https://getsealforge.com/install)"
```

Choose **Deployment → Uninstall / remove data** in the TUI and follow its confirmations.
Data volumes are kept by default. See the [TUI guide](tui-installer.md#uninstall).

## Troubleshooting

| Symptom | Check |
|---|---|
| Job stays Queued | Worker, PostgreSQL, and lease state |
| Permission denied | Explicit assignmentId, principal ownership/active state, permission revision, token registration |
| PendingApproval | Admin → Jobs → Pending approvals; approve, reject, or cancel |
| Soft-lock / AwaitingPin | Admin → Tokens; PIN re-entry, fresh MFA, re-enable confirmation phrase |
| PIN unavailable | Restart/persistence, wrong PIN, or zeroization; never automatically retry native login |
| Module/token missing | Architecture, read-only `.so` mount, UI pkcs11.modules, USB sidecar/socket |
| Foreign job returns 404 | Owner boundary; a UUID is not authorization |
| Download denied | The client's own job, download scope, ReadyForDownload, and retention |

Also verify [physical E2E](physical-token-smoke-test.md) and the [security model](../developer/security-model.md).
