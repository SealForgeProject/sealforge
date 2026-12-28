# SealForge deployment — Docker Compose

## Overview

This is the manual deployment guide: it assumes you operate Docker Compose,
PostgreSQL, TLS, and the PKCS#11 device yourself. The default onboarding path is
the [interactive TUI installer](installation.md#quick-install). Use this guide
when you need full control over those infrastructure inputs.

Hardware-token signing is the primary production path. For a physical USB token
the USB override is required; without it, the base stack is intended for
development and CI with a software token.

| File | Usage |
|------|-------|
| `docker-compose.yml` (base) | Development, testing, custom builds |
| `docker-compose.prod.yml` (override) | Production — immutable pre-built Docker Hub image digests |
| `docker-compose.usb.yml` (physical-token override) | Required least-privilege USB token access through a separate pcscd sidecar |

**Usage:**

```bash
# Development / CI with a software token (build from source)
# The first start requires the host TLS store init + prepare; see TLS/HTTPS Configuration.
docker compose up -d

# Local validation with a physical USB token
docker compose -f docker-compose.yml -f docker-compose.usb.yml up -d

# Production with a physical USB token after the image-register preflight
bash deploy/scripts/verify-production-images.sh
# The script requires the Web and Worker digest variables from the protected register.
docker compose -f docker-compose.yml -f docker-compose.prod.yml -f docker-compose.usb.yml up -d
```

For a step-by-step terminal flow that manages the same environment inputs and
overlay selection, see the [terminal TUI installer](tui-installer.md).

### Public release path

The release publishes versioned web and worker images in the public
`sealforge` Docker Hub namespace. The reverse proxy is the unmodified Docker
Official Nginx image pinned in the base Compose file. For this manual path:
read the release tag and the two SealForge image index digests from the signed
release metadata, run the preflight, pull the exact digests, start
the stack, create the first administrator from the
[host TUI](tui-installer.md#first-administrator-and-mfa), then enroll MFA,
enroll the token and grant a Signing Permission. Trust anchors, the
tag-triggered release workflow, and signed digest metadata are described in
[release integrity](../developer/security-model.md#release-integrity).

## Services

| Service | Image | Public port | Purpose |
|---------|-------|-------------|---------|
| `nginx` | Docker Official `docker.io/library/nginx:<patch>-alpine@sha256:<index>` pinned in the base Compose file (same local and production) | `${SEALFORGE_HTTPS_PORT:-443}` (host) → `443` (container) | TLS termination, routing to web |
| `sealforge-web` | Build (local) / immutable `docker.io/sealforge/web:<version>@sha256:<register-digest>` (production) | none (internal) | REST API, Admin UI |
| `sealforge-worker-ca-init` | Same immutable worker image | none; `network_mode: none` | Root-only, one-shot CA validation/import into the shared trust volume |
| `sealforge-pcscd` | Same immutable worker image | none; `network_mode: none` | Dedicated USB/CCID resource manager, activated by the physical-token override |
| `sealforge-worker-jsign` | Build (local) / immutable `docker.io/sealforge/worker-jsign:<version>@sha256:<register-digest>` (production) | none (8081 internal only) | Non-root Jsign signing/verification and token status; accesses pcscd only through a Unix socket |
| `postgres` | postgres:18-alpine | none (internal) | Database |

## Proxy Trust Boundary

Both Compose files put the services on the dedicated `172.30.0.0/24` network. The reverse proxy uses the fixed address `172.30.0.2`, and the Web service trusts that address as its only non-loopback forwarded-header proxy. The Web service is not published directly to the host.

Nginx replaces `X-Forwarded-For` with the socket peer address (`$remote_addr`) instead of appending to a client-supplied chain. ASP.NET Core then applies the forwarded headers only when the direct peer matches the configured trusted proxy boundary. Do not add broad private-network ranges to `ForwardedHeaders:KnownNetworks` unless every address in that range is an operator-controlled proxy.

## Prerequisites

1. **Linux Docker Engine** 24+ and **Docker Compose** 2.24.4+ (`!reset` merge tags are used by the production and USB overrides). Release images are published for **linux/amd64 (primary)** and **linux/arm64 (alternative)**; deploy the platform that the signed release metadata records for the selected tag. A locally built image is not a signed-release artifact. Physical USB-token hotplug requires a Linux host with systemd and udev.
2. **Physical USB security token** — required for production signing.
3. **PKCS#11 middleware** (operator-provided `.so` file) — not packaged.
4. **No `.env` secrets** — `INTERNAL_API_SECRET` and the SecretProtector key
   are auto-provisioned by `sealforge-secret-init` on first start (see
   [SecretProtector Key](#secretprotector-key)).
5. **SecretProtector key** — auto-provisioned (see below).
6. **Trust certificates** — CA certificates for certificate chain setup.
7. **HTTPS certificate** for the reverse proxy — see [TLS/HTTPS Configuration](#tlshttps-configuration).
8. **System requirements** — host RAM and upload sizing are defined in
   [installation system requirements](installation.md#system-requirements).
   The signing service is memory-capped and does not swap; an exceeded limit
   interrupts the job, and the worker recovers or closes it on restart.

> **PIN management:** production does **not** require a PIN file. The PIN is
> entered once in the Admin → Tokens UI and stored in the worker's `pin-store`
> volume as a browser-encrypted envelope. The plaintext
> PIN material is stored only as the browser-encrypted envelope in the
> `pin-store` volume (see [PIN guide](pin-protection.md)).

## Directory Layout

```
sealforge-deployment/
├── docker-compose.yml
├── docker-compose.prod.yml    (override — Docker Hub images)
├── docker-compose.usb.yml     (required — physical USB token sidecar)
├── .env
├── tls/                      (host-managed certificate store)
│   └── active/               (fullchain.pem, key.pem, instance.conf[, ca.pem])
├── deploy/
│   ├── nginx/
│   │   └── conf.d/
│   │       └── default.conf
│   └── scripts/
│       ├── sealforge-tls.py         (host TLS store helper)
│       └── verify-production-images.sh  (immutable-image preflight)
├── pkcs11/
│   └── your-module.so       (your PKCS#11 middleware — optional)
├── trust/
│   ├── tls/
│   │   └── ...              (TLS/LDAP/Java CA certificates — optional)
│   └── code-signing/
│       └── ...              (artifact-verification CAs — optional)
├── tests/ci/
│   └── smoke-test-usb-token.sh
└── artifacts/                (shared volume)

> `INTERNAL_API_SECRET` lives in the shared `app-secrets` **named volume**.
> `sealforge_protector_key` lives in the Web-only `web-secrets` volume. Both
> are provisioned automatically by the one-shot `sealforge-secret-init`
> service — no `secrets/` host directory needed.
```

## Configuration

Create a `.env` file in the deployment directory:

```env
# INTERNAL_API_SECRET and the SecretProtector key are generated automatically
# by the one-shot sealforge-secret-init service on first start (app-secrets
# and web-secrets volumes) — no entries needed here (see "SecretProtector Key"
# below).

# PostgreSQL
POSTGRES_USER=postgres
POSTGRES_PASSWORD=change-me

# Worker: directory mount overrides (paths on Docker host)
# Place vendor PKCS#11 modules under ./pkcs11/ and write their in-container
# paths in the Admin → Settings → PKCS#11 Modules (pkcs11.modules) setting. The
# module, slot, certificate, PIN and timestamp URL are NOT environment
# variables; they are PostgreSQL records managed from the Admin UI. Timestamp
# URL and PIN lifetime belong to the token record (PKCS11_DIR only selects
# the read-only mount path).
# PKCS11_DIR=./pkcs11
# TRUST_DIR=./trust

# Immutable Docker Hub production image contract (values come from the
# signed release metadata; the preflight rejects missing or malformed values)
# SEALFORGE_IMAGE_VERSION=<current-release-tag>
# SEALFORGE_WEB_IMAGE_DIGEST=<64 lowercase hex characters>
# SEALFORGE_WORKER_IMAGE_DIGEST=<64 lowercase hex characters>
```

> **PIN in production:** the production path stores only a browser-encrypted
> PIN envelope. The operator enters the PIN once in the Admin → Tokens page
> (WebCrypto → worker's RSA public key → encrypted envelope on the
> `pin-store` volume). No plaintext PIN file or `secrets/` mount is used.

### API idempotency rollout

`GET /api/v1/signing-permissions` advertises optional job idempotency with
`SealForge-Job-Idempotency: v1`, controlled by
`SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE` (default `on`; Compose forwards it to the
Web service). The guarantee requires every Web instance that can receive
`POST /api/v1/jobs` to enforce the same request binding, partial unique index,
and replay contract. The stock single-Web Compose deployment meets this after
its normal upgrade and database migration.

For a rolling or multi-Web deployment, follow this order:

1. Set `SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE=off` in `.env` before starting any
   new Web instance while an older Web instance can still receive requests.
2. Upgrade every Web instance and apply the database migration. Confirm no old
   Web instance remains reachable through Nginx or any other ingress.
3. Set `SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE=on` (or remove the override to use
   the default) and restart the Web service(s).
4. Only then tell clients to require the header before enabling automatic
   keyed retries.

Never enable the header while any older Web writer remains in the request path:
a retry routed to an old instance ignores `Idempotency-Key` and can create a
second job. Do not silently rely on sticky sessions as a substitute for
upgrading every writer. Rate-limit counters remain per Web process; the
idempotency guarantee itself is shared through PostgreSQL when all writers run
the same version.

## Production Deployment Checklist

The production override (`docker-compose.prod.yml`) is **fail-closed on
secrets**: `POSTGRES_USER`, `POSTGRES_PASSWORD`, and `WORKER_DB_PASSWORD`
use the Compose `${VAR:?error}` syntax, so `docker compose config` aborts
with a clear error if any of them is unset or empty. The stack can never
start with the known development defaults (`postgres` / `sealforge_worker_pw`)
from `docker-compose.yml`. (`INTERNAL_API_SECRET` is no longer in this list —
it is auto-provisioned by `sealforge-secret-init`.)

Checklist before every production deploy:

1. **Verify the protected image register** — the repository does not contain
   Docker Hub credentials or live digest values. On the operator-controlled
   deployment host, authenticate without putting the token in a workflow or
   command argument:
   ```bash
   docker login docker.io
   export SEALFORGE_IMAGE_VERSION='<current-release-tag>'
   export SEALFORGE_WEB_IMAGE_DIGEST='<web index digest from the protected register>'
   export SEALFORGE_WORKER_IMAGE_DIGEST='<worker index digest from the protected register>'
   bash deploy/scripts/verify-production-images.sh
   ```
   The preflight verifies registry access, exact tag-to-register digest
   binding, and that the manifest publishes the host platform
   (`linux/amd64` or `linux/arm64`); any other platform is rejected. Never
   replace a digest with a tag-only reference in the production Compose file.
2. **No secret files to generate** — `INTERNAL_API_SECRET` and the
   SecretProtector key are provisioned automatically by `sealforge-secret-init`
   on first start. For rotation/automation you may pin values before the first
   start (see [SecretProtector Key](#secretprotector-key)).
3. **Set real DB credentials in `.env`** — never the dev defaults. Generate
   strong random passwords:
   ```bash
   openssl rand -base64 24   # use for POSTGRES_PASSWORD and WORKER_DB_PASSWORD
   ```
   Both web and worker must agree on `WORKER_DB_PASSWORD` (the web service
   creates the least-privilege `sealforge_worker` role on startup).
4. **Verify the merged production model** (aborts if any image digest or
   secret is missing):
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml config --quiet
   ```
   Expected: exit code 0 with register values and secrets set; non-zero with a
   required interpolation error when any value is unset/empty.
5. **Back up the `app-secrets` and `web-secrets` volumes** after first start —
   they hold `INTERNAL_API_SECRET` and the SecretProtector key (see
   [SecretProtector Key](#secretprotector-key)).
6. **Place the PKCS#11 module and trust certificates** — `pkcs11/`,
   `trust/tls/` and `trust/code-signing/` per
   [Sensitive Mount Boundaries](#sensitive-mount-boundaries).
7. **Initialize and prepare the host TLS store before the first `up`** — run
   `init` once, then `prepare`, as described in
   [TLS/HTTPS Configuration](#tlshttps-configuration). Nginx refuses to start
   if `tls/active` does not exist because the bind does not create host paths.

## SecretProtector Key

The `sealforge_protector_key` file protects DB-stored secrets (MFA TOTP secrets, LDAP bind credentials, etc.).

**Automatic provisioning (default):** the one-shot `sealforge-secret-init`
service generates the key on first start into the Web-only `web-secrets`
named volume. The key is **exactly 32 raw random bytes** (PEM, Base64, hex,
or text formats are rejected). Only Web mounts `web-secrets` read-only; the
worker never sees the protector key.

**Pinning / rotation (optional):** to supply your own key, create the volume
content before the first start:

```bash
# Seed the web-secrets volume with your own key (idempotent — existing
# files are never overwritten by the bootstrap)
docker run --rm -v sealforge_web-secrets:/run/sealforge-web-secrets \
  -e WEB_SECRETS_DIR=/run/sealforge-web-secrets \
  --entrypoint /bin/sh mcr.microsoft.com/dotnet/sdk:10.0 -c \
  'mkdir -p /run/sealforge-web-secrets && openssl rand -out /run/sealforge-web-secrets/sealforge_protector_key 32 && chmod 0400 /run/sealforge-web-secrets/sealforge_protector_key'
```

### Verification

```bash
# Confirm the key file is exactly 32 bytes inside the running web container
docker compose exec sealforge-web wc -c /run/sealforge-web-secrets/sealforge_protector_key
# Expected output: 32 /run/sealforge-web-secrets/sealforge_protector_key
```

This key is mounted into the web container only — the worker does not access
it. **Keep the `web-secrets` volume backed up** (e.g. `docker run --rm -v
sealforge_web-secrets:/src -v "$PWD":/dst alpine cp -a /src /dst/web-secrets`).
If lost, existing TOTP secrets and LDAP bind credentials become unrecoverable.

## DataProtection Key Persistence

ASP.NET DataProtection keys are stored at `/var/lib/sealforge/dataprotection-keys` inside the web container and persisted on the `dataprotection-keys` named volume. The volume is mounted into the web service only. Without it the key ring lives in the container writable layer: it survives `docker restart` but is discarded on every recreate, which signs all sessions out and invalidates outstanding antiforgery tokens.

Key files are owned by the app user with mode `0600`. Include the volume in the same backup set as `app-secrets`; losing it does not expose secrets but forces every session and pending form token to be re-issued.

On an existing installation that predates the volume, the first start after the update creates an empty `dataprotection-keys` volume. Every session is signed out exactly once; later container recreations keep the same key ring.

## Deployment Steps

### Development / CI with a Software Token (build from source)

```bash
# 1. Clone deployment files
git clone <repo> sealforge
cd sealforge

# 2. Prepare environment
cp .env.example .env
nano .env   # configure passwords and settings (INTERNAL_API_SECRET + protector key are auto-generated)

# 3. No secret files to create — the one-shot sealforge-secret-init service
#    provisions INTERNAL_API_SECRET into app-secrets and sealforge_protector_key
#    into web-secrets on first start. (The PIN is never a file: enter it in
#    Admin → Tokens; the worker stores the browser-encrypted envelope.)

# 4. Place PKCS#11 middleware
cp /path/to/your-module.so pkcs11/   # your PKCS#11 module

# 5. Place trust certificates (public CA material; readable by capless CA init).
#    TLS/LDAP/Java anchors go under trust/tls/; artifact-verification anchors go
#    under trust/code-signing/. A CA needed by both sides must be copied to both.
#    Files directly under trust/ are ignored.
mkdir -p trust/tls trust/code-signing
cp /path/to/tls-ca.crt trust/tls/
cp /path/to/code-signing-ca.crt trust/code-signing/
chmod 0755 trust trust/tls trust/code-signing
chmod 0644 trust/tls/*.crt trust/code-signing/*.crt

# 6. TLS: HTTPS is always enabled. Initialize the host-managed store once
#    before the first start. With no --cert/--key it generates one self-signed
#    certificate; otherwise it imports the supplied pair. Then render the
#    generated Nginx directives. See TLS/HTTPS Configuration.
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" init
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" prepare

# 7. Start (builds images locally)
docker compose up -d --build

# 8. Verify the served certificate and application health through the helper.
#    The self-signed default is not trusted by clients; the helper verifies the
#    expected leaf over loopback instead of skipping TLS verification.
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" probe --health
```

> Local SoftHSM development uses the same stack with no override file:
> `docker compose up -d --build`, then enter the SoftHSM token PIN once in
> Admin → Tokens. See [Local Development & Debugging](../developer/development.md)
> for the SoftHSM token setup steps.

### Production with a Physical USB Token (immutable release images)

The tag-triggered release workflow builds and publishes the Docker Hub images
using credentials kept in the protected `release` environment. It records each
image index digest in the signed `release-metadata.json` attached to the
GitHub Release; use that metadata as the source of the tag and digests.

```bash
# 1. Clone deployment files
git clone <repo> sealforge
cd sealforge

# 2. Prepare environment, secrets, middleware, and trust (same as above)
#    Attach the physical token using the host procedure below.

# 3. Authenticate to Docker Hub on the operator host only when needed to avoid
#    anonymous pull rate limits. Public image pulls do not require credentials;
#    never store a registry credential in a command argument.
docker login docker.io

# 4. Load the tag and digests from the release's signed release-metadata.json.
export SEALFORGE_IMAGE_VERSION='<current-release-tag>'
export SEALFORGE_WEB_IMAGE_DIGEST='<web index digest>'
export SEALFORGE_WORKER_IMAGE_DIGEST='<worker index digest>'

# 5. Fail-closed digest and platform preflight.
bash deploy/scripts/verify-production-images.sh

# 6. Initialize the host TLS store once, then prepare the generated Nginx
#    configuration. Repeat `prepare` before every later start or restore.
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" init
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" prepare

# 7. Start using immutable image references and USB-token passthrough.
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
  -f docker-compose.usb.yml up -d

# 8. Verify
docker compose -f docker-compose.yml -f docker-compose.prod.yml \
  -f docker-compose.usb.yml ps
tests/ci/smoke-test-usb-token.sh --prod
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" probe --health
```

Production SealForge image references are always of this form:

```text
docker.io/sealforge/web:<version>@sha256:<web-index-digest>
docker.io/sealforge/worker-jsign:<version>@sha256:<worker-index-digest>
```

The Nginx service keeps the official tag + index digest from the base Compose
file; production does not override it and the release register has no Nginx
digest input. `SEALFORGE_IMAGE_VERSION` is mandatory in production mode; both
SealForge digest variables remain mandatory. A tag without its register digest
is rejected by Compose interpolation. The preflight fails closed when the host
platform is absent from the selected manifest, and it also verifies the official
Nginx pin from the base Compose model.

Prerelease versions (`vMAJOR.MINOR.PATCH-<prerelease>`) never receive the
`latest` tag. A stable release may publish `latest`, but the production
override never uses it: production runs only the immutable tag + digest
reference above.

The default installer path uses the signed release metadata and digest-pinned
Docker Hub images. Local source builds are the explicit advanced mode
(`--source local`). The production override is a separate, explicit path for
manual Compose deployments.

Current immutable SealForge image components:

| Image | Immutable reference format |
|-------|----------------------------|
| `sealforge-web` | `docker.io/sealforge/web:<version>@sha256:<web-index-digest>` |
| `sealforge-worker-jsign` | `docker.io/sealforge/worker-jsign:<version>@sha256:<worker-index-digest>` |

The reverse proxy is the unmodified Docker Official Nginx image pinned as
`docker.io/library/nginx:<patch>-alpine@sha256:<index>` in `docker-compose.yml`.
Change that pin only from a trusted upstream source through a new verified
release bundle or installer; never replace it with an ad-hoc tag.

Registry access is public for the `sealforge` Docker Hub repositories.
Authenticate with `docker login docker.io` only to avoid anonymous pull rate
limits; the preflight never relies on an authenticated session. It still fails
closed if digest lookup or the host platform is missing from the manifest.

## Sensitive Mount Boundaries

Security-sensitive resources are deliberately split across the one-shot CA
importer, the long-lived non-root worker, and the dedicated pcscd sidecar:

| Resource | Service | Container path | Mode |
|----------|---------|----------------|------|
| `app-secrets` (provisioned by `sealforge-secret-init`) | web + worker | `/run/sealforge-secrets` | `ro` (init `rw`) |
| `web-secrets` (provisioned by `sealforge-secret-init`) | web only | `/run/sealforge-web-secrets` | `ro` (init `rw`) |
| `./tls/active` (host-managed certificate pair) | `nginx` only | `/etc/nginx/sealforge-tls` | `ro` |
| `./deploy/nginx/conf.d` (checked-in proxy config) | `nginx` only | `/etc/nginx/conf.d` | `ro` |
| `dataprotection-keys` (cookie/antiforgery key ring) | web only | `/var/lib/sealforge/dataprotection-keys` | `rw` |
| `pin-store` (encrypted PIN envelope) | `sealforge-worker-jsign` only | `/var/lib/sealforge/pin` | `rw` |
| `pin-state` (PIN zeroization marker) | `sealforge-worker-jsign` only | `/var/lib/sealforge/pin-state` | `rw` |
| `processing` (worker-private signing copy) | `sealforge-worker-jsign` only | `/var/lib/sealforge/processing` | `rw` |
| `${PKCS11_DIR:-./pkcs11}` | `sealforge-worker-jsign` only | `/usr/lib/pkcs11` | `ro` |
| `${TRUST_DIR:-./trust}/tls` | `sealforge-worker-ca-init` only | `/etc/ssl/certs/sealforge/tls` | `ro` |
| `${TRUST_DIR:-./trust}/code-signing` | `sealforge-worker-ca-init` only | `/etc/ssl/certs/sealforge/code-signing` | `ro` |
| `ca-store` | CA init / worker | `/etc/ssl/certs` | init `rw`; worker `ro` |
| `code-signing-store` | CA init / worker | `/var/lib/sealforge/code-signing` | init `rw`; worker `ro` |
| `code-signing-store` | worker | `/etc/pki/ca-trust/extracted/pem` | `ro` (NuGet) |
| `jsign-cache` | worker | `/var/cache/jsign` | `rw` |
| `/dev/bus/usb` | `sealforge-pcscd` only | `/dev/bus/usb` | device `rwm` |
| `pcscd-socket` | pcscd / worker | `/run/pcscd` | pcscd `rw`; worker `ro` |

The root-only `sealforge-worker-ca-init` service has no network, drops every
Linux capability, runs `/usr/local/bin/sealforge-import-trust.sh` as its actual
entrypoint, rebuilds both generated stores, and exits. Accepted certificates are
stored with mode `0644`. The worker mounts both stores read-only and starts
directly as UID/GID `1654:1654`; it does not import trust and never runs as
root. The image already carries the .NET SDK code-signing and timestamp roots;
`trust/code-signing/` is only for additional operator anchors. The TLS store and
the code-signing store are never merged, so a code-signing root cannot become a
TLS/LDAP trust anchor.

Docker does not expose a portable per-container `noexec` flag for named-volume
mounts (`ro,noexec` is rejected by Docker). SealForge therefore combines a
read-only worker mount, root-owned `0644` certificate files, a read-only root
filesystem, `cap_drop: ALL`, and `no-new-privileges:true`. On Linux hosts whose
policy requires the kernel `MS_NOEXEC` flag, back `ca-store` with an
operator-managed filesystem mounted `noexec,nodev,nosuid`; this mount is
host-specific and must be configured by the operator on each host.

See [Trust Store Guide](trust-store.md) for import, renewal, and
verification procedures.

## Physical USB Token Passthrough

### Architecture and security boundary

The user's PKCS#11 module remains mounted only in the signing worker. For
compatible CCID USB security tokens, the module uses the PC/SC client interface;
`libccid` and `pcscd` own the actual USB reader. SealForge supports any physical
token and module pair that exposes the required PKCS#11 interface, and uses this
path:

```text
USB security token
        │  /dev/bus/usb (character-device major 189 only)
        ▼
sealforge-pcscd (root UID, ALL capabilities dropped, read-only rootfs,
                  no network, no PIN, no vendor PKCS#11 module)
        │  /run/pcscd/pcscd.comm on pcscd-socket
        ▼
sealforge-worker-jsign (UID 1654, socket volume ro, cap_drop ALL,
                         read-only rootfs, no USB device mapping)
```

`docker-compose.usb.yml` maps the complete `/dev/bus/usb` directory into the
sidecar and adds `c 189:* rwm` to its device cgroup. The directory mapping keeps
new bus/device nodes visible after unplug/replug, while the wildcard minor rule
allows those newly allocated USB minors. Device cgroups are an allowlist, not a
Unix-mode bypass: a typical root-owned USB node cannot be opened read/write by
UID 1654. The dedicated sidecar therefore runs as UID 0 so normal owner bits
apply, but drops **all** capabilities; the signing worker stays non-root and has
no device mapping.

This grants the sidecar access to all USB devices visible to the Docker host,
not just the token; the compensating controls are its dedicated process, no
network namespace, no secrets, no artifacts, zero capabilities, and read-only
root filesystem.

`privileged: true` is not used by any service and is not a supported fallback.
The signing worker must never receive `/dev/bus/usb` directly.

> **Physical acceptance gate:** repository CI validates the merged Compose model,
> pcscd socket boundary, and non-root client without a token. It does not prove
> compatibility with the operator's physical token or PKCS#11 module. Before
> production, the operator must run the PIN-less smoke test below once on a
> Linux Docker Engine host with the production token attached.

### Linux host procedure

1. Confirm the engine and Compose versions:

   ```bash
   docker version
   docker compose version   # must be 2.24.4 or newer
   ```

2. Attach the token and confirm Linux created USB character-device nodes:

   ```bash
   lsusb
   test -d /dev/bus/usb
   find /dev/bus/usb -type c -print
   ```

3. Place the PKCS#11 module that matches the worker architecture at
   `./pkcs11/your-module.so` (it is not bundled with SealForge). Admin →
   Settings → PKCS#11 Modules lists the mounted `.so` candidates; select the module
   to add `/usr/lib/pkcs11/your-module.so` to `pkcs11.modules`. Manual paths are
   accepted only under `/usr/lib/pkcs11`; there is no environment override.

4. If the host's own `pcscd` has already claimed the reader, stop it for the
   duration of the container deployment (do not disable it on shared hosts).
   The TUI **USB token / hotplug** menu detects host `pcscd.service` and
   `pcscd.socket`, offers **Stop host pcscd** only after explicit confirmation,
   and records each unit's original active/enabled state for **Restore host
   pcscd**. The TUI stop also disables enable-able units so activation cannot
   restart them; use it only when you can restore the host service. For manual
   Compose, stop it directly:

   ```bash
   sudo systemctl stop pcscd.socket pcscd.service
   ```

5. Start the USB stack and run the PIN-less physical-token smoke test:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.usb.yml up -d --build
   tests/ci/smoke-test-usb-token.sh
   ```

6. When SealForge no longer owns the reader, restore the host service if it was
   stopped. The TUI offers **Restore host pcscd**; it starts a unit only if it
   was active before and re-enables it only if it was enabled before. For manual
   Compose, restore it directly:

   ```bash
   sudo systemctl start pcscd.socket pcscd.service
   ```

### Production images

Keep the USB override last so its explicit profile reset activates pcscd, while
the production override supplies the pre-built worker image to the worker, CA
init, and pcscd services (compose command above). Verify the running stack with
`tests/ci/smoke-test-usb-token.sh --prod`. `tests/ci/verify-compose-usb.py` runs
without a token and validates the merged security contract, including that
production services contain no local `build` definitions.

### Hot-plug behavior

The directory-level device mapping and major-189 cgroup rule survive changing
USB minor numbers. Replug the token at the host layer first.

**Bounded direct pcscd restart (primary):** USB reader replug is recovered by
restarting only the running `sealforge-pcscd` container. The host udev/systemd
helper selects exactly one running target by its pinned Compose project/service
labels and executes a direct, bounded Docker restart:

```text
timeout 5s docker --host unix:///run/docker.sock restart <pcscd-container-id>
```

This is intentionally a direct container action, not a Compose operation. It
starts pcscd again so it re-enumerates every USB bus at startup, while Docker
does not propagate `depends_on` restart behavior to the signing worker. The
worker container, its process-local key, and the PIN lease therefore remain
untouched when the worker is idle. After the restart, the helper runs the
active `--pcsc-reachability-child` probe at most twice and emits
`SEALFORGE_HOTPLUG_RESULT=verified|failed|timeout`.

The helper stays below the systemd `TimeoutStartSec=15` budget: 2 seconds for
target discovery + 5 seconds for the restart + 2 attempts at 2 seconds for
verification + 0.5 seconds of timeout grace is approximately 11.5 seconds.

**Manual recovery (without udev/systemd):** restart the pcscd container
directly, never through a dependency-propagating Compose restart:

```bash
timeout 5s docker restart sealforge-pcscd-1
```

A direct restart is the supported USB recovery mechanism because pcsc-lite's
signal-based reader path only covers serial readers; it does not rescan USB
buses in this container deployment. The pcsc-lite `2.5.5` source build remains
pinned for the worker runtime, but it does not change that signal behavior.

> **Do NOT use `docker compose restart sealforge-pcscd`.** The worker declares
> `depends_on.sealforge-pcscd.restart: true`, so a plain Compose restart
> propagates to the signing worker. In default ephemeral PIN mode, a worker
> restart discards the process-local RSA key and requires PIN re-entry. The
> helper's direct restart, or `docker compose restart --no-deps sealforge-pcscd`,
> keeps the worker untouched.

### udev/systemd hotplug installation

SealForge ships a root-owned udev rule, systemd oneshot service, and a
standalone helper script. Together they detect CCID USB-device add events and
run a bounded direct restart of exactly one running pcscd sidecar. This
eliminates the need for manual intervention after physical token reattachment
without restarting the signing worker.

**Installed files:**

| Artifact | Target path | Owner / Mode |
|----------|-------------|-------------|
| Hotplug helper | `/usr/local/libexec/sealforge/pcscd-hotplug-rescan` | `root:root 0750` |
| udev rule | `/etc/udev/rules.d/99-sealforge-token.rules` | `root:root 0644` |
| systemd unit | `/etc/systemd/system/sealforge-pcscd-hotplug.service` | `root:root 0644` |
| Project file | `/etc/sealforge/pcscd-project` | `root:root 0644` |

**Installation:**

```bash
sudo deploy/scripts/sealforge-hotplug-install.sh install
```

The installer:

- requires root privileges
- rejects symlinked target paths
- rejects a parent chain that is world-writable or not root-owned
- installs each artifact with the fixed ownership and mode shown above
- runs `udevadm control --reload-rules` and `systemctl daemon-reload`
- prints the installed paths and the initial service status

**Verification:**

```bash
systemctl status sealforge-pcscd-hotplug.service
journalctl -u sealforge-pcscd-hotplug.service --no-pager -n 20
tests/ci/verify-hotplug-contracts.sh
```

**Uninstall / rollback:**

```bash
sudo deploy/scripts/sealforge-hotplug-install.sh uninstall
```

This removes all four artifacts and reloads udev and systemd.

**Minimum pcsc-lite version:** SealForge keeps pcsc-lite 2.5.5 or newer pinned
in the worker image. The source build provides the supported PC/SC runtime for
the sidecar; the direct restart re-enumerates USB readers when pcscd starts,
independently of signal-based reader handling. The Dockerfile pins both the
release tag and a SHA256 hash. Verify the runtime version:

```bash
tests/ci/verify-pcscd-version.sh
```

**USB override requirement:** physical USB deployments REQUIRE the
`docker-compose.usb.yml` override. The pcscd sidecar is profile-gated
(`profiles: [usb]` in the base compose) — it is not started without
the USB override. Always include `-f docker-compose.usb.yml` on every
Compose command for physical-token deployments.

### USB troubleshooting

- **`/dev/bus/usb` does not exist:** verify the host detects the device
  (`lsusb`) before starting Compose.
- **pcscd sidecar is unhealthy:** inspect
  `docker compose -f docker-compose.yml -f docker-compose.usb.yml logs --tail 100 sealforge-pcscd`.
  The health check requires `/run/pcscd/pcscd.comm`.
- **`LIBUSB_ERROR_BUSY`, `Resource busy`, or reader claim failure:** stop the
  host `pcscd`/smart-card service or detach the device from the other consumer.
  One USB interface cannot be claimed by two resource managers. The TUI USB
  menu detects host `pcscd` and offers **Stop host pcscd** / **Restore host
  pcscd** with explicit confirmation.
- **Socket exists but no reader is listed:** confirm `libccid` exists with
  `docker compose -f docker-compose.yml -f docker-compose.usb.yml exec sealforge-pcscd dpkg-query -W libccid`,
  then replug the token and restart the sidecar. Admin health and token
  diagnostics show `Reachable (no readers)` when the daemon is reachable but no
  reader is visible; the host `pcscd` may hold the reader. Use the TUI USB menu
  to stop/restore it.
- **A different token is attached:** only the active token is used. Remove the
  extra token and rescan; SealForge does not report another attached
  token as the active one.
- **Reader is visible but PKCS#11 slot enumeration fails:** verify the module's
  in-container path (Admin → Settings → `pkcs11.modules`) and its architecture;
  inspect dependencies with `ldd ./pkcs11/your-module.so` from a compatible
  Linux environment. Do not copy a Windows DLL into the Linux container.
- **Compose reports an unknown `!reset` tag:** upgrade Docker Compose to 2.24.4
  or newer. Do not replace the tag with `privileged: true`.
- **Smoke test reports "no present token":** replug the token and rerun the
  test. The script deliberately does not use the PIN and never logs in.

### Upstream References

- [Docker Compose: `devices` and `device_cgroup_rules`](https://docs.docker.com/reference/compose-file/services/#devices)
- [Docker Engine: runtime privilege and Linux devices](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)
- [pcsc-lite `pcscd(8)`](https://manpages.debian.org/bookworm/pcscd/pcscd.8.en.html)

## TLS/HTTPS Configuration

HTTPS is mandatory and the stock Nginx image terminates it. The certificate
pair is not stored in a container volume: it lives in a host-managed directory
and is bind-mounted read-only.

| Store entry | Purpose |
|-------------|---------|
| `<deploy>/tls/active/fullchain.pem` | Active certificate chain (leaf first) |
| `<deploy>/tls/active/key.pem` | Matching private key (mode `600`) |
| `<deploy>/tls/active/instance.conf` | Generated `server_name` and `client_max_body_size` |
| `<deploy>/tls/active/ca.pem` | Optional explicit issuing CA retained with the pair |
| `<deploy>/tls/pending/` | One pending key and CSR; never served |
| `<deploy>/tls/previous/` | One validated previous pair used for rollback |

`deploy/scripts/sealforge-tls.py` on the host is the only writer. It requires
root for `init`, `prepare`, `csr`, `import`, `install-response`, and `rollback`;
`validate`, `status`, and `probe` are read-only. The TUI runs the same helper,
so certificate management does not need a Docker socket or a second image.
The helper takes an exclusive lock on `tls/.lock`; the system backup takes a
shared lock across its TLS capture.

### Explicit first initialization

Run `init` exactly once before the first `docker compose up`. Nginx cannot
start without `tls/active` because both Compose binds set
`create_host_path: false`; there is no implicit generation in the container.

```bash
# Generate one self-signed certificate for the SEALFORGE_PUBLIC_URL host.
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" init

# Or install an existing chain, private key, and optional explicit CA.
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" init \
  --cert /abs/path/fullchain.pem --key /abs/path/key.pem \
  --ca /abs/path/issuing-ca.pem

# Render the two generated Nginx directives from the current settings.
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" prepare
```

Run `prepare` before every later start, restore, or change to
`SEALFORGE_PUBLIC_URL` / `SEALFORGE_MAX_UPLOAD_SIZE`; it validates the active
pair and rewrites `instance.conf`. It never generates or replaces a
certificate. An initialized store with a missing, damaged, or expired pair
fails closed; SealForge never silently regenerates over it.

### Certificate validation

The helper refuses a candidate unless all checks pass:

1. **Files** — certificate and key are readable regular files; the store has
   no links or unexpected entries.
2. **Key match** — the certificate is X.509 and the key (RSA, EC, or Ed25519)
   shares its public key, compared by SHA-256 digest.
3. **Validity** — `notBefore` is in the past and `notAfter` is in the future.
4. **Typed SAN** — `subjectAltName` contains the public URL host as a DNS name
   (full-label wildcard allowed) or an IP address SAN for an IP host.
5. **Usage** — when `extendedKeyUsage` is present, it allows TLS server
   authentication.
6. **Chain and trust** — the served chain is certificate-only and ordered leaf
   first. A public CA is verified against the system anchors. With `--ca`, an
   explicitly supplied private root is verified independently of the served
   chain and retained with the pair; a root taken only from `fullchain.pem`
   is never used as the trust anchor.
7. **Self-signature** — a self-signed certificate must carry a valid actual
   self-signature. It is not trusted by clients by default.

Client trust is not part of this validation.

### Manual helper CLI

All commands read settings from the deployment `.env` unless an option
overrides them. Use `--dir` with the deployment root.

**Trust and ownership:** the deployment directory, all its ancestors, and
every Compose file in it must be owned by root and not group- or other-writable.
The deployment `.env` must be private (`0600`). The helper walks every parent up to
the filesystem root and rejects the first entry that is not a root-owned
directory or that allows group/other write.

**Project and overlay matching:** manual `import`, `install-response`, and
`rollback` must target the same Compose project that is running. Pass
`--project-name` to match the active project, and `--source hub` when the
production overlay is in use (the overlay that pins Docker Hub image digests).
Use `--usb` when the USB overlay is active. Persist any required Hub pins in
the deployment `.env` (`SEALFORGE_IMAGE_VERSION`,
`SEALFORGE_WEB_IMAGE_DIGEST`, `SEALFORGE_WORKER_IMAGE_DIGEST`), not just the
invoking shell, so the helper can read them while scrubbing ambient Compose
overrides.

```bash
# Validate settings, or a candidate pair without changing the store.
python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" validate
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" validate \
  --cert /abs/path/fullchain.pem --key /abs/path/key.pem [--ca /abs/path/ca.pem]

# Replace the active pair with a validated pair (import) or a signed response.
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" import \
  --cert /abs/path/fullchain.pem --key /abs/path/key.pem [--ca /abs/path/ca.pem]
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" csr > request.csr
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" install-response \
  --cert /abs/path/response.pem [--ca /abs/path/issuing-ca.pem]

# Restore the previous validated pair, or inspect saved status.
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" rollback
python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" status

# Verify the live proxy's leaf over loopback and, optionally, application health.
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" probe
sudo python3 -I deploy/scripts/sealforge-tls.py --dir "$PWD" probe --health
```

`csr` creates one pending private key and prints only the CSR. A later `csr`
replaces the pending request. `install-response` uses the pending key and
requires the response to match it. `import`, `install-response`, and `rollback`
stage the whole candidate, stop only Nginx, switch `tls/active`, recreate only
the Nginx service, and verify the served leaf by public DNS SNI (or IP
verification) and SHA-256 fingerprint. Failure restores and verifies the
previous pair. Recovery output is still a failure for the rejected candidate.
The interruption is Nginx-only and short; Web and Worker are never restarted.

### Managing the certificate (TUI)

The **TLS certificate** menu provides status, PEM import with an optional CA,
CSR generation, signed-response installation with an optional CA, rollback, and
a verified probe. It runs the same host helper and does not restart Web or the
Worker on rotation. A self-signed certificate still requires the operator to
distribute trust separately.

### Client trust

SealForge validates that the certificate is internally consistent, but it
cannot verify that clients trust the issuing CA. For a private/AD CS CA,
install the issuing root on every client machine (browsers, CI/CD runners, API
consumers). This is the operator's responsibility.

### TLS private key boundary

Only the Nginx service reads the TLS key:

| Container | TLS cert/key access |
|-----------|-------------------|
| `nginx` | Reads the host-managed `tls/active` directory read-only. The host helper is the only writer. Terminates TLS. |
| `sealforge-web` | **Never** mounts TLS cert or key files and receives no TLS metadata. |
| `sealforge-worker-jsign` | **Never** mounts TLS cert or key files. No TLS key access. |

The web tier therefore has no TLS fingerprint cache, metadata headers, or TLS
rotation blocker. Compromising Web or Worker does not expose the proxy key.

### Backup

The host `tls/` store is part of the encrypted system backup. The backup
whitelists the active pair and optional CA, the previous pair, and an optional
pending CSR with its key; it does not archive staging or lock files, and it
never copies a partial pair. Restore recreates the TLS directories at `0700`
and key files at `0600`, then runs `prepare` before the restored stack starts.
Keep the backup passphrase separately; it cannot be reset.

## Host HTTPS Port

The Nginx container listens on a **fixed internal port `443`**. The host-facing
port is configurable via `SEALFORGE_HTTPS_PORT` in `.env`:

| Item | Value |
|------|-------|
| Env var | `SEALFORGE_HTTPS_PORT` |
| Default | `443` |
| Valid range | `1`–`65535` (TUI validation range, not a general Compose constraint) |
| Compose mapping | `${SEALFORGE_HTTPS_PORT:-443}:443` |

**TUI behavior:** the TUI exposes `SEALFORGE_HTTPS_PORT` under **Advanced
settings** during first install, and under **Update environment settings** on
reconfigure. The TUI validates the port range (`1`–`65535`) but does not
preflight the port — Docker Compose reports bind conflicts when the host port is
already in use. The TUI writes the value to `.env` and applies it through Compose.

**Changing HTTPS port:** updating `SEALFORGE_HTTPS_PORT` and redeploying
recreates the Nginx container, which interrupts active connections. Plan
maintenance windows accordingly.

The Nginx container listen port is always `443` and cannot be changed. Only the
host-published port varies.

**Client configuration:**

- **Direct clients** must connect to the custom host port (e.g.
  `https://sealforge.example.com:8443`). `SEALFORGE_PUBLIC_URL` includes the
  custom port only for direct custom-port access.
- **Behind a proxy:** keep the external public URL unchanged and update the
  proxy target port to the custom `SEALFORGE_HTTPS_PORT` instead of changing
  `SEALFORGE_PUBLIC_URL`.

**Certificate impact:** the local self-signed certificate SAN uses the hostname
from `SEALFORGE_PUBLIC_URL` (without port). Changing only
`SEALFORGE_HTTPS_PORT` does not require a new certificate. If you also change
the hostname in `SEALFORGE_PUBLIC_URL`, you must provision a new certificate
whose SAN matches the new hostname.

## Important Notes

- The web container **must not** mount plaintext PIN material or the encrypted PIN store, PKCS#11 module, or Jsign.
- The worker publishes **no public port**.
- The reverse proxy is the only public-facing service.
- Upload size is configured via `SEALFORGE_MAX_UPLOAD_SIZE` as a bare MiB integer (default `1024`, upper bound `4096`). Compose passes the value to the Web service with an `m` suffix. The host TLS helper adds a 5 MiB margin for multipart headers and writes `client_max_body_size` into `tls/active/instance.conf`. Invalid values, suffixes, or values above the upper bound cause the web container to exit on startup.
- No vendor PKCS#11 middleware is packaged — the deployment mounts it itself.
- Jsign is packaged in the worker image with version pinning.
- Production Docker Hub images are published by the tag-triggered release workflow after the full test suite passes, with credentials kept in the protected `release` environment. See [release integrity](../developer/security-model.md#release-integrity) for the publication boundary.
- Production consumers must supply the Web and Worker image index digests from the signed release metadata and run `deploy/scripts/verify-production-images.sh`; the public images can be pulled anonymously, but mutable tag-only references are not supported. The official Nginx pin comes from the base Compose file.
