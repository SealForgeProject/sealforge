# Local development and debugging

SealForge consists of four components that work together:

| Component | Role | How to debug |
|---|---|---|
| **PostgreSQL 18** | Database | Docker container (always) |
| **nginx** | nginx TLS termination | Docker container |
| **sealforge-web** | Blazor Server UI + REST API | VS F5 / `dotnet run` |
| **sealforge-worker-jsign** | Background signing worker | Docker container (or `dotnet run`) |

The worker needs a PKCS#11 token — a hardware HSM in production, SoftHSM in
development. Container mounts are deployment settings.
Token/module/slot and certificate permissions are managed only from the UI +
PostgreSQL; there is no ENV override.

---

## Table of contents

- [Architecture (debug view)](#architecture-debug-view)
- [Prerequisites](#prerequisites)
  - [Linux](#linux-ubuntu-2404--debian)
- [Quick start](#quick-start)
  - [Set up the SoftHSM token](#1-set-up-the-softhsm-token)
  - [.env configuration](#2-env-configuration)
  - [Start the Docker services](#3-start-the-docker-services)
  - [Debug the web application](#4-debug-the-web-application)
- [Environment variables reference](#environment-variables-reference)
- [SoftHSM setup details](#softhsm-setup-details)
- [Running the tests](#running-the-tests)
- [CI](#ci)
- [Troubleshooting](#troubleshooting)

---

## Architecture (debug view)

```
┌──────────────────────────────────────────────────┐
│  Your machine (VS Code / dotnet run)             │
│  ┌──────────────────────┐                        │
│  │  sealforge-web       │──► PostgreSQL (Docker) │
│  │  http://localhost:5290  │   localhost:5432     │
│  └──────────────────────┘                        │
│                                                  │
│  Docker containers:                              │
│  ┌──────────────────────┐                        │
│  │  worker-jsign        │──► PostgreSQL          │
│  │  + PKCS#11 token     │──► artifacts/ volume   │
│  └──────────────────────┘                        │
│  ┌──────────────────────┐                        │
│  │  nginx              │──► web:8080            │
│  │  https://localhost    │                        │
│  └──────────────────────┘                        │
└──────────────────────────────────────────────────┘
```

The web and worker share the same PostgreSQL database. The web app queues
signing jobs; the worker picks them up, signs with the PKCS#11 token, and
stores the result. Both read/write the same `signing_jobs` table — there is no HTTP
communication between them.

---

## Prerequisites

### Linux (Ubuntu 24.04 / Debian)

```bash
# Docker Engine + Docker Compose
sudo apt-get install docker.io docker-compose-v2

# .NET 10 SDK
# https://dotnet.microsoft.com/download/dotnet/10.0
# Or with the Microsoft APT feed:
#   https://learn.microsoft.com/dotnet/core/install/linux-ubuntu

# SoftHSM (for local signing without a hardware token)
sudo apt-get install softhsm2 opensc openssl

# Verify
dotnet --version        # 10.0.x
softhsm2-util --version
docker compose version
```

---

## Quick start

### 1. Set up the SoftHSM token

```bash
# Linux — runs the full E2E smoke test script
bash tests/ci/smoke-test-softhsm.sh
```

This script creates a token in a temporary directory, generates an RSA 2048
key pair, imports a self-signed code-signing certificate, signs a test EXE
with Jsign, and verifies the signature with osslsigncode. If it passes,
SoftHSM is working.

For a persistent token that survives across sessions, use the test fixture
directly:

```bash
# Source the setup script output — it prints the environment variables
eval "$(bash tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh /tmp/sealforge-softhsm-tokens)"
echo "SOFTHSM2_CONF=$SOFTHSM2_CONF"
echo "TOKEN_LABEL=$TOKEN_LABEL"
echo "TOKEN_PIN=$TOKEN_PIN"
```

> **PIN:** The PIN is never written to a plaintext file. Enter the SoftHSM
> token PIN once on the Admin → Tokens page; the browser encrypts the PIN
> with the worker's RSA public key, and the worker stores only the encrypted
> envelope.

### 2. `.env` configuration

Copy the `.env.example` file:

```bash
cp .env.example .env
```

`.env` carries only host-specific paths. **`INTERNAL_API_SECRET` is generated
automatically** — the one-shot `sealforge-secret-init` service writes it to
the shared `app-secrets` volume and the SecretProtector key to the Web-only
`web-secrets` volume on first startup; no `.env` entry is needed. Token module/slot/certificate selections and the
token-owned timestamp URL and PIN lifetime live in PostgreSQL token records;
module discovery (`pkcs11.modules`) is runtime configuration. All are managed
from the Admin UI; the UI and PostgreSQL are the only sources for these settings.

```env
# ── PostgreSQL (optional — local dev defaults are sufficient) ──
# POSTGRES_USER=postgres
# POSTGRES_PASSWORD=postgres

# ── Worker mounts ───────────────────────────────────────────
PKCS11_DIR=/usr/lib/softhsm     # SoftHSM host directory → /usr/lib/pkcs11 in the container (ro)
# PKCS11_DIR=./pkcs11           # vendor module directory
TRUST_DIR=./trust
SOFTHSM2_CONF=/tmp/sealforge-softhsm-tokens/softhsm2.conf
```

The meaning of the keys:

- `INTERNAL_API_SECRET` — **generated automatically** by
  `sealforge-secret-init` on first startup. To pin a known value
  (rotation/automation), see the
  [deployment guide](../operator/deployment-docker-compose.md#secretprotector-key).
- `PKCS11_DIR` — host module directory; mounted **read-only** into the worker
  container at `/usr/lib/pkcs11`.
- `SOFTHSM2_CONF` — SoftHSM configuration file. Applies to host-side tools,
  smoke scripts, and test fixtures; Compose does not forward it to the worker
  container. If you use SoftHSM with the container worker, you must
  additionally provide access to the token directory/configuration from
  inside the container (only the `PKCS11_DIR` directory is mounted at
  `/usr/lib/pkcs11`).
- `TRUST_DIR` — local certificate trust root (`./trust`, may be empty for
  SoftHSM). TLS/LDAP/Java anchors go in `trust/tls/`; artifact-verification
  anchors go in `trust/code-signing/`. The importer ignores files directly
  under `trust/`.
> **Local dev startup:** no override file is needed — `docker compose up -d`.
> Enter the SoftHSM token PIN once on Admin → Tokens; the worker never reads
> a plaintext PIN file.

#### Fixed `pkcs11/` convention

Keep vendor PKCS#11 modules in the `./pkcs11/` directory inside the repo.
The Compose worker mount is fixed: host `./pkcs11/` becomes
`/usr/lib/pkcs11/` in the container. Add this line to `.env`:

```env
PKCS11_DIR=./pkcs11
```

Then copy the `.so` files into this directory. Admin → Settings → PKCS#11
Modules lists every `.so` found under `/usr/lib/pkcs11`; select the module to add its
in-container path to **pkcs11.modules**. Manual absolute paths are still
accepted (one per line):

```bash
mkdir -p ./pkcs11
cp /path/to/vendor-module.so ./pkcs11/

# Admin → Settings → PKCS#11 Modules (pkcs11.modules):
#   /usr/lib/pkcs11/vendor-module.so
#   /usr/lib/pkcs11/another-module.so
```

Module discovery only lists files; it never loads a library. The scanner
loads the bundled OpenSC module when `pkcs11.include_opensc` is enabled
(default `true`) together with the modules in the `pkcs11.modules` list.
Unchecking every module in Admin → Settings → PKCS#11 Modules loads no PKCS#11 module.
The scanner deduplicates tokens by source module plus exact serial (label is
only the fallback when a serial is unavailable) and keeps the source library
in the Admin → Tokens inventory. Saving either setting applies to the next
scan without restarting the worker.
The selected token's module/serial/manufacturer identity is stored in
`registered_tokens`; the slot is only the last-seen runtime location and is
refreshed by status scans. All readable certificates are in the
`token_certificates` inventory (no default certificate is selected). The
single source is the DB/UI.

Before starting Docker, verify that each library matches the Docker Engine
architecture and that its native dependencies resolve:

```bash
file ./pkcs11/*.so
ldd ./pkcs11/vendor-module.so
```

Use an x86_64 `.so` for x86_64 Docker and an aarch64/arm64 `.so` for ARM64
Docker. A Windows `.dll` cannot be used in the Linux worker image. `file`
shows architecture mismatches, and `ldd` shows missing vendor runtime
libraries before you try a worker scan.

### 3. Start the Docker services

```bash
# Start PostgreSQL + web + worker (all four together)
docker compose up -d

# Or only PostgreSQL + worker (debug the web app separately)
docker compose up -d postgres sealforge-worker-jsign

# Check that everything is healthy
docker compose ps
docker compose logs sealforge-worker-jsign | tail -20
```

The worker runs by default in the base stack (only the physical-USB `pcscd`
sidecar is gated behind a profile). If you are not using the USB override, no
`--profile` flag is needed — the worker starts together with web and postgres.

Verify that the worker finds the token:

```bash
docker compose logs sealforge-worker-jsign | grep -i "pkcs11\|token\|thumbprint"
```

You should see lines indicating the PKCS#11 module loaded successfully. If
you see module load failures, check first: whether the module file is in the
host directory and mounted read-only at `/usr/lib/pkcs11` via
`${PKCS11_DIR}`; whether the in-container absolute `.so` path is listed in
the `pkcs11.modules` record under Admin → Settings → PKCS#11 Modules; or whether the
vendor library has missing dependencies (`ldd`). OpenSC ships with the image,
so it needs no extra configuration.

### 4. Debug the web application

#### Linux

```bash
# Set the connection string so the locally running web app
# can reach PostgreSQL in Docker:
export ConnectionStrings__SealForgeDb="Host=localhost;Database=sealforge;Username=postgres;Password=postgres"

cd src/SealForge.Web
dotnet run
# → http://localhost:5290
# → https://localhost:7291
```

The `ConnectionStrings__SealForgeDb` env variable overrides `appsettings.json`.
The default in `Program.cs` is `Host=localhost;...`; for the web app running
from the host to reach PostgreSQL in Docker, port 5432 must be published to
the host. The base Compose file publishes only the nginx host port
(`SEALFORGE_HTTPS_PORT`, default `443`) — it does not publish the
PostgreSQL port. For the host `dotnet run` scenario, open 5432
with a small local override:

```bash
# docker-compose.dev-local.yml (keep it in gitignore)
# services:
#   postgres:
#     ports:
#       - "5432:5432"
docker compose -f docker-compose.yml -f docker-compose.dev-local.yml up -d postgres
```

**Debugging with VS Code:**

1. Open the project root in VS Code
2. Install the C# Dev Kit extension
3. Open `src/SealForge.Web/Program.cs`
4. Press **F5** (or Run → Start Debugging)
5. Select the "C#" environment when prompted
6. Select `SealForge.Web` as the launch project

If there is no `launch.json`, create `.vscode/launch.json`:

```json
{
    "version": "0.2.0",
    "configurations": [
        {
            "name": "SealForge.Web",
            "type": "dotnet",
            "request": "launch",
            "projectPath": "${workspaceFolder}/src/SealForge.Web/SealForge.Web.csproj",
            "env": {
                "ConnectionStrings__SealForgeDb": "Host=localhost;Database=sealforge;Username=postgres;Password=postgres",
                "ASPNETCORE_ENVIRONMENT": "Development"
            }
        }
    ]
}
```

**CLI debugging with `dotnet watch`:**

```bash
cd src/SealForge.Web
dotnet watch run
# Hot reload on code changes — no restart needed
```

---

## Environment variables reference

This section lists infrastructure/bootstrap/deployment values. **Runtime
settings managed through the UI (module discovery, token/slot/certificate
selection, timestamp URL, PIN lifetime) have no ENV equivalent**; the single source
is the UI + PostgreSQL. The remaining values use `.env`, and `.env` is in
`gitignore` — your settings stay local.

Unless stated otherwise, the variables below are **optional** — defaults
exist for local dev and minimal deployment.

---

### A. `.env` — Docker Compose shortcut variables

These are the short names you set in `.env`. Docker Compose reads them
directly and injects them into containers as the corresponding long config
keys (§B).

#### Database

| Variable | Required | Compose default | Description |
|---|---|---|---|
| `POSTGRES_USER` | No | `postgres` | PostgreSQL superuser name |
| `POSTGRES_PASSWORD` | No | `postgres` | PostgreSQL superuser password |

#### Internal API (Web ↔ Worker)

| Variable | Required | Compose default | Description |
|---|---|---|---|
| `INTERNAL_API_SECRET` | No (generated automatically) | *(the one-shot `sealforge-secret-init` provisions it)* | Shared secret authenticating Web→worker internal API calls. Generated automatically into the `app-secrets` volume on first startup; read via `AddKeyPerFile`. Pin a known value only for rotation/automation (see the deployment guide) |

#### Worker — PKCS#11 / signing

The token, slot and certificate inventory live in the `registered_tokens` /
`token_certificates` tables; permissions live in the `signing_permissions`
table. UI runtime settings are managed from PostgreSQL. There are no ENV
equivalents or override paths.

| Setting | Default | UI | Behavior |
|---|---|---|---|
| `pkcs11.modules` | Empty | Admin → Settings → PKCS#11 Modules | Absolute Linux `.so` paths to scan, selected from the bundled and vendor module list |
| `pkcs11.include_opensc` | On | Admin → Settings → PKCS#11 Modules | Scan the bundled OpenSC module; turn off together with an empty module list to load no module |
| Timestamp authority | Empty per token (no default) | Admin → Tokens → Details | Mandatory per active token; an empty or unreachable value blocks signing (no bypass) and is reported as a warning in Token health |
| Token/slot/certificate inventory | No records | Admin → Tokens | Full inventory, no default certificate |
| Certificate use permission | No permissions | Admin → Signing Permissions | Certificate permission per principal; the request selects an explicit `assignmentId` |
| PIN lifetime | This worker session (per token) | Admin → Tokens (Add/Edit) | One signing job, this worker session, or across worker restarts; the encrypted envelope/key is never moved into the database |

| Variable | Required | Compose default | Description |
|---|---|---|---|

#### Worker — host mount directories

| Variable | Required | Compose default | Description |
|---|---|---|---|
| `PKCS11_DIR` | No | `./pkcs11` | Host directory containing HSM drivers → mounted at `/usr/lib/pkcs11` |
| `TRUST_DIR` | No | `./trust` | Host trust root. `tls/` is mounted at `/etc/ssl/certs/sealforge/tls`; `code-signing/` at `/etc/ssl/certs/sealforge/code-signing` |

#### Nginx / TLS

| Variable | Required | Compose default | Description |
|---|---|---|---|
| `SEALFORGE_PUBLIC_URL` | No | `https://sealforge.example.com` | Public URL (for SAN validation and generated links) |
| `SEALFORGE_MAX_UPLOAD_SIZE` | No | `1024` | Maximum upload size (MiB). The TLS helper writes `client_max_body_size = this value + 5` into `tls/active/instance.conf`. Upper bound: `4096` |

HTTPS is always enabled. The stock Docker Official Nginx image is pinned by
tag and index digest in the base Compose file. The host-managed
`<deployment>/tls/active` directory is bind-mounted read-only and is the only
certificate input. Run the host helper's explicit `init` once before the first
`up`, and `prepare` before every start or restore. Manage certificates from the
TUI **TLS certificate** menu or the helper (PEM import, CSR, signed response,
rollback, status, probe).

Production image variables, digest pinning, and the release register are
documented in the
[Docker Compose deployment guide](../operator/deployment-docker-compose.md#production-deployment-checklist);
they are not part of local development.

#### SoftHSM (local development)

| Variable | Required | Compose default | Description |
|---|---|---|---|
| `SOFTHSM2_CONF` | No | — | SoftHSM2 configuration file path. Used by host-side tests and smoke scripts; Compose does not forward it to the worker container (it is absent from compose by default) |

---

### B. .NET configuration keys (kebab case or `__` double underscore)

These are the long config keys read by .NET code. Docker Compose injects most
of them automatically from the `A` shortcuts above.

#### Web application (`SealForge.Web`)

| Configuration key | .env / env var | Default | Required | Description |
|---|---|---|---|---|
| `ConnectionStrings:SealForgeDb` / `ConnectionStrings__SealForgeDb` | `ConnectionStrings__SealForgeDb` | `Host=localhost;...` | Yes | PostgreSQL connection string |
| `SEALFORGE_MAX_UPLOAD_SIZE` | `SEALFORGE_MAX_UPLOAD_SIZE` | `1024m` | No | Maximum request body size. Set the shared environment value as a bare MiB integer (default `1024`, upper bound `4096`); Compose passes it to Web with an `m` suffix. Invalid / over-limit value → container exits at startup |
| `SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE` | `SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE` | `on` | No | Emit `SealForge-Job-Idempotency: v1` on `GET /api/v1/signing-permissions`. Set `off`/`false`/`0` while any older Web instance can receive `POST /api/v1/jobs`; enable only after all writers enforce the same idempotency contract. |
| `HealthChecks:ArtifactStoragePath` / `HealthChecks__ArtifactStoragePath` | — | `<cwd>/artifacts` | No | Artifact storage path for health checks |
| `HealthChecks:PgDataPath` / `HealthChecks__PgDataPath` | — | _(none)_ | No | PostgreSQL data directory for the disk health check; skipped when unset |
| `HealthChecks:DiskDegradedUsageThreshold` / `HealthChecks__DiskDegradedUsageThreshold` | — | `0.90` | No | Disk usage ratio that triggers the public `Warning` health status |
| `SecretProtector:KeyFilePath` / `SecretProtector__KeyFilePath` | — | `/run/sealforge-web-secrets/sealforge_protector_key` | No | Path to the exactly 32-byte SecretProtector key file (auto-provisioned by `sealforge-secret-init` into the Web-only `web-secrets` volume) |
| `SecretProtector:FailOnMissingKey` / `SecretProtector__FailOnMissingKey` | — | `true` outside Development/Testing | No | Fail at startup when the key file is missing |
| `SecretProtector:AllowDevelopmentFallback` / `SecretProtector__AllowDevelopmentFallback` | — | `true` only in Development/Testing/IntegrationTest | No | Explicitly allows the deterministic fallback only in approved non-production environments |

#### Worker (`SealForge.Worker.Jsign`)

| Configuration key | .env / env var | Default | Required | Description |
|---|---|---|---|---|
| `ConnectionStrings:SealForgeDb` / `ConnectionStrings__SealForgeDb` | `ConnectionStrings__SealForgeDb` | — (no worker fallback — compose sets it) | **Yes** | PostgreSQL connection string |
| `Worker:InternalApiSecret` / `Worker__InternalApiSecret` | — (automatic) | *(generated by the one-shot `sealforge-secret-init`)* | No | Shared secret of the internal status/PIN API; generated automatically into the shared `app-secrets` volume (`/run/sealforge-secrets`) and read via `AddKeyPerFile`. On mismatch the worker middleware returns 401 |
| `Worker:VerificationTrustStorePath` / `Worker__VerificationTrustStorePath` | — | — (startup fails without it) | **Yes** | Isolated code-signing bundle for Authenticode and NuGet verification (Compose sets `/var/lib/sealforge/code-signing/objsign-ca-bundle.pem`) |
| `Worker:TimestampTrustStorePath` / `Worker__TimestampTrustStorePath` | — | — (startup fails without it) | **Yes** | Isolated timestamp-authority bundle for `-TSA-CAfile` (Compose sets `.../timestamp-ca-bundle.pem`); never falls back to the signer bundle |
| `Worker:ArtifactStoragePath` / `Worker__ArtifactStoragePath` | — | `/var/lib/sealforge/artifacts` | No | Signed artifact storage path |
| `Worker:SecretsDirectory` / `Worker__SecretsDirectory` | — | `/run/sealforge-secrets` | No | Shared `app-secrets` volume path (internal API secret, read via `AddKeyPerFile`) |
| `Worker:StatusApiPort` / `Worker__StatusApiPort` | — | `8081` | No | Port of the internal status API exposed on the bridge network (not published to the host) |

#### ASP.NET Core built-in

| Configuration key | .env / env var | Default | Required | Description |
|---|---|---|---|---|
| `ASPNETCORE_ENVIRONMENT` | `ASPNETCORE_ENVIRONMENT` | `Production` | No | Environment name. Set to `Development` for detailed error pages |
| `ASPNETCORE_URLS` | `ASPNETCORE_URLS` | `http://+:8080` (compose) | No | URL the web host binds to |
| `DOTNET_ENVIRONMENT` | `DOTNET_ENVIRONMENT` | — | No | Worker environment name (host builder default: `Production`) |

---

### C. Host TLS store and generated Nginx configuration

The stock Nginx image has no SealForge entrypoint and consumes no TLS
environment variables. `deploy/scripts/sealforge-tls.py` runs on the host and
writes the store; the container reads it through a read-only bind.

| Path / value | Source | Example | Description |
|---|---|---|---|
| `tls/active/fullchain.pem` | `init` / `import` / `install-response` | PEM chain | Active certificate served by Nginx |
| `tls/active/key.pem` | Same | PEM key, mode `0600` | Matching private key; never sent to Web |
| `tls/active/instance.conf` | `prepare` | `server_name ...;` and `client_max_body_size ...;` | The only generated Nginx directives; `deploy/nginx/conf.d/default.conf` includes it |
| `server_name` | Derived from `SEALFORGE_PUBLIC_URL` | `sealforge.example.com` | Host (with non-443 port when applicable) |
| `client_max_body_size` | `SEALFORGE_MAX_UPLOAD_SIZE + 5` | `1029m` | Multipart header margin |

`init` is explicit and runs once before the first Compose start. `prepare`
validates the active pair and rewrites `instance.conf` before every start,
restore, or settings change. The helper rejects a key mismatch, invalid dates,
a typed-SAN mismatch, a bad chain or trust anchor, and a self-signed certificate
without a valid self-signature. It stops and recreates only Nginx on a
certificate change; Web and Worker are not restarted and receive no TLS
metadata.

---

### D. Internal runtime variables (not user-configured)

The application sets these at runtime, never the user.

| Variable | Set by | Description |
|---|---|---|
| `PGPASSWORD` | Host TUI system backup | Set from the PostgreSQL container's own environment for native tools; not passed as an argument |

---

### E. Docker Compose built-in variable

| Variable | Required | Description |
|---|---|---|
| `COMPOSE_PROFILES` | No | Docker Compose profiles. Only the physical-USB `usb` profile is gated — the worker runs by default. Set `COMPOSE_PROFILES=usb` or use `-f docker-compose.usb.yml` to enable the pcscd sidecar |

---

### F. Test-specific values

The SoftHSM test fixture uses the `SOFTHSM2_CONF` environment variable
(libsofthsm2 reads its configuration during `C_Initialize`).
The output of `tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh`
produces `SOFTHSM2_CONF`, `TOKEN_LABEL`, `TOKEN_PIN` and `CERT_ID` values;
the xUnit fixture (`SoftHsmPkcs11TestToken`) sets up its own isolated token
directory, sets `SOFTHSM2_CONF` process-wide, and restores the previous value
on dispose (the test collection is serialized).

Worker selections come from the UI and PostgreSQL, so test helpers set up
their own token directly. Fixture variables never change runtime signing
configuration through ENV.

## SoftHSM setup details

SoftHSM emulates a PKCS#11 hardware security module in software. It is used
in development and CI to test the code-signing pipeline without a physical
HSM token.

### Overview

There are two entry points in the test infrastructure:

| Script | Purpose |
|--------|---------|
| `tests/ci/smoke-test-softhsm.sh` | **Fully standalone** E2E smoke test — includes all token setup, creates a test .NET EXE/DLL, signs it with Jsign, and verifies with osslsigncode. CI uses this. |
| `tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh` | Lightweight setup — creates a token and prints the env variables to source. Used by xUnit test fixtures. |

Both are **idempotent** — running them multiple times is safe. If the token
already exists, setup is skipped.

### Prerequisites

```bash
# Ubuntu / Debian
sudo apt-get install softhsm2 opensc openssl osslsigncode

# Verify
softhsm2-util --version
pkcs11-tool --version
openssl version
```

For signing: [Jsign JAR](https://github.com/ebourg/jsign/releases) at `/opt/jsign.jar`
(or set the `JSIGN_JAR` env variable in the test wrapper).

**Java 11+** is required for Jsign.

### Quick start (standalone smoke test)

```bash
# From the repo root — tests the full sign+verify pipeline
bash tests/ci/smoke-test-softhsm.sh
```

### Step-by-step setup (Linux)

Use the fixture script instead of retyping the steps; it performs the same
sequence idempotently:

```bash
export TOKEN_DIR=/tmp/sealforge-softhsm-tokens
eval "$(bash tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh "$TOKEN_DIR")"
```

The fixture writes `softhsm2.conf` under `$TOKEN_DIR`, initializes the
`SealForgeTest` slot, generates an RSA 2048-bit key, imports a self-signed
X.509 certificate, and prints `SOFTHSM2_CONF`, `TOKEN_LABEL`, `TOKEN_PIN`, and
`CERT_ID`. It removes the temporary key/certificate files after import, so read
the certificate fingerprint from the token when comparing it with the
Admin → Tokens inventory:

```bash
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin "$TOKEN_PIN" \
    --list-objects
```

### Key and certificate details

| Property | Value |
|----------|-------|
| Token label | `SealForgeTest` |
| SO PIN | `12345678` (same as the user PIN in dev) |
| User PIN | `12345678` |
| Key label | `sealforge-test-key` |
| Key type | RSA 2048-bit |
| Key ID | `A1B2` (lowercase hex in some tools) |
| Certificate label | `sealforge-test-cert` |
| Certificate type | Self-signed X.509 v3 |
| Certificate validity | 10 years (3650 days) |
| Subject | `/CN=SealForge Test Signing/O=SealForge Test/OU=Development` |

### Jsign signing with SoftHSM

Use the repository's real SoftHSM/Jsign E2E tests, which prepare their own
isolated token, key, certificate, and temporary PIN lease:

```bash
dotnet test tests/SealForge.Tests/SealForge.Tests.csproj --filter 'FullyQualifiedName~SoftHsmSigningE2ETests'
```

These fixtures are not the deployed Worker's PIN provisioning path. For the
application, provision the PIN through Admin → Tokens and select an explicit
Signing Permission. Report any prerequisite skips; SoftHSM success does not
prove physical-token E2E.

---

## Running the tests

```bash
# All tests (from the repo root)
dotnet test

# A specific test project
dotnet test tests/SealForge.Tests

# With a filter
dotnet test --filter "FullyQualifiedName~SigningService"

# Verbose output for debugging
dotnet test -v detailed
```

Tests use **Testcontainers** for PostgreSQL — no Docker Compose is needed for
the database. Testcontainers starts a fresh `postgres:18-alpine` container
for each test run.

SoftHSM-based integration tests require `softhsm2` installed on the host. The
`tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh` fixture and the
`SoftHsmPkcs11TestToken` helper set up an isolated token per test class. When
`softhsm2-util` or `libsofthsm2.so` is missing, `[SoftHsmFact]` tests report an
explicit SKIP with that reason instead of failing; CI installs SoftHSM, so the
native path stays covered there. A skipped run is not evidence the PKCS#11 path
was exercised — report prerequisite skips.

### LDAP integration tests

The LDAP test is skipped unless a real directory is provided:

```bash
export SF_LDAP_TEST_HOST=127.0.0.1
export SF_LDAP_TEST_PORT=1389
export SF_LDAP_TEST_BASEDN=dc=example,dc=org
export SF_LDAP_TEST_BIND_DN=cn=admin,dc=example,dc=org
export SF_LDAP_TEST_BIND_SECRET=test-admin-password
export SF_LDAP_TEST_USER=testuser
export SF_LDAP_TEST_PASSWORD=test-user-password
dotnet test tests/SealForge.Tests/SealForge.Tests.csproj \
  --filter FullyQualifiedName~LdapIntegrationTests
```

CI starts an `osixia/openldap:1.5.0` service, waits for the base DN, and seeds
`ou=users,dc=example,dc=org` with `uid=testuser` before running the suite.

---

## CI

The CI pipeline (`.github/workflows/ci.yml`) installs SoftHSM and configures
the token directly on the GitHub Actions runner:

```bash
sudo apt-get install -y softhsm2 opensc openssl osslsigncode
chmod +x tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh
eval "$(bash tests/SealForge.Tests/Infrastructure/SoftHsm/setup.sh)"
dotnet test
```

It does **not** use Docker Compose — the tests are self-contained with
Testcontainers. The full test job also runs the SoftHSM E2E smoke test and
starts a disposable OpenLDAP service for `LdapIntegrationTests`.

The smoke test (`tests/ci/smoke-test-softhsm.sh`) also runs in CI as a
separate gate to verify the full sign+verify pipeline.

> This document describes the generic CI architecture. Commits from this
> work carry `[skip ci]`; no "CI passed" claim is made here for any run.

---

## Troubleshooting

### "PKCS#11 module: cannot open shared object file" (worker)

The worker cannot open the configured module inside the container. Check in
order:

1. Is the vendor module on the host under `./pkcs11/` (or `${PKCS11_DIR}`)
   and mounted read-only into the worker as `/usr/lib/pkcs11`?
2. Is the module path listed in the `pkcs11.modules` record under
   Admin → Settings → PKCS#11 Modules as an in-container absolute `.so` path?
3. OpenSC comes as the default in the worker image; no extra configuration
   is needed for the in-image module.
4. Does the library architecture match the Docker Engine architecture and do
   its native dependencies resolve (`file`, `ldd`)?

Then restart with `docker compose down && docker compose up -d`. There is no
`.env` override for module/slot/certificate.

### "No slot with a token was found" (SoftHSM)

The SoftHSM config was not found. On the host side (if the worker runs via
`dotnet run`), `SOFTHSM2_CONF` must be set. Check:

```bash
# Does the token directory exist?
ls /tmp/sealforge-softhsm-tokens/

# Is SOFTHSM2_CONF set?
echo $SOFTHSM2_CONF

# List slots manually
softhsm2-util --show-slots
```

If you run SoftHSM outside Docker, set:

```bash
export SOFTHSM2_CONF=/tmp/sealforge-softhsm-tokens/softhsm2.conf
```

If you use SoftHSM with the container worker, remember: Compose mounts only
the `PKCS11_DIR` directory at `/usr/lib/pkcs11` and does not forward
`SOFTHSM2_CONF` into the container; you must provide access to the token
directory/configuration separately.

### "Connection refused" when the web application connects to PostgreSQL

The web application uses `Host=localhost;Database=sealforge;...` by default.
For the web app running from the host, 5432 must be published — the base
Compose does not do this. Check:

```bash
# Is PostgreSQL running?
docker compose ps postgres

# Is 5432 published to the host? (no, in the base compose)
docker compose port postgres 5432

# If not, publish it with a local override:
#   services:
#     postgres:
#       ports:
#         - "5432:5432"
```

### "Npgsql.PostgresException: 28P01: password authentication failed"

Wrong DB credentials. Check `.env` or set explicitly:

```bash
export ConnectionStrings__SealForgeDb="Host=localhost;Database=sealforge;Username=postgres;Password=postgres"
```

### Worker starts but does not pick up jobs

Look at the worker logs:

```bash
docker compose logs sealforge-worker-jsign --tail 50
```

Common causes:

- **Certificate/key mismatch** — the worker finds the token but cannot bind
  the authorized certificate. Verify the objects with
  `pkcs11-tool --list-objects` and refresh the Admin → Tokens inventory.
- **PIN envelope cannot be read** — the encrypted PIN envelope is missing or
  stale. Re-enter the PIN on Admin → Tokens; the encrypted `pin-store`
  volume is the only PIN source.
- **Timestamp URL unreachable** — update the token's Timestamp authority
  under Admin → Tokens → Details. **Do not leave it empty:** a blank/empty
  timestamp URL blocks signing (fail-closed); there is no path that skips or
  disables the timestamp.
- **Queued job rejected** — the permission may have been revoked/disabled,
  the token retired, or the principal deactivated; check the
  `SIGNING_PERMISSION_DENIED` ErrorCode from Admin Jobs.

### "No certificate matches the authorized signing key"

The worker found the token, but the authorized certificate does not match any
key in the token. Compare the token inventory with the certificate assigned
to the signing principal:

```bash
# Export the certificate from the token
CERT_DER=$(mktemp)
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 12345678 \
    --read-object --type cert --label "sealforge-test-cert" --output-file "$CERT_DER"

# SHA-1 fingerprint (no colons, uppercase)
openssl x509 -inform DER -in "$CERT_DER" -noout -fingerprint -sha1 | \
    cut -d= -f2 | tr -d ':'
```

If the fingerprint does not match the Admin → Tokens inventory, rescan /
re-register the token; certificate selection and permissions are managed
from the Admin UI, not written to `.env`.
