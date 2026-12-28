# Terminal TUI installer and manager

`sealforge-tui.sh` is the single operator interface for installing,
reconfiguring, inspecting, updating and uninstalling a single-host Docker
Compose deployment. The release bootstrap verifies the latest stable
release bundle, then launches this TUI.

> **Trust boundary:** use the release bootstrap for normal installation. It
> verifies the signed manifest and all files before starting the TUI. Running
> the TUI directly from a source checkout trusts that checkout.

## Requirements

- Linux on `x86_64`, `aarch64` or `arm64`.
- Host RAM and upload sizing: see [system requirements](installation.md#system-requirements).
  The signing service does not swap.
- `bash` 4+, Docker Engine, Docker Compose 2.24.4+, and `flock`.
- `curl`, `openssl`, `tar`, `sha256sum`, `install`, `cmp`, `readlink`,
  `grep`, `sed`, `awk`, `sort`, `mktemp`.
- `minisign` for signed Docker Hub release metadata; the release bootstrap installs it when missing.
- `python3` (required for both the bootstrap and direct TUI runs).
- Root access. The bootstrap and installed `sealforge-tui` launcher require
  `sudo`; the TUI re-executes itself with `sudo` when run directly as a
  non-root user.
- Optional: `whiptail` or `dialog` for full-screen menus. Without either, the
  same flow runs as plain line prompts.
- Python 3.9+ and `age` for system backup and recovery. The TUI offers to install `age` from the host package manager when it is missing.

The script detects Debian/Ubuntu/Mint/Pop, Fedora/RHEL/CentOS/Rocky/Alma,
Arch/Manjaro/EndeavourOS, openSUSE/SLES and Alpine. It can install Docker and
the TUI helper from the distribution repositories when they are missing. If
the distribution package is older than Compose 2.24.4, install Docker Engine
from the official Docker repository and run the TUI again.

## Start from the latest release

The first command selects the latest stable GitHub Release, never a
prerelease, verifies its signed bundle, caches it and opens its TUI:

```bash
sudo bash -c "$(curl -fsSL https://getsealforge.com/install)"
```

The same run installs `/usr/local/bin/sealforge-tui`. Later runs use that
command:

```bash
sudo sealforge-tui
sudo sealforge-tui --dir /opt/sealforge
```

Each run checks the latest stable release and reuses the verified cache under
`/var/cache/sealforge/tui/`; only a cache miss downloads the release. If GitHub
cannot be reached, the newest cached release runs with a warning, and no cache
means nothing runs. Removing the deployment keeps the command; remove
`/usr/local/bin/sealforge-tui` manually to delete it. Neither path clones
`main`. Optional independent bootstrap-hash verification is documented in
[installation](installation.md).

## Running from an existing checkout

```bash
# Full-screen (or plain) menu
sudo bash tui/sealforge-tui.sh

# Choose a deployment directory
sudo bash tui/sealforge-tui.sh --dir /opt/sealforge

# Plan and validate the flow without changing the host
bash tui/sealforge-tui.sh --dry-run --dir /tmp/sealforge-stack

# Check Compose/ENV coverage, labels, functions and .env.example entries
bash tui/sealforge-tui.sh --self-test
```

`--dry-run` performs the prompts and prints every planned host action without
copying files, writing `.env`, starting containers, installing packages or
starting services. It still reads Docker state for the preflight.

### Main menu

The menu is state-aware. With no deployment, only **Install / reconfigure**,
**Install from system backup** and **Exit** are shown. After installation, the
management entries appear; **Install from system backup** is hidden. Hub
deployments show **Upgrade from Docker Hub**; local-source deployments show
**Sync deployment files** instead.

| Entry | Action |
| --- | --- |
| Install / reconfigure | First install, or re-run the wizard for an existing TUI deployment. |
| Install from system backup | Restore to an empty directory instead of starting a new installation. Available only before a deployment exists. |
| System backup / restore | Create, verify, or restore an encrypted backup of an existing installation. |
| Update environment settings | Edit any deployment value and redeploy. |
| Status and health | Compose service state and the `/health` response. |
| Service control | Start, stop or restart all services without removing containers, volumes or images. |
| USB token / hotplug | Show host hotplug and host pcscd status, run token/reader diagnostics, repair the USB stack, restart the pcscd sidecar, remove the hotplug chain, stop/restore host pcscd with explicit confirmation, and show hotplug logs. |
| Show logs | Tail 120 lines for one service or all services. |
| Set up first administrator | Create the first Local administrator (password read without echo). |
| TLS certificate | Show the active certificate, import a PEM pair (optionally with its CA), generate a CSR, install a signed response, roll back, or run a verified probe. |
| Sync deployment files | Local-source deployments only: copy the current Compose files, Dockerfiles, scripts and source into the deployment directory. `.env`, `tls/`, `pkcs11/` and `trust/` are never touched. |
| Upgrade from Docker Hub (pinned tag) | Docker Hub deployments only: update to the latest Docker Hub release using minisign-signed release metadata. |
| Uninstall / remove data | Remove containers, optionally volumes, the hotplug chain and the deployment directory. |

### Service control

**Start** runs `compose up -d --remove-orphans`, prepares TLS again and checks
the verified health endpoint. **Stop** runs `compose stop`; containers,
volumes and images are kept. **Restart** runs `compose restart` and checks
health. Stop and restart interrupt active sessions and signing jobs; the
worker's in-memory PIN is lost and must be entered again after the worker
starts. A stopped worker leaves an in-flight job `Processing`; startup
recovery handles it.

The menu never runs `compose down` or removes data. Use **Uninstall / remove
data** for teardown.

### USB token / hotplug

The USB menu manages the shared host chain. It shows the USB overlay, chain and
service state, the configured project, host `pcscd.service` and `pcscd.socket`
state, and whether `systemd`/`udev` are available.

- **Run token / reader diagnostics** collects host USB devices, PC/SC reader
  and ATR data, sidecar device nodes, the module files visible to the worker,
  worker PC/SC reachability, and recent hotplug lines. It can optionally inspect
  PKCS#11 slots and token objects for a module path you provide.
- **Repair USB stack** installs or repairs the helper, udev rule and systemd
  unit, resets a failed hotplug state, restarts only the pcscd sidecar, and
  verifies the visible reader count.
- **Trigger hotplug rescan** clears a previous failed service state, starts the
  hotplug service, and reports the current PC/SC result.
- **Restart pcscd sidecar** restarts only that container directly, without
  Compose dependency propagation, and reports the PC/SC result.
- **Remove hotplug chain** deletes the host udev/systemd integration without
  changing containers or the USB overlay.
- **Show hotplug logs** reads the systemd journal.

Long command output and failures are shown in a TUI dialog instead of being
left in the terminal behind the menu.

The host `pcscd` service can hold the USB reader, so the sidecar may see no
reader. **Stop host pcscd** stops both units only after explicit confirmation;
it disables the socket and any unit that is enabled so activation cannot restart
them, while a static or indirect unit is only stopped. The TUI records each
unit's original active/enabled state in `.sealforge-tui-state` and then offers
**Restore host pcscd**. Restore starts a unit only if it was active before, and
re-enables it only if it was enabled before; it never starts a previously
inactive service silently. Disabling the USB overlay or uninstalling also
offers this restore when the TUI stopped the host units.

The current version supports one active token. Only the active token is used;
SealForge does not treat another configured or attached token as the active one. A `0 readers`
result means the worker cannot see any PC/SC reader: check USB passthrough and
the host `pcscd` state before rescanning. Certificate renewal and token
replacement are managed in **Admin → Tokens → Migrate**, not from this TUI.

Before running the hotplug helper as root, the TUI checks the helper and every
parent directory up to the deployment root: root ownership, no group/other
write permission, and no symbolic link. A modified deployment path is refused.

The hotplug chain records the deployment's Compose project name, including
non-default names created by a restore or a custom project. On a host without
`systemd`/`udev`, the USB overlay still runs, but replugging the token requires
**Restart pcscd sidecar** from this menu.

## Upgrade from Docker Hub

Select **Upgrade from Docker Hub (pinned tag)** from the main menu when
`SOURCE=hub` in `.sealforge-tui-state`. The TUI queries GitHub Releases for the
latest stable release tag, downloads the release's minisign-signed
`release-metadata.json`, validates its tag/commit/image digests, and redeploys
without asking for digest values.

### How it works

1. Queries the GitHub Releases API for the latest stable release tag.
2. Compares the current `SEALFORGE_IMAGE_VERSION` from `.env` with the GitHub
   release tag. If they match, the deployment is current and the TUI reports
   "Already up to date".
3. If the GitHub release major version number is greater than the current version's major number, the TUI
   shows a major-version warning with a link to the release notes and asks for
   confirmation.
4. If `SEALFORGE_IMAGE_VERSION` is empty in `.env`, the TUI warns that the
   current version is unknown and asks for confirmation.
5. Downloads `release-metadata.json` and `release-metadata.json.minisig` for
   the target tag, verifies them with the minisign public key embedded in the
   TUI, and rejects a missing, unsigned, wrong-tag, wrong-repository or
   malformed metadata file.
6. Applies the signed release tag and the two SHA-256 index digests from that
   metadata. No digest values are requested from the operator.
7. Runs the production image preflight (`verify-production-images.sh`) to verify
   the tag and digests cover the host architecture, and the official Nginx pin
   from the base Compose file.
8. Shows the digest differences, requires confirmation, updates
   `SEALFORGE_IMAGE_VERSION` and the two `*_IMAGE_DIGEST` values, pulls the
   new images, and redeploys.
9. On metadata, pull or compose failure, no image pin is changed; on pull or
   compose failure, the TUI also restores the original values in `.env` from
   memory (rollback). On health-check failure, the stack is left in place for
   troubleshooting but `.env` is not rolled back.
10. The TUI ends with an explicit **Upgrade succeeded** or **Upgrade failed**
    dialog; installation likewise ends with **Installation succeeded** or
    **Installation failed**.

### What is preserved

- All `.env` credentials, certificates, PKCS#11 modules, CA trust files.
- Compose project name, volumes, and the deployment directory.
- The hotplug chain (if installed).

### What changes

- `SEALFORGE_IMAGE_VERSION` is updated to the new release tag.
- The two image digests in `.env` are updated to the new release digests.
- Containers are briefly interrupted during the pull and redeploy.
- Docker images are pulled from Docker Hub; the host must have network access.

### Error handling

| Scenario | TUI behavior |
| --- | --- |
| Installed tag == GitHub tag | "Already up to date" — no changes. |
| GitHub API fails | Upgrade aborts immediately; no changes to `.env` or deployment. |
| Major version change | Warning with release notes link; user must confirm. |
| Unknown current version | Conservative warning; user must confirm. |
| Release metadata missing/invalid | Aborts before changing `.env`; no manual digest fallback. |
| Image preflight fails | "Digest validation failed" — no changes; verify the published release metadata and host platform. |
| Pull fails | Rollback of `.env` (version + digests); returns error. |
| Compose up fails | Rollback of `.env` (version + digests); returns error. |
| Health check fails | No rollback; stack left for troubleshooting; returns error. |
| SOURCE != hub | "Upgrade unavailable" — upgrade is only for Hub-source deployments. |
| User cancels at any prompt | No changes to `.env` or the deployment. |

### Local source update

For a `SOURCE=local` deployment, update from a newer verified release bundle
in two menu actions: run `sudo sealforge-tui` to open the latest release, choose
**Sync deployment files**, then choose **Reconfigure deployment**. The sync
copies the current Compose files, Dockerfiles, scripts and source into the
deployment directory; it preserves `.env`, `certs/`, `pkcs11/`, `tls/` and
`trust/`. Reconfigure rebuilds the images, redeploys and verifies health. No
manual source or `.env` editing is required.

## Deployment inputs

The TUI writes only the following values to the deployment `.env` (mode `600`).
Everything else is provisioned automatically by `sealforge-secret-init` or
managed at runtime in the Admin UI.

| Variable | Default | Notes |
| --- | --- | --- |
| `POSTGRES_USER` | `postgres` | PostgreSQL superuser. |
| `POSTGRES_PASSWORD` | generated | Random 48-hex secret. Empty input keeps the current value. |
| `WORKER_DB_PASSWORD` | generated | Least-privilege worker role password; must match on Web and worker. |
| `APP_UID` | `1654` | Worker container UID for volume permissions. |
| `WORKER_MEM_LIMIT` | `2g` | Signing service memory limit. The TUI derives it from `SEALFORGE_MAX_UPLOAD_SIZE` (upload + 1 GiB) and raises it when the upload limit grows; a larger manual value is preserved. Equal memory and swap limit means no swap. |
| `PKCS11_DIR` | `./pkcs11` | Host directory mounted read-only at `/usr/lib/pkcs11`. |
| `TRUST_DIR` | `./trust` | Host CA directory imported into the worker trust store. |
| `SEALFORGE_HTTPS_PORT` | `443` | Host HTTPS port; asked after the public FQDN during first install and validated 1–65535. Container listens on `443`. |
| `SEALFORGE_PUBLIC_URL` | `https://<hostname>` | Client-facing URL built from the public FQDN and HTTPS port; editable under Advanced settings. The certificate must match the host. |
| `SEALFORGE_MAX_UPLOAD_SIZE` | `1024` | Upload limit in MiB, integer `1`–`4096`. The Web service receives the value with an `m` suffix. |
| `SEALFORGE_UPDATE_CHECK` | `on` | Advisory GitHub release check in the Web UI. `on` shows a footer badge when a newer stable release exists; `off` disables the outbound check. It never downloads or installs an update. |
| `SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE` | `on` | Emit `SealForge-Job-Idempotency: v1` on `GET /api/v1/signing-permissions`. Set `off` while any older Web instance can still receive `POST /api/v1/jobs`, then enable only after all writers enforce the same idempotency contract. |
| `SEALFORGE_IMAGE_VERSION` | empty | Strict SemVer release tag; Docker Hub mode only. Populated automatically from signed release metadata. |
| `SEALFORGE_WEB_IMAGE_DIGEST` | empty | 64-character lowercase SHA-256 index digest; Docker Hub mode only. Populated automatically from signed release metadata. |
| `SEALFORGE_WORKER_IMAGE_DIGEST` | empty | 64-character lowercase SHA-256 index digest; Docker Hub mode only. Populated automatically from signed release metadata. |

Passwords are generated with `openssl rand -hex 24` and are displayed only as
`********`. Changing `POSTGRES_USER` or `POSTGRES_PASSWORD` in `.env` after the
first start does not change the existing PostgreSQL role/database; the TUI
warns about this. The Web service reconciles the worker role password on
startup, but the PostgreSQL superuser change must be applied separately.
Changing `APP_UID` after first start may require repairing artifact volume
ownership.

### TLS

HTTPS is mandatory. During the first install the wizard offers two options
after the public URL:

- **Provide a PEM certificate chain and private key.** Both files are validated
  before deployment (format, key match, validity, typed SAN, serverAuth usage,
  ordered chain, and trust). A rejected file aborts the install; it is never
  treated as "skip". An optional issuing CA can be supplied separately.
- **Generate a self-signed certificate.** One certificate is generated for the
  public URL host and reused on every restart. Clients do not trust it by
  default; replace it for production. The TUI then asks whether to generate a
  pending private key and CSR as well. If accepted, the CSR is written to
  `<deployment>/tls/pending/request.csr` and the TUI shows that path before the
  stack starts; the CA response is installed later from **TLS
  certificate → Install a signed certificate**.

The active pair lives in the host-managed `<deployment>/tls/` store and is
bind-mounted read-only into the stock Nginx image. There is no managed
certificate volume and no container-side writer. The TUI runs
`deploy/scripts/sealforge-tls.py` on the host:

- `init` runs explicitly once before the first Compose `up`;
- `prepare` runs before every start and restore, and after a settings change
  that alters `server_name` or the upload limit.

A rejected pair or missing `tls/active` fails closed; it is never skipped.

The **TLS certificate** menu manages the store at any time:

| Entry | Action |
| --- | --- |
| Status | Active subject, issuer, validity, SAN, type, SHA-256 fingerprint and pending CSR. |
| Upload PEM pair | Validate and activate a supplied chain, key, and optional CA. |
| Generate CSR | Create one pending key and CSR for the public host; only the CSR leaves the host. |
| Install signed certificate | Combine the CA response with the pending key and activate it, optionally with an explicit CA. |
| Roll back | Restore and verify the previous validated pair. |
| Probe | Verify the served leaf by SNI and SHA-256 fingerprint, optionally followed by `/health`. |

Activation stops only Nginx, switches `tls/active`, recreates only the Nginx
service, and verifies the served certificate. The interruption is short and
Nginx-only; Web and Worker are not restarted. On failure the previous pair is
restored and verified.

The `tls/` store is included in the encrypted system backup, so a restore
keeps the active certificate. Client trust in the issuing CA remains the
operator's responsibility: install the CA root on browsers, API consumers and
CI runners.

### Changing HTTPS port

`SEALFORGE_HTTPS_PORT` is asked during first install, immediately after the
public FQDN. It is also exposed under **Advanced settings** during first install
and under **Update environment settings** on reconfigure. The TUI validates the
port range (`1`–`65535`) but does not preflight the port — Docker Compose reports
bind conflicts when the host port is already in use.

The TUI writes the value to `.env` and applies it via Compose. Nginx container
port is always `443`. Updating the host port and redeploying recreates the Nginx
container and interrupts active connections.

Direct clients must use the custom port. `SEALFORGE_PUBLIC_URL` must match the
URL users access. If an upstream proxy owns the public URL on port `443`, leave
that public URL unchanged and update the proxy target port to the new
`SEALFORGE_HTTPS_PORT`.

The local self-signed certificate SAN uses `DNS:<PUBLIC_URL_HOST>` (no port).
Changing only `SEALFORGE_HTTPS_PORT` does not require a new certificate.

## Image sources and Compose overlays

Docker Hub (`SOURCE=hub`) is the default. Local source builds are an advanced
startup mode for development or air-gapped installations: start the TUI with
`--source local`. The source is fixed for that deployment and is not offered in
the settings menu. The TUI does not clone Git; it builds from the source tree
that contains `tui/sealforge-tui.sh` (a Git checkout or the extracted verified
release bundle).

```bash
sudo bash -c "$(curl -fsSL https://getsealforge.com/install)" sealforge-install --source local
```

The TUI always uses `docker-compose.yml` and adds:

- `docker-compose.prod.yml` when the image source is `hub`;
- `docker-compose.usb.yml` when the USB token overlay is enabled.

**Local source build** runs `docker compose build --pull` from the deployment
directory. It works on `x86_64` and `arm64`.

**Docker Hub** pulls digest-pinned images. It reads a strict SemVer tag and the
two SealForge image index digests (Web and Worker) from the release's
minisign-signed `release-metadata.json`; manual tag or digest entry is not
supported.
The manifest must publish the host architecture: `linux/amd64` is the primary
target and `linux/arm64` is the alternative. The TUI runs
`deploy/scripts/verify-production-images.sh` before pulling; a tag without both
digests is never accepted. The production override fails closed when either
value is missing or the host platform is absent from the manifest.
The Nginx service uses the official image pinned by tag and index digest in
the base Compose file; the TUI does not ask for a separate Nginx digest.

The overlay order is the same as the manual deployment guide:
`docker-compose.yml`, then `docker-compose.prod.yml`, then
`docker-compose.usb.yml`.

## Directories and state

| Path | Purpose |
| --- | --- |
| `/opt/sealforge` | Default deployment directory. |
| `<deployment>/.env` | Managed environment file, mode `600`, root-owned. |
| `<deployment>/tls/` | Host-managed TLS store: `active/`, optional `pending/` and `previous/`, mode `0700`; private keys `0600`. |
| `<deployment>/.sealforge-tui-state` | Project name, image source, USB and hotplug state, mode `600`. No secrets. |

The deployment directory must be absolute, must differ from the source
checkout, must not be inside it, and must not contain it. The TUI refuses to
install or delete otherwise. Existing non-empty deployment directories are
only accepted when they contain Compose files or only `tls/`, `pkcs11/`,
`trust/`, `.env` and `.env.example`.

The TUI runs as root, so the deployment directory and its Compose files,
`.env` and state file must be root-owned and not writable by group or other.
Otherwise it refuses to continue; fix the ownership first:

```bash
chown -R root:root /opt/sealforge
chmod -R go-w /opt/sealforge
```

A user-writable deployment directory is untrusted: Compose files and the build
context are executed by the Docker daemon with root-equivalent access.

Before a first deploy, the TUI warns when the selected Compose project already
has volumes. Those volumes are reused by Docker Compose; choose another project
name under **Advanced settings** to start clean.

## Install flow

1. Preflight: Linux, architecture, Docker, Compose, required commands. When
   `age` is missing, the TUI offers to install it from the host package manager
   because encrypted system backup and restore require it.
2. Public FQDN, HTTPS port (default `443`), TLS certificate choice, PostgreSQL
   user, passwords and USB overlay. The TUI builds `SEALFORGE_PUBLIC_URL` as
   `https://<fqdn>` (or `https://<fqdn>:<port>` for a non-443 port). Docker Hub
   mode verifies signed release metadata and fills the tag and image digests
   automatically.
3. Optional **Advanced settings** review of all deployment settings.
4. Confirmation and a review screen; secrets are never printed.
5. Deployment files copied to the deployment directory; ownership fixed and
   group write removed.
6. TLS inputs validated; `init` is required before the first `up` and
   `prepare` renders the generated Nginx configuration. `.env` is written and
   state is saved.
7. `docker compose config --quiet`, then build or pull.
8. `docker compose up -d --remove-orphans` (Docker enforces the
   `SEALFORGE_HTTPS_PORT` port binding), then up to 120 seconds of `/health`
   polling through the verified TLS probe.
9. Optional USB hotplug chain installation.
10. **Set up first administrator**: display name, username and a
    twice-entered password, read from the terminal without echo. The command
    also stays available from the main menu for an interrupted first run.
11. First-run summary with the MFA sign-in steps.

A failed health check keeps the deployment in place for troubleshooting; use
**Show logs** from the main menu.

### First administrator and MFA

There is no browser setup form or setup code. The manager creates the first
Local administrator inside the Web container; the password never appears in
arguments, environment variables, logs or files. `setup-admin` refuses a
non-interactive terminal and refuses any database that already has a Local
administrator or a setup marker, including a restored backup.

The account starts without MFA. Right after creating it, the manager and the
`setup-admin` output warn that the password alone can still start MFA
enrollment, so anyone who learns the password could enroll their own
authenticator first. Enroll immediately: sign in at `SEALFORGE_PUBLIC_URL`,
scan the QR code, confirm a 6-digit code, and save the one-time recovery code.
Then the enrollment session ends and a normal password-plus-TOTP sign-in is
required. Use a trusted device and HTTPS endpoint for that first enrollment.

If the only administrator is lost, use the `recover-admin` Web command described
in the [operations guide](operations.md#admin-recovery). Do not try to create a
second "first" administrator.

## System backup and recovery

Run the manager from a trusted checkout or verified release on the Linux
Docker host. This feature supports an installer-managed deployment, the
standard Compose profiles and local named volumes. Use the original host
architecture. The backup keeps the deployment's installed Compose recipe, so a
newer TUI can still back up and restore an older deployment.

**Create** defaults to `<deployment>/backups/sealforge-<UTC timestamp>.tar.age`
(for example `/opt/sealforge/backups/sealforge-20261215T120000Z.tar.age`). You
may enter another root-controlled path outside the installation. Let signing
work finish first. The TUI pauses Web, nginx and the Worker, dumps PostgreSQL
18 and captures the files while application writes are stopped. It restarts
the previously running writers after the operation. The TUI offers to
auto-generate the `age` passphrase or lets you enter your own twice. An
auto-generated passphrase is shown once with the backup path. The passphrase is
never stored. The resulting archive is mode `600`. Copy it off the host and
store the passphrase separately; there is no passphrase reset.

The archive contains:

- PostgreSQL, artifacts, `app-secrets`, `web-secrets`, `dataprotection-keys`, `pin-store`, `pin-state`,
  `processing`,
  and the host `tls/` store (active pair, optional CA, previous pair, optional
  pending CSR and key). The TLS store is encrypted with the rest of the archive.
- `.env`, Compose project and profile metadata, and the selected Compose
  files. Restore installs this archived recipe. Host inputs come from
  `PKCS11_DIR` and `TRUST_DIR`. File symlinks are copied only if the target
  stays inside the selected directory. Copy vendor libraries only if
  permitted.

`verify` accepts historical format 1 and 2 backups (both format-2 layouts:
protector key in `app-secrets` or already in `web-secrets`). `restore` accepts
only the current format 3 layout: a pre-1.0.0 backup must first be restored
with the release that produced it, then upgraded. This avoids activating old
Compose files that do not mount `web-secrets`; a key file that is not exactly
32 bytes aborts verification instead of being replaced.

It does not contain Docker images, the Docker/OS installation, hardware tokens
or their keys, USB passthrough, the PC/SC socket, the derived worker trust store,
or RAM-only PIN material. A session or single-job PIN must be entered again
when the Worker restarts. Preserve access to the release images pinned in the
backup. Stand-alone `.dump` or SQL files are not system backups.

**Verify** authenticates the archive and checks its structure and required
files without launching the application. The result is shown in a dialog. A
separate recovery rehearsal is still needed to validate the restored
environment.

**Install from system backup** restores directly to the empty deployment
directory before Web starts. For a running installation, select **System
backup / restore → Restore to a new deployment** and choose a separate empty
directory. The restore stages new volumes and requires typing `RESTORE`. It
checks the database archive and installs the Compose recipe stored in the
backup. It builds or pulls the required images before stopping the old
deployment. It never overwrites existing volumes. If the archived recipe
differs from the current installer, the TUI prints a warning before the
`RESTORE` confirmation. External trust and module directories are restored
under the new deployment.

At cutover it releases the old Compose network, restores the database before
starting Web, and checks internal health before publishing nginx. The restored
deployment runs the trusted TLS helper `prepare` before the candidate stack
starts. If startup fails, it attempts to stop the candidate and restart the old
stack. Keep the old directory and volumes until verification is complete. Do
not start both deployments: the default Compose subnet and HTTPS port can
conflict. A hard host shutdown can require manual restart of the old project.

Use `--dir` with the new directory after recovery. Reconnect hardware and
verify PC/SC and PIN availability separately. The restored deployment keeps a
generated project name; install the USB hotplug chain from the TUI
(**USB token / hotplug → Repair USB stack**) to record that project name for
host rescan events. Recheck users, API clients and signing permissions:
recovery returns these to their state when the backup was taken.

### USB hotplug requirements

The shared host hotplug helper (`deploy/scripts/sealforge-hotplug-install.sh`)
records the deployment's Compose project name, so non-default project names
(for example a restored deployment) are supported. The TUI installs the
udev/systemd chain when:

- the USB overlay is enabled;
- host `systemd` and `udev` are available.

On a host without `systemd`/`udev`, the USB Compose overlay still starts the
pcscd sidecar and signing works, but replugging the token requires restarting
`sealforge-pcscd` manually.

## Uninstall

Uninstall first offers three data modes:

- **keep** — remove containers only;
- **db** — also remove the PostgreSQL volume;
- **all** — remove every volume labelled for this Compose project.

Data removal requires typing `DESTROY`. Create an encrypted system backup
first if needed. The TUI verifies that no container with the
project label remains before removing volumes, optionally removes the
udev/systemd USB hotplug chain, and optionally deletes the deployment
directory after typing `DELETE`. If the deployment directory contains a real
`backups/` directory, uninstall removes the deployment files but keeps
`backups/` so encrypted backups are not deleted accidentally.

Uninstall does not remove Docker images. The TUI manages the selected Compose
project and its own deployment directory; it does not remove unrelated
containers or volumes.

## Troubleshooting

- **Docker Hub 404 / pull denied** — the image may not be published yet, the
  tag may be prerelease-only, or the manifest may not include the host
  architecture. Verify the signed release metadata and published image indexes
  first; otherwise use a local-source deployment.
- **Port in use** — Docker Compose reports the bind conflict; stop the
  conflicting service or choose another port. The TUI validates the port range
  (1–65535) but does not preflight host availability. Changing the port
  recreates the nginx container and interrupts active connections.
- **`docker compose config` fails** — Docker Hub mode requires signed release
  metadata with the tag and both SealForge image digests; production Compose
  also requires non-empty database credentials.
- **Health does not pass** — inspect Web, nginx and postgres logs; the stack
  is left running. A self-signed certificate still requires explicit client
  trust or a CA-issued replacement; use the TLS helper `probe` instead of
  skipping TLS verification.
- **No full-screen UI** — install `whiptail` (Debian/Ubuntu) or `dialog`
  (Alpine), or continue with plain prompts.
- **Compose is too old** — the distribution package must provide Compose
  2.24.4+ for the `!reset` merge tag used by the production override.

## Automated checks

```bash
bash tests/ci/verify-tui-contracts.sh
python3 -B tests/ci/test-system-backup.py
```

The scripts check shell syntax, dry-run flows, archive validation and
cutover ordering without contacting Docker Hub or changing the host.
