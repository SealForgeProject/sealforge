# Terminal TUI installer and manager

`sealforge-tui.sh` is the single operator interface for installing,
resuming, inspecting, updating and uninstalling a single-host Docker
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

The menu is state-aware. With no deployment, only **Install SealForge**,
**Install from system backup** and **Exit** are shown (plus **Recover
interrupted restore** when a previous restore left a marker). After
installation, the top level lists managed objects and every submenu ends with
**Back to main menu**:

| Entry | What it manages |
| --- | --- |
| Deployment | Resume an interrupted installation, upgrade from Docker Hub or sync local-source files, or uninstall. |
| Environment settings | Edit any deployment value and redeploy. |
| TLS certificate | Show the active certificate, import a PEM pair (optionally with its CA), generate a CSR, install a signed response, roll back, or run a verified probe. |
| Services | Status and health, logs, and start, stop or restart all services without removing containers, volumes or images. |
| USB token / hotplug | Show host hotplug and host pcscd status, run token/reader diagnostics, repair the USB stack, restart the pcscd sidecar, remove the hotplug chain, stop/restore host pcscd with explicit confirmation, and show hotplug logs. |
| Backups | Create, verify, or restore an encrypted backup of an existing installation, or clean up an interrupted backup/restore. |
| Exit | Leave the manager. |

Hub deployments show **Upgrade from Docker Hub (pinned tag)** inside
**Deployment**; local-source deployments show **Sync deployment files from
source and redeploy** instead. While an installation is incomplete, upgrade
and sync are hidden and **Deployment** shows **Resume installation** instead.

### Installation state and resume

`.sealforge-tui-state` records `INSTALL_STAGE`:

- `config` — the wizard is done, deployment files and `.env` are written, and
  the stack is not yet healthy;
- `deployed` — the stack is healthy and the first-administrator step has not
  finished;
- `complete` — installation finished. A missing or unknown value is treated as
  `complete` for deployments created by older TUI releases.

A fresh install stages the file copy, initializes TLS, writes `.env` and state
at `config`, deploys the stack, advances to `deployed`, runs the first
administrator command, then advances to `complete`. Settings apply, upgrade
and sync can advance `config` to `deployed` but never straight to `complete`.

While `INSTALL_STAGE` is not `complete`, **Deployment** offers **Resume
installation — …** together with **Uninstall / remove data** and **Back**; it
never re-asks the wizard. A `config`-stage resume deploys and verifies the
existing `.env` and TLS store; a `deployed`-stage resume runs only the
first-administrator step. After `setup-admin`, the TUI reconciles the stage
through the read-only Web command `setup-status` (`docker compose exec -T
sealforge-web dotnet /app/SealForge.Web.dll setup-status` prints
`setup-status: required` or `setup-status: complete`). A non-zero
`setup-admin` (Ctrl-C or abort) keeps the `deployed` stage; an already
initialized database marks `complete` instead of re-running the command.
**Backups → Create** stays disabled until the installation is complete.

### Recovery for interrupted operations

Only one half-finished operation is tracked at a time. Each mutating flow
writes a root-owned mode `600` marker in `.sealforge-tui-state` (and
`.env.previous`/`.sealforge-tui-state.previous` snapshots where needed) before
changing anything; success clears it. While a marker exists, the matching
object menu offers its contextual recovery actions and other mutating actions
are locked (Services, TLS and USB keep read-only status/logs/diagnostics);
**Uninstall / remove data** stays available and clears the markers.

| Operation | Marker and snapshot | Resume | Roll back / clean up |
| --- | --- | --- | --- |
| Upgrade | `UPGRADE_PENDING=true`, `.env.previous`, `.sealforge-tui-state.previous` | **Deployment → Resume upgrade** verifies signed metadata for the target tag, pulls, redeploys and checks health. | **Deployment → Roll back upgrade** restores the previous pins, verifies the old digests, pulls if needed and redeploys. |
| Settings apply | `SETTINGS_PENDING=true`, snapshot of `.env` and state (including the USB toggle) | **Environment settings → Resume settings apply** validates TLS and redeploys the current `.env`. | **Environment settings → Roll back settings** writes both snapshots back byte-for-byte, then redeploys. |
| Local sync | `SYNC_PENDING=true` | **Deployment → Resume deployment** rebuilds and redeploys. | Copy from the previous release checkout again with **Sync deployment files from source and redeploy**. |
| Restore | `RESTORE_PENDING=true`, `RESTORE_TARGET`, `RESTORE_PROJECT`, plus `<parent>/.sealforge-restore-pending` | In **Backups → Recover interrupted restore**, keep a completed restored deployment and clear the marker; or retry the restore after cleanup. | **Clean up** removes `.sealforge-restore-*` staging, the candidate `sealforge-restored-*` containers/volumes and the partial target, then restarts the previous deployment. |
| Backup create | `BACKUP_PENDING=true`, `BACKUP_TARGET` | **Backups → Clean up the interrupted backup** restarts the stopped services and removes root-owned `.sealforge-*` temporary files in the target directory. | The archive is hard-linked to its final path only on success; no partial target exists. |
| Uninstall | `UNINSTALL_PENDING=<keep/db/all>`; directory removal also writes parent-side `.sealforge-removing-<name>` | **Deployment → Resume uninstall** continues with the same data mode. | Destructive by design; directory deletion happens last through a rename to `*.removing`, and an interrupted delete finishes on the next `--dir` open. |

The pending check runs before the "Already up to date" comparison in upgrade,
so an interrupted upgrade is never hidden behind the latest-version message.
An interrupted restore after a successful restore runs `setup-status` and
writes `INSTALL_STAGE=deployed` when administrator setup is still required,
otherwise `complete`. New installs also keep an existing active TLS store on
retry with a warning instead of failing as already initialized. The
deployment file copy is staged next to the target (with a
`.sealforge-copy-pending` marker) so a retry resumes over a partial tree.

On startup, the TUI removes root-owned leftovers of a killed run:
`$ENV_FILE.tmp.*`, `$STATE_FILE.tmp.*`, staged copy directories, the
`.sealforge-hotplug-stage` directory, `/tmp/sealforge-release-metadata.*` and
text-dialog temp files. Those text-dialog files (including an auto-generated
backup passphrase) live under the root-only `/run/sealforge-tui` directory
while the manager runs.

### Services

**Status and health** shows Compose service state and the `/health` response.
**Show logs** tails 120 lines for one service or all services.
**Start** runs `compose up -d --remove-orphans`, prepares TLS again and checks
the verified health endpoint. **Stop** runs `compose stop`; containers,
volumes and images are kept. **Restart** runs `compose restart` and checks
health. Stop and restart interrupt active sessions and signing jobs; the
worker's in-memory PIN is lost and must be entered again after the worker
starts. A stopped worker leaves an in-flight job `Processing`; startup
recovery handles it.

The Services menu never runs `compose down` or removes data. Use **Deployment
→ Uninstall / remove data** for teardown.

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

Select **Deployment → Upgrade from Docker Hub (pinned tag)** when
`SOURCE=hub` in `.sealforge-tui-state`. The TUI queries GitHub Releases for the
latest stable release tag, downloads the release's minisign-signed
`release-metadata.json`, validates its tag/commit/image digests, and redeploys
without asking for digest values.

### How it works

1. Queries the GitHub Releases API for the latest stable release tag.
2. Checks for a pending upgrade recovery marker first. If `UPGRADE_PENDING=true`,
   the TUI offers **Resume upgrade** / **Roll back upgrade** instead of
   starting a new upgrade; this check runs before comparing
   `SEALFORGE_IMAGE_VERSION` with the GitHub release tag, so an interrupted
   upgrade is never reported as "Already up to date". Otherwise, if the
   versions match, the deployment is current and the TUI reports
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
8. Shows the digest differences, requires confirmation, snapshots `.env` and
   state into `.env.previous` and `.sealforge-tui-state.previous`, marks
   `UPGRADE_PENDING=true`, writes the new pin set, pulls the new images and
   redeploys. On success it clears the pending marker and snapshots.
9. If metadata, preflight, pull, TLS preparation, Compose up or the health
   check fails, the pending marker and snapshots remain. Resolve the upgrade
   from **Deployment → Resume upgrade** (re-verifies the signed target
   metadata, pulls, redeploys and checks health) or **Roll back upgrade**
   (restores the previous `.env` and state snapshot byte-for-byte, verifies
   the old pinned images, pulls them if needed and redeploys). Upgrade never
   runs while `INSTALL_STAGE` is not `complete`.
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
| Pull fails | Pending marker and `.env` snapshot remain; choices: Resume upgrade or Roll back upgrade. |
| Compose up fails | Pending marker remains; choices: Resume upgrade or Roll back upgrade. |
| Health check fails | Pending marker remains; stack is left for troubleshooting; choices: Resume upgrade or Roll back upgrade. |
| Upgrade interrupted or host killed | On next open, Deployment offers Resume upgrade / Roll back upgrade; a pending upgrade is checked before "Already up to date". |
| SOURCE != hub | "Upgrade unavailable" — upgrade is only for Hub-source deployments. |
| User cancels at any prompt | No changes to `.env` or the deployment. |

### Local source update

For a `SOURCE=local` deployment, update from a newer verified release bundle
in one menu action: run `sudo sealforge-tui` to open the latest release and
choose **Deployment → Sync deployment files from source and redeploy**. The
sync copies the current Compose files, Dockerfiles, scripts and source into the
deployment directory using the staged copy, preserves `.env`, `certs/`,
`pkcs11/`, `tls/` and `trust/`, then rebuilds the images, redeploys and
verifies health. If the rebuild or deploy fails, `SYNC_PENDING` remains and
**Deployment → Resume deployment** retries the rebuild/redeploy; to roll back,
sync from the previous release checkout again. No manual source or `.env`
editing is required. Sync is hidden while the installation is incomplete or
another operation is pending.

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
restored and verified. If a killed activation leaves `tls/active` missing or
damaged while `tls/previous` is valid, **Status** reports `Recoverable:` and
the TUI offers a one-step rollback to restore the previous pair.

The `tls/` store is included in the encrypted system backup, so a restore
keeps the active certificate. Client trust in the issuing CA remains the
operator's responsibility: install the CA root on browsers, API consumers and
CI runners.

### Changing HTTPS port

`SEALFORGE_HTTPS_PORT` is asked during first install, immediately after the
public FQDN. It is also exposed under **Advanced settings** during first install
and under **Environment settings** on an existing deployment. The TUI
validates the port range (`1`–`65535`) but does not preflight the port — Docker
Compose reports bind conflicts when the host port is already in use.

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
| `<deployment>/.sealforge-tui-state` | Project name, image source, USB and hotplug state, `INSTALL_STAGE`, pending-operation recovery markers and pending restore/backup targets, mode `600`. No secret material (path metadata only). |
| `<deployment>/.env.previous`, `<deployment>/.sealforge-tui-state.previous` | Exact pre-change snapshots for a pending settings apply or upgrade; mode `600`, removed on success or after rollback. |
| `<deployment>/../.sealforge-restore-pending`, `<deployment>/../.sealforge-removing-<name>` | Parent-side markers for an interrupted restore or uninstall directory removal; mode `600`. |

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
5. Deployment files staged next to the target and copied into the deployment
   directory; ownership fixed and group write removed. A `.sealforge-copy-pending`
   marker lets an interrupted copy resume on the next attempt.
6. TLS inputs validated; `init` is required before the first `up` and
   `prepare` renders the generated Nginx configuration. An existing active TLS
   store is kept with a warning on retry instead of failing as already
   initialized. `.env` is written and state is saved at `INSTALL_STAGE=config`.
7. `docker compose config --quiet`, then build or pull.
8. `docker compose up -d --remove-orphans` (Docker enforces the
   `SEALFORGE_HTTPS_PORT` port binding), then up to 120 seconds of `/health`
   polling through the verified TLS probe. On success the stage becomes
   `deployed`.
9. Optional USB hotplug chain installation.
10. **Set up first administrator**: display name, username and a
    twice-entered password, read from the terminal without echo. This step is
    part of installation (and **Deployment → Resume installation** when
    interrupted); there is no separate steady-state menu entry. The read-only
    `setup-status` Web command confirms whether the database already has an
    administrator and a setup marker.
11. First-run summary with the MFA sign-in steps; `INSTALL_STAGE=complete`.

If the stack never becomes healthy, state stays at `config` and the failure
dialog points to **Deployment → Resume installation**. If the administrator
step is aborted, state stays at `deployed`; Resume runs only that step again.
Settings apply, upgrade and sync never mark an installation `complete`.
A failed health check keeps the deployment in place for troubleshooting; use
**Services → Show logs**.

### First administrator and MFA

There is no browser setup form or setup code. The manager creates the first
Local administrator inside the Web container; the password never appears in
arguments, environment variables, logs or files. `setup-admin` refuses a
non-interactive terminal and refuses any database that already has a Local
administrator or a setup marker, including a restored backup. The host TUI
checks `setup-status` before and after the command: `setup-status: complete`
skips the interactive prompt, `setup-status: required` runs it, and a
completed or already-initialized database advances the install stage instead
of failing.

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

## Backups and recovery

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
auto-generated passphrase is shown and must be confirmed as stored before the
backup starts; if the manager or host dies during the backup, the
`BACKUP_PENDING` marker lets **Backups → Clean up the interrupted backup**
restart the stopped services and remove root-owned `.sealforge-*` temporary
files. The passphrase is never stored. The resulting archive is mode `600`.
Copy it off the host and store the passphrase separately; there is no
passphrase reset. **Create** is disabled until `INSTALL_STAGE=complete`.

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
directory before Web starts. The pre-install menu offers it as **Install from
system backup**. For a running installation, select **Backups → Restore to a
new deployment** and choose a separate empty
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
conflict.

A restore writes `RESTORE_PENDING`, `RESTORE_TARGET` and `RESTORE_PROJECT` to
the previous deployment's state plus a parent-side `.sealforge-restore-pending`
marker before starting the helper. If the restore is interrupted or fails,
**Backups → Recover interrupted restore** (or **Recover interrupted restore**
on the pre-install menu) offers either to keep a completed restored deployment
and clear the marker, or to clean up `.sealforge-restore-*` staging, the
candidate `sealforge-restored-*` containers/volumes and the partial target and
restart the previous deployment. After a successful restore, the TUI runs
`setup-status`: when the restored database still needs a first administrator,
the new deployment gets `INSTALL_STAGE=deployed` and **Deployment → Resume
installation** completes that step; otherwise it is `complete`.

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

Uninstall records `UNINSTALL_PENDING=<keep|db|all>` before touching Docker so
an interrupted uninstall resumes with **Deployment → Resume uninstall** using
the same data mode, and clears any other pending-operation markers. Directory
removal happens last: the TUI writes a parent-side `.sealforge-removing-<name>`
marker and, without kept backups, renames the directory to `*.removing` before
deleting it. If directory deletion is interrupted, the next open with the
same `--dir` offers to finish removing it.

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
