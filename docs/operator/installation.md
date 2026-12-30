# Installation

The SealForge TUI is the single installer and deployment manager. It installs,
configures, updates, inspects and uninstalls the Docker Compose stack.

## System requirements

- Linux `x86_64` or `arm64` with Docker Engine 24+ and Compose 2.24.4+.
- RAM: minimum **4 GB** for the default 1 GiB upload limit; recommended
  **8 GB**. Add at least 1 GB minimum (2 GB recommended) for every additional
  1 GiB of upload limit.
- Free storage for the uploaded artifact, processing workspace and signed
  output. Processing needs roughly twice the artifact size plus overhead.
- The signing service is memory-capped and does not swap. An exceeded limit
  interrupts the job; the worker recovers or closes it on restart. The TUI
  derives the cap from the upload limit and raises it when the upload limit
  grows.

## Quick install

This selects the latest **stable** GitHub Release, never a prerelease, and
starts that release's TUI bootstrap:

```bash
sudo bash -c "$(curl -fsSL https://getsealforge.com/install)"
```

Do not pipe the installer into `sudo` on Ubuntu. `sudo`'s PTY leaves
whiptail without a usable terminal stdin, so arrow keys and confirmation stop
working. The command above passes the script as an argument instead.

`getsealforge.com/install` downloads the latest stable release's `bootstrap.sh`
from GitHub. The bootstrap then downloads the same release's source bundle,
verifies its minisign-signed manifest and every bundled file, installs the
persistent launcher, and opens the TUI. It does not clone or execute the moving
`main` branch. The TUI needs an interactive Linux terminal (SSH must use `-t`).

The first run installs `/usr/local/bin/sealforge-tui`. Later runs need no curl
command:

```bash
sudo sealforge-tui
```

Every run checks the latest stable release. Verified releases are cached under
`/var/cache/sealforge/tui/`, and the newest two are kept. If GitHub cannot be
reached, the newest verified cached release runs with a warning; with no cache
the launcher stops. Removing a deployment does not remove the command; delete
`/usr/local/bin/sealforge-tui` manually to remove it.

### Recommended bootstrap hash check

For an additional check on the bootstrap before executing it, resolve the
latest release's tag and compare the downloaded file with the independently
recorded SHA-256 from the release operator:

```bash
release_tag="$(python3 -c 'import json,urllib.request; print(json.load(urllib.request.urlopen("https://api.github.com/repos/SealForgeProject/sealforge/releases/latest"))["tag_name"])')"
curl -fsSL "https://github.com/SealForgeProject/sealforge/releases/download/${release_tag}/bootstrap.sh" -o bootstrap.sh
printf '%s  %s\n' '<bootstrap SHA-256 from the independent release record>' bootstrap.sh | sha256sum --check --strict
sudo bash ./bootstrap.sh
```

The signed manifest protects the downloaded release bundle after bootstrap
starts. The optional bootstrap hash check protects the first script itself;
the expected value must come from a channel independent of that download.

## What the TUI configures

The wizard uses digest-pinned Docker Hub images by default; local source builds
are available explicitly for development or air-gapped hosts. It also configures
generated database credentials, the public URL, an optional PEM certificate
(or a generated self-signed one), USB token access and hotplug, and deployment
settings. USB hotplug requires host `systemd` and `udev`. HTTPS is always
enabled. The TUI initializes the host TLS store before the first start and
prepares its generated Nginx configuration before every start or restore. A TUI
deployment can replace the certificate at any time from the **TLS certificate**
menu, including a CSR flow for an external CA; clients must trust the issuing
CA, and that trust is the operator's responsibility.

The TUI organizes management into Deployment, Environment settings, TLS
certificate, Services, USB token / hotplug and Backups menus. An interrupted
install, update, sync, backup, restore or uninstall leaves a recovery marker
and offers a clean resume or rollback from the same object menu; see the
[TUI guide](tui-installer.md#recovery-for-interrupted-operations).

The proxy is the stock Docker Official Nginx image pinned by tag and index
digest in the base Compose file. The Docker Hub release path reads the release
tag and Web/Worker image digests from the release's minisign-signed
`release-metadata.json`; the official Nginx pin is updated through a new
verified release bundle or installer.

After the stack starts, complete administrator setup, configure the PKCS#11
provider and timestamp authority, enroll the token and certificates, then
grant a Signing Permission. Certificate renewal and physical-token replacement
use **Admin → Tokens → Migrate**; see the [operations
guide](operations.md#certificate-renewal-and-token-replacement). See also the
[TUI guide](tui-installer.md), [deployment
guide](deployment-docker-compose.md), and [operations guide](operations.md).

## Physical USB token

The current version supports one active token. Only the active token is used
for status and signing; SealForge never falls back to another configured or
attached token.

The host's own `pcscd` can hold the reader, so the worker may see `0` readers
even when the token is attached. The TUI **USB token / hotplug** menu shows
host `pcscd.service` and `pcscd.socket` state, can stop and restore them after
explicit confirmation, and reports the visible PC/SC reader count after a
sidecar restart. A `0 readers` diagnostic means no reader is visible to the
worker; check USB passthrough and the host `pcscd` state before rescanning.
See the [TUI guide](tui-installer.md#usb-token--hotplug) and the [deployment
guide](deployment-docker-compose.md#physical-usb-token-passthrough).

## Manual Docker Compose

Manual Compose is available for operators who do not want the TUI. Prepare a
trusted release bundle or checkout, run the host TLS helper's explicit `init`
once, configure production credentials, run `prepare`, then use the
[Docker Compose deployment guide](deployment-docker-compose.md).
The production overlay requires a release tag and the Web and Worker image
digests; the official Nginx image stays pinned in the base Compose file. The
USB overlay enables physical token access.
