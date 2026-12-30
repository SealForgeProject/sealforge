<picture>
  <source media="(prefers-color-scheme: dark)" srcset="src/SealForge.Web/wwwroot/brand/logo-on-dark.svg">
  <img src="src/SealForge.Web/wwwroot/brand/logo-on-light.svg" alt="SealForge" width="330">
</picture>

# Sign code, keep your keys.

[![CI](https://github.com/SealForgeProject/sealforge/actions/workflows/ci.yml/badge.svg)](https://github.com/SealForgeProject/sealforge/actions/workflows/ci.yml)
[![Docker Hub](https://img.shields.io/docker/v/sealforge/web?label=Docker%20Hub&logo=docker&logoColor=white&style=flat-square&labelColor=243033&color=316b73)](https://hub.docker.com/r/sealforge/web)
[![LinkedIn](https://img.shields.io/badge/linkedin-SealForgeProject-0A66C2?logo=linkedin&logoColor=white)](https://www.linkedin.com/company/SealForgeProject)
[![YouTube](https://img.shields.io/badge/youtube-@SealForgeProject-FF0000?logo=youtube&logoColor=white)](https://www.youtube.com/@SealForgeProject)
[![Website](https://img.shields.io/badge/website-getsealforge.com-2f6f4f)](https://getsealforge.com)
[![Releases](https://img.shields.io/badge/releases-download-2f6f4f)](https://github.com/SealForgeProject/sealforge/releases)
[![License](https://img.shields.io/badge/license-Apache%202.0-2f6f4f)](LICENSE)

[Website](https://getsealforge.com) · [Technical docs](docs/README.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

**SealForge** is an open-source, self-hosted code-signing platform for teams and CI/CD pipelines. It uses PKCS#11-compatible USB tokens, smart cards, HSMs, or software providers without exporting private keys. A separate signing worker handles signing, timestamping, and verification; the web UI and REST API manage permissions, jobs, and audit records.

## Quick start — interactive installer

On a **Linux x86_64 or ARM64 host**, open a terminal (or an interactive SSH session) and run:

```bash
sudo bash -c "$(curl -fsSL https://getsealforge.com/install)"
```

This selects the latest **stable** release, never a prerelease. It verifies its signed source bundle,
and opens the **SealForge TUI** to install, configure, resume interrupted
operations, inspect, update, or uninstall the Docker Compose deployment. Requires `python3`, `curl`, `sudo`,
and an interactive Linux terminal; the TUI checks Docker/Compose prerequisites
and can install supported packages. USB hotplug also requires host `systemd`
and `udev`. See the
[physical USB token note](docs/operator/installation.md#physical-usb-token) for host
`pcscd` and reader visibility. A bootstrap SHA-256 check is recommended; see
[installation](docs/operator/installation.md).

**Trust note:** The bootstrap itself runs with root privileges. The downloaded
release bundle is verified against its signed manifest; independently verify
the bootstrap SHA-256 for stronger first-script provenance.

### Advanced: build from a Git checkout

`--source local` builds from the source tree that contains the TUI. The
installer does not run `git clone` itself; with the command above it builds
from the verified release bundle. To build from Git instead:

```bash
git clone https://github.com/SealForgeProject/sealforge.git
cd sealforge
git checkout "$(git describe --tags --abbrev=0)"
sudo bash tui/sealforge-tui.sh --source local --dir /opt/sealforge
```

Checkout a signed release tag and verify it before running. This path trusts
the checkout and does not verify the release manifest. Base images are still
pulled with `docker compose build --pull`, so it is not fully offline unless
they are mirrored.

## System requirements

- Linux `x86_64` or `arm64` with Docker Engine 24+ and Docker Compose 2.24.4+.
- RAM: minimum **4 GB** for the default 1 GiB upload limit; recommended
  **8 GB**. Add at least 1 GB minimum (2 GB recommended) for every additional
  1 GiB of upload limit.
- Free storage for the uploaded artifact, processing workspace and signed
  output. Processing needs roughly twice the artifact size plus overhead.
- The signing service is memory-capped and does not swap. An exceeded limit
  interrupts the job; the worker recovers or closes it on restart. The TUI
  derives the cap from the upload limit and raises it when the upload limit
  grows.

## Features

- **PKCS#11 signing:** USB tokens, smart cards, HSMs, or software modules; keys stay with the provider.
- **Certificate permissions:** explicitly authorize users or API clients to use enrolled certificates.
- **REST API and web UI:** submit jobs, track status, and download verified signed artifacts.
- **Isolated Jsign worker:** signing, timestamping, verification, and auditable operations.
- **VSTO / ClickOnce add-in signing:** re-sign the manifests of a VSTO add-in bundle (`.vsto.zip`) with an RSA token certificate.
- **Docker Compose:** HTTPS proxy, web app, worker, PostgreSQL, and optional USB sidecar.

Supported artifacts: `.exe`, `.dll`, `.msi`, `.nupkg`, and `.vsto.zip` ([VSTO / ClickOnce](docs/operator/vsto-signing.md) manifest bundles). The worker and any external PKCS#11 library must match the Linux host architecture. See the [architecture](docs/developer/architecture.md) and [security model](docs/developer/security-model.md) for implementation boundaries and current limitations.

## For developers

The source is built with **.NET 10**. Docker is needed for PostgreSQL-backed integration tests and the complete release-validation suite; SoftHSM is available for development fixtures. Software-token tests do not prove compatibility with a physical token.

- [Development and debugging](docs/developer/development.md)
- [Testing and CI](docs/developer/testing.md)
- [REST API reference](docs/developer/api.md)
- [Architecture](docs/developer/architecture.md)
- [Contributing](CONTRIBUTING.md)
- [Command-line client](https://github.com/SealForgeProject/cli) — `sealforge` .NET tool, standalone binaries, and MSBuild integration. CLI 1.x supports Server 1.x over `/api/v1` ([compatibility](https://github.com/SealForgeProject/cli/blob/main/docs/compatibility.md))

## Documentation

- [Installation](docs/operator/installation.md)
- [TUI installer and management](docs/operator/tui-installer.md)
- [Deployment details and hardware tokens](docs/operator/deployment-docker-compose.md)
- [Operations](docs/operator/operations.md) · [VSTO / ClickOnce signing](docs/operator/vsto-signing.md) · [Release trust](docs/developer/security-model.md#release-integrity) · [All technical docs](docs/README.md)

For product information and user-facing guides, visit **[getsealforge.com](https://getsealforge.com)**. This repository is the developer hub.

## Security and license

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md); do not open public security issues. Licensed under [Apache 2.0](LICENSE), with [third-party notices](THIRD_PARTY_NOTICES.md) and [SBOM](THIRD-PARTY-SBOM.md).
