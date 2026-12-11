# SealForge Worker (Jsign)

SealForge signing worker: Jsign, OpenSC and PKCS#11 token access.

## Overview

This image runs the isolated SealForge signing worker. It executes signing and
signature verification through Jsign, discovers PKCS#11 providers, reports
token status, and uses a physical USB token or HSM only through the
operator-supplied PKCS#11 module.

The worker never receives signing keys directly. Key material stays inside the
configured PKCS#11 provider. PIN handling uses a browser-encrypted envelope and
a short-lived RAM lease; no plaintext PIN file is used.

## What this image does

- Runs as the non-root application UID (`1654`) with a read-only root
  filesystem in the reference Compose configuration.
- Publishes no public port. Its status API listens on internal port `8081` and
  is reachable only on the private Compose network.
- Never receives a USB device mapping. Physical tokens are reached through the
  network-isolated pcscd sidecar over a read-only shared Unix socket.
- Bundles Jsign with a pinned version, OpenSC as the vendor-neutral PKCS#11
  module, pcsc-lite, and `libccid`. No vendor PKCS#11 middleware is bundled;
  the operator mounts it read-only at `/usr/lib/pkcs11`.
- Is reused unchanged for the one-shot CA import, secret bootstrap, and pcscd
  sidecar services. Those services use the same tag and digest as the worker.

## Version and platform policy

- Tags follow `vMAJOR.MINOR.PATCH[-prerelease]`.
- Prerelease tags never update `latest`. Stable releases may publish `latest`;
  production deployments never use it.
- Production references pin both the release tag and the SHA-256 index digest,
  for example `docker.io/sealforge/worker-jsign:<version>@sha256:<digest>`.
- Release image indexes include `linux/amd64` and `linux/arm64`. Deploy the
  platform that the release register records for the selected tag; the
  preflight rejects a host whose platform is not in that index. The mounted
  PKCS#11 module must match the host architecture.

## Relationship to the other SealForge image

This image is one of two images published for a release:

| Image | Role |
|-------|------|
| `docker.io/sealforge/web` | Web application and REST API |
| `docker.io/sealforge/worker-jsign` | This image: signing worker and token access |

Both must come from the same release tag. The web image orchestrates jobs;
this image performs signing and verification. The reverse proxy is the
unmodified Docker Official Nginx image pinned by tag and index digest in the
base Compose file; it is not a SealForge release image.

## Security and license

The worker is non-root, drops all Linux capabilities, runs without a network
publish, and has no USB device access of its own. Vendor middleware is mounted
read-only only in this container. The isolated pcscd sidecar is the only
service that receives USB character devices, and it has no network namespace,
no secrets, and no capabilities.

SealForge is licensed under the Apache License 2.0. Third-party notices,
including the bundled Jsign license, are included in the image at
`/usr/share/doc/sealforge/`.

## Links

- Website: <https://getsealforge.com>
- Project home: <https://github.com/SealForgeProject>
- Application source: <https://github.com/SealForgeProject/sealforge>
- Website source: <https://github.com/SealForgeProject/site>
- Docker Hub: <https://hub.docker.com/u/sealforge>
- Deployment guide: <https://github.com/SealForgeProject/sealforge/blob/main/docs/operator/deployment-docker-compose.md>
