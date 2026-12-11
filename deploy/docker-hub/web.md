# SealForge Web

SealForge web application and REST API for PKCS#11 code signing.

## Overview

This image runs the SealForge web application: the Admin UI, the REST API,
job orchestration, authentication, authorization, audit recording, and
artifact storage. It does not hold signing keys and never accesses a PKCS#11
token or the TLS private key.

Signing requests are authorized through explicit Signing Permissions. A request
must select a permitted certificate; missing, disabled, stale, or unauthorized
assignments are rejected. Signed artifacts are offered for download only after
timestamping and signature verification.

## What this image does

- Serves the Admin UI and REST API on internal port `8080`.
- Runs as the non-root application UID (`1654`) with all Linux capabilities
  dropped by the reference Compose configuration.
- Connects to PostgreSQL and to the signing worker over the private Compose
  network. No public port is published; the reverse proxy is the entry point.
- Reads the provisioned internal API secret from the shared `app-secrets`
  volume and the SecretProtector key from the Web-only `web-secrets` volume.
  It writes artifacts to its volume and never mounts PKCS#11 middleware,
  Jsign, or token PIN material.
- Keeps the ASP.NET DataProtection key ring on the web-only
  `dataprotection-keys` volume so cookie and antiforgery keys survive container
  recreation. The worker and reverse proxy never mount it.

## Version and platform policy

- Tags follow `vMAJOR.MINOR.PATCH[-prerelease]`.
- Prerelease tags never update `latest`. Stable releases may publish `latest`;
  production deployments never use it.
- Production references pin both the release tag and the SHA-256 index digest
  from the protected release register, for example
  `docker.io/sealforge/web:<version>@sha256:<digest>`.
- Release image indexes include `linux/amd64` and `linux/arm64`. Deploy the
  platform that the release register records for the selected tag; the
  preflight rejects a host whose platform is not in that index. The mounted
  PKCS#11 module must match the host architecture.

## Relationship to the other SealForge image

This image is one of two images published for a release:

| Image | Role |
|-------|------|
| `docker.io/sealforge/web` | This image: web application and REST API |
| `docker.io/sealforge/worker-jsign` | Isolated signing worker and token access |

Both must come from the same release tag. The worker image is also used
for the one-shot CA import, secret bootstrap, and pcscd sidecar services.

The reverse proxy is the unmodified Docker Official Nginx image pinned by tag
and index digest in the base Compose file; it is not a SealForge release image.

## Security and license

Private key material stays inside the operator's PKCS#11 provider. No vendor
PKCS#11 middleware is bundled. The container runs as a non-root user and the
reference Compose stack drops all capabilities, forbids privilege escalation,
and does not publish a public port for the web, worker, or database services.

No registry credential or secret is embedded in the image. Provision real
database credentials at deployment time. TLS is terminated by the proxy from
a host-managed store; this image never receives TLS key material.

SealForge is licensed under the Apache License 2.0. Third-party notices are
included in the image at `/usr/share/doc/sealforge/`.

## Links

- Website: <https://getsealforge.com>
- Project home: <https://github.com/SealForgeProject>
- Application source: <https://github.com/SealForgeProject/sealforge>
- Website source: <https://github.com/SealForgeProject/site>
- Docker Hub: <https://hub.docker.com/u/sealforge>
- Deployment guide: <https://github.com/SealForgeProject/sealforge/blob/main/docs/operator/deployment-docker-compose.md>
