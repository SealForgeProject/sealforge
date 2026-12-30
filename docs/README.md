# SealForge documentation

**Sign code, keep your keys.** SealForge is an auditable PKCS#11 code-signing
infrastructure that operates with explicit certificate-use permissions.

End-user product information, downloads, and user guides live on
[getsealforge.com](https://getsealforge.com). This directory is the technical
reference for operators, integrators, and developers.

## Operator guides

- [Installation](operator/installation.md) — One-command TUI installer and manual
  Docker Compose option.
- [Terminal TUI installer](operator/tui-installer.md) — Install, resume,
  configure, update, inspect status/logs, manage TLS certificates, and
  uninstall over SSH.
- [Docker Compose deployment](operator/deployment-docker-compose.md) — Manual
  production deployment, TLS, PostgreSQL, secrets, image pinning, USB token and
  PKCS#11 configuration.
- [Operations](operator/operations.md) — Health checks, backup/restore,
  uninstall, admin recovery, and troubleshooting.
- [Release integrity](developer/security-model.md#release-integrity) — Signed
  TUI bundle, tag-triggered release workflow, key rotation, and digest pinning.
- [Physical token end-to-end test](operator/physical-token-smoke-test.md) — Real
  API/Worker flow; not counted as passing without physical hardware.
- [CA trust store](operator/trust-store.md) — Providing and importing CA
  certificates.
- [VSTO / ClickOnce manifest signing](operator/vsto-signing.md) — Bundle
  layout, RSA/timestamp requirements, and Windows trusted-publisher setup.
- [PIN protection and lifecycle](operator/pin-protection.md) — Browser-side
  encryption, one-job/session/restart PIN lifetime, encrypted storage, and
  short-lived RAM lease.

## Developer guides

- [Local development](developer/development.md) — Build, debug, SoftHSM
  fixtures, and development troubleshooting.
- [Tests](developer/testing.md) — Unit, PostgreSQL integration, security,
  regression, and SoftHSM coverage.
- [Architecture](developer/architecture.md) — Components, data flow, and current
  limitations.
- [Security model](developer/security-model.md) — Authorization boundaries,
  ownership, MFA, PIN, hardening, and trust boundaries.
- [API reference](developer/api.md) — Explicit `assignmentId`, job states,
  owner-only download.

## Quick links

- [Main README](../README.md)
- [Contributing](../CONTRIBUTING.md)
- [Security policy](../SECURITY.md)
- [Main Compose file](../docker-compose.yml)
- [Nginx configuration](../deploy/nginx/conf.d/default.conf)
