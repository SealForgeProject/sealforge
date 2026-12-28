# CA Trust Store Guide

This document describes how the dedicated one-shot CA init container adds
operator-approved CA certificates to the read-only trust store consumed by the
SealForge worker.

## Purpose and Boundary

The root-only `sealforge-worker-ca-init` service imports the mounted CA
certificates and exits successfully before Compose starts the long-running
worker. The resulting named volume is available to the operating system,
installed trust-store hooks, the Java runtime when its Debian hook is present,
and tools that use those stores. The worker starts directly as UID/GID
`1654:1654` and never performs trust maintenance.

This mount is **not** a private-key store and does not provide the code-signing
certificate chain to Jsign. Every certificate imported from `trust/tls/` becomes
a TLS, LDAP and Java trust anchor; it is never used for artifact verification.
The worker mounts the generated `ca-store` volume for TLS/LDAP and mounts a
separate `code-signing-store` volume for artifact verification. Write access to
either host directory is security-sensitive even though CA certificates are
public material.

The image already contains the .NET SDK code-signing and timestamp root stores
at a stable path, so a normal deployment needs no extra code-signing root.
Operator anchors go in `trust/code-signing/`; they are added to the isolated
verification bundles only. A CA needed by both sides must be copied into both
directories. The importer never reads `trust/*.crt`; a certificate at the trust
root is ignored.

Jsign can download missing intermediate certificates, but Authenticode
verification fails closed if the root is not trusted (for example, a GlobalSign
EV certificate needs the GlobalSign Code Signing Root R45; the SDK bundle
already carries it).

## Directory Structure

Place one PEM-encoded X.509 certificate in each `.crt` file:

```text
sealforge-deployment/
└── trust/
    ├── tls/
    │   ├── organization-root-ca.crt
    │   └── organization-issuing-ca.crt
    └── code-signing/
        └── timestamp-service-ca.crt
```

Both directories must exist; an empty directory is valid. Files directly under
`trust/` are ignored, and a certificate is never promoted from one purpose to
the other.

Inspect each certificate before deployment and make the public CA input
readable by the capability-free init container:

```bash
mkdir -p trust/tls trust/code-signing
chmod 0755 trust trust/tls trust/code-signing
chmod 0644 trust/tls/*.crt trust/code-signing/*.crt
openssl x509 -in trust/tls/organization-root-ca.crt \
  -noout -subject -issuer -fingerprint -sha256
```

## Accepted Input

The current container import path reliably supports:

- PEM-encoded X.509 CA certificates
- a `.crt` filename extension
- exactly one certificate per file

Important implementation details:

- The init script scans only `*.crt` files in `trust/tls/` and
  `trust/code-signing/`. Files with a `.pem` extension are rejected with a
  warning — Debian's `update-ca-certificates` processes only files ending in
  `.crt` in its configured local certificate directory. Rename a
  single-certificate PEM file to `.crt` before mounting it.
- Each `.crt` file is validated as a complete PEM envelope and as an X.509
  payload with `openssl x509 -noout` before import. Files that fail validation
  (DER, PKCS#7, private keys, multi-certificate bundles, trailing payloads) are
  rejected without printing their contents.
- Validation is transactional: if any candidate in either directory is
  rejected, the init container exits with a non-zero code without changing any
  generated store, and Compose does not start the worker.
- The managed stores have a flat-file contract; if an unexpected directory is
  found inside `sealforge-local/`, the import stops with an error to prevent
  data loss. After validation passes, stale `sealforge-local/` anchors and
  `sealforge-*.pem` links from previous runs are cleaned; removed or replaced
  certificates do not persist on the next run.

Do not place private keys, PKCS#12 files, token certificates containing private
material, or unrelated secrets in either directory.

## Docker Compose Mount

`docker-compose.yml` allows the host directory to be overridden while keeping
the container paths fixed:

```yaml
sealforge-worker-ca-init:
  volumes:
    - ${TRUST_DIR:-./trust}/tls:/etc/ssl/certs/sealforge/tls:ro
    - ${TRUST_DIR:-./trust}/code-signing:/etc/ssl/certs/sealforge/code-signing:ro
    - ca-store:/etc/ssl/certs
    - code-signing-store:/var/lib/sealforge/code-signing

sealforge-worker-jsign:
  volumes:
    - ca-store:/etc/ssl/certs:ro
    - code-signing-store:/var/lib/sealforge/code-signing:ro
    - code-signing-store:/etc/pki/ca-trust/extracted/pem:ro
```

Only the one-shot init container mounts the operator input directories. Web and
the worker mount the generated `ca-store` volume read-only; only the worker
mounts `code-signing-store`. nginx, postgres and the dedicated pcscd sidecar do
not need either store. Web also sets
`LDAPTLS_CACERT=/etc/ssl/certs/ca-certificates.crt` because libldap does not
use OpenSSL's default CA path automatically. The code-signing store is never
added to that path, so a code-signing root cannot become an LDAP TLS anchor.

## One-Shot CA Import

Compose runs `/usr/local/bin/sealforge-import-trust.sh` as the actual entrypoint
of `sealforge-worker-ca-init`. The service runs as root because it must manage
`/etc/ssl/certs`, run distribution trust-store hooks, and own the generated
volume; it carries `cap_drop: ALL`, `no-new-privileges:true`, and
`network_mode: none`. Its ephemeral root filesystem remains writable because
`update-ca-certificates` runs distribution hooks (including the Java `cacerts`
store); the long-running worker and the pcscd sidecar remain read-only.

The script:

1. Scans the read-only `.../sealforge/tls/` and `.../sealforge/code-signing/`
   inputs for `.crt` files only (`.pem` files are rejected with a warning).
2. Validates the complete PEM envelope and the X.509 payload; stages each
   accepted file outside the shared volume as a non-executable (0644) snapshot.
   Every later step reads only that snapshot, so a host file changed during the
   import cannot be installed without validation.
3. Exits without changing any store if any candidate is rejected; otherwise
   cleans stale managed anchors and `sealforge-*.pem` links inside
   `/etc/ssl/certs/sealforge-local/`.
4. Installs the validated TLS set into `/etc/ssl/certs/sealforge-local/` in the
   shared volume, using a `sealforge-` prefix and mode `0644`.
5. Runs the following command even when the approved TLS set is empty. This
   removes revoked/withdrawn anchors and rebuilds
   `/etc/ssl/certs/ca-certificates.crt` plus the installed distribution hooks.

   ```bash
   update-ca-certificates --fresh \
     --localcertsdir /etc/ssl/certs/sealforge-local \
     --etccertsdir /etc/ssl/certs
   ```

6. Reconciles only `debian:sealforge-*` aliases in Java `cacerts` from the
   current `sealforge-*.pem` links. The distribution Java hook does not scan
   SealForge's nonstandard shared-volume directory. Import failure stops startup.
7. Builds the isolated verification bundles in
   `/var/lib/sealforge/code-signing/`:
   - `objsign-ca-bundle.pem` = built-in SDK `codesignctl.pem` + `trust/code-signing/*.crt`
   - `timestamp-ca-bundle.pem` = built-in SDK `timestampctl.pem` + `trust/code-signing/*.crt`

   The two bundles differ only in their built-in SDK root set. Operator anchors
   from `trust/code-signing/` are added to both by design, so one operator root
   can validate both the signer and the timestamp chain. The worker mounts the
   directory read-only at `/var/lib/sealforge/code-signing` and at the NuGet
   system path `/etc/pki/ca-trust/extracted/pem`.
8. Exits. Compose starts the worker only after `service_completed_successfully`.

Keeping custom anchors in the shared volume is important: symlinks must resolve
inside the separate worker container, not into the init container's ephemeral
root filesystem. The worker mount is read-only. Docker cannot express a
portable per-mount `noexec` option for named volumes, so imported regular files
are non-executable (`0644`) and the worker also has a read-only root filesystem,
no capabilities, and `no-new-privileges:true`.

## Apply Trust Changes

`trust/tls/` and `trust/code-signing/` are the only operator inputs. The
one-shot importer validates them and rebuilds `ca-store` and
`code-signing-store`; Web and the worker consume those generated volumes. This
is the permanent fan-out path. Do not mount the trust directories directly into
Web or the worker, and do not mount `code-signing-store` into Web.

Validate every new certificate, rerun the importer, then recreate Web and the
worker so a running process cannot keep an old CA bundle in memory:

```bash
docker compose -p sealforge -f docker-compose.yml -f docker-compose.usb.yml \
  run --rm --no-deps sealforge-worker-ca-init
docker compose -p sealforge -f docker-compose.yml -f docker-compose.usb.yml \
  up -d --no-build sealforge-web sealforge-worker-jsign
```

Web declares the importer as a `service_completed_successfully` dependency,
so a normal Web recreate also waits for the import to finish. Restarting a
container alone does **not** re-import a changed trust set. The importer cleans
stale managed anchors and rebuilds the bundles even when no approved `.crt`
files remain, so certificate removal is applied without deleting the named
volume. An empty selected `TRUST_DIR` therefore intentionally removes all
custom SealForge anchors; verify the resolved host path before rerunning the
importer.

A file watcher that trusts any newly dropped `.crt` automatically is not the
default: CA changes are security-sensitive and should remain an explicit
operator action. If a site wants an OS-level path unit, it must run the same
validated importer, not copy files directly into `ca-store`.

## Verify the Import

First confirm the generated, read-only copy is present without printing its
encoded body:

```bash
docker compose exec sealforge-worker-jsign \
  openssl x509 -in /etc/ssl/certs/sealforge-local/sealforge-organization-root-ca.crt \
  -noout -subject -issuer -fingerprint -sha256
```

Then verify a mounted root certificate against the rebuilt CA bundle:

```bash
docker compose exec sealforge-worker-jsign \
  openssl verify \
  -CAfile /etc/ssl/certs/ca-certificates.crt \
  /etc/ssl/certs/sealforge-local/sealforge-organization-root-ca.crt
```

Verify that Java clients also trust the managed anchor:

```bash
docker compose exec sealforge-worker-jsign \
  keytool -list -cacerts -storepass changeit \
  -alias debian:sealforge-organization-root-ca.pem
```

Confirm the isolated verification bundles exist and stay non-executable:

```bash
docker compose exec sealforge-worker-jsign sh -c '
  for bundle in \
    /var/lib/sealforge/code-signing/objsign-ca-bundle.pem \
    /var/lib/sealforge/code-signing/timestamp-ca-bundle.pem; do
    test -s "$bundle" && stat -c "%a %n" "$bundle"
  done'
```

The TLS store must not contain a code-signing-only root, and the verification
bundles must not contain TLS-only roots. The runtime contract test
`tests/ci/verify-ca-import.sh` checks both directions.

For an issuing/intermediate CA, mount its root as a separate `.crt` file and
verify a representative leaf certificate with the complete intended chain.
`openssl verify` expects X.509 certificate input; verifying signed EXE, DLL,
MSI, NUPKG, or VSTO `.vsto.zip` artifacts is not this command's job — use the
next section for those.

## Artifact Verification

The EXE/DLL/MSI signing path uses the isolated `objsign-ca-bundle.pem` for the
signer chain and `timestamp-ca-bundle.pem` for the timestamp chain. It fails
closed on an unsigned artifact, an untrusted signer, an untrusted timestamp
signer, a missing timestamp, or a verifier execution error.

VSTO `.vsto.zip` bundles use the worker's own ClickOnce verifier against the
same two bundles; see [VSTO / ClickOnce manifest signing](vsto-signing.md) and
the section below.

For EXE, DLL, and MSI artifacts, the worker uses the equivalent of the
following command (including the mandatory expected-signer fingerprint flag):

```bash
EXPECTED_SIGNER_SHA256='<64-character SHA-256 fingerprint of the permission certificate>'
ARTIFACT_PATH='/var/lib/sealforge/artifacts/<artifact>'
docker compose exec sealforge-worker-jsign \
  osslsigncode verify \
  -require-leaf-hash "sha256:$EXPECTED_SIGNER_SHA256" \
  -in "$ARTIFACT_PATH" \
  -CAfile /var/lib/sealforge/code-signing/objsign-ca-bundle.pem \
  -TSA-CAfile /var/lib/sealforge/code-signing/timestamp-ca-bundle.pem
```

Both the signer certificate chain and the RFC 3161 timestamp chain must verify
successfully. The worker does not use `-ignore-timestamp`, and it rejects
output that does not explicitly report successful signer and timestamp
verification.

For NuGet packages, the worker invokes the equivalent of the following command.
The worker mounts `code-signing-store` at the NuGet system code-signing path,
so the verifier uses the built-in SDK code-signing roots plus
`trust/code-signing/`. After the SDK accepts the package signature, the worker
parses `.signature.p7s`, decodes the RFC 3161 token, verifies it over the
package signer signature, and builds the TSA chain against
`timestamp-ca-bundle.pem` with custom-root trust. The SDK timestamp roots are
therefore not the timestamp policy for NuGet packages; the operator bundle is.

```bash
EXPECTED_SIGNER_SHA256='<64-character SHA-256 fingerprint of the permission certificate>'
ARTIFACT_PATH='/var/lib/sealforge/artifacts/<artifact.nupkg>'
docker compose exec sealforge-worker-jsign \
  dotnet nuget verify --all "$ARTIFACT_PATH" --certificate-fingerprint "$EXPECTED_SIGNER_SHA256"
```

`--all` keeps verification comprehensive; `--certificate-fingerprint` constrains
the expected signer. The worker rejects a missing or malformed fingerprint
before running the tool; if a different signer is found during verification,
the job fails. After `dotnet nuget verify` succeeds, the worker parses
`.signature.p7s` and requires the RFC 3161 timestamp unsigned attribute
(`1.2.840.113549.1.9.16.2.14`). A package without that attribute fails with
`TIMESTAMP_UNTRUSTED`, because NuGet's CLI otherwise accepts an untimestamped
package. Revocation status is not enforced by either verifier in this release;
see the residual-risk notes in `docs/developer/security-model.md`.

Substitute the placeholders with the real permission certificate and artifact
path; do not run the commands with the fingerprint option removed.

These commands are the diagnostic equivalents of the worker behavior; do not
skip the mandatory expected-signer fingerprint flags the worker enforces. Do
not treat a manually copied output artifact as evidence of success; the job
must reach the `ReadyForDownload` state before it is eligible for download.

## Security Rules

- Restrict host write access to `trust/tls/` and `trust/code-signing/` to
  deployment administrators. A CA needed by both purposes must be reviewed and
  copied into both directories; never merge the stores to save a step.
- Keep both generated stores read-only in the worker. Never run the worker or
  the pcscd sidecar with `privileged: true`; physical USB access uses the
  dedicated least-privilege sidecar described in the deployment guide.
- Inspect the certificate's subject, issuer, validity, fingerprint, and purpose
  before import. A malicious or overly broad root can corrupt trust decisions
  inside the worker.
- Private/enterprise CAs are a valid production option when they are managed
  and distributed to the required clients/services; they are not limited to
  test environments.
- After removing or changing a certificate, rerun the one-shot importer,
  restart the worker, and repeat the import verification.


## VSTO / ClickOnce verification

VSTO `.vsto.zip` bundles do not add a separate trust store. The worker verifies
the manifest signer chain against the code-signing bundle and each RFC 3161
timestamp-authority chain against the separate timestamp bundle, exactly like
other signed artifacts. For Outlook to trust the signed add-in, the token
certificate's chain must also be trusted on the target Windows clients (public
CA root, or an enterprise-root/Trusted Publisher deployment). See
[VSTO / ClickOnce manifest signing](vsto-signing.md) for bundle requirements
and the Windows client trust steps.
