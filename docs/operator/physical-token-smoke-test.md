# Physical-token end-to-end test

A physical SafeNet or other PKCS#11 token test is not a SoftHSM test. When no
physical token is attached to the host, report physical E2E as **not performed**;
a successful simulation does not replace it.

## Prerequisites

- Web + Worker + PostgreSQL and USB/pcscd deployment running on a Linux host.
- An enrolled physical token and complete certificate inventory in Admin → Tokens.
- Completed browser-encrypted PIN provisioning. The script requests no PIN,
  creates no PIN ENV/file path, and sends no direct Jsign command to the token.
- An API Client explicitly authorized for the relevant certificate in Admin →
  Signing Permissions, with `submit`, `status`, and `download` scopes.
- Timestamp URL on the token in Admin → Tokens → Details; the required vendor
  `.so` is available through a read-only deployment mount and selected through
  the UI.
- `python3` and `osslsigncode` on the test machine; HTTPS and signing/TSA trust roots.

For PIN-free connectivity/hardening diagnostics, first use
`bash tests/ci/smoke-test-usb-token.sh`. These diagnostics prove neither signing
permission nor signing success.

## Actual API/Worker flow

Do not put the API credential in shell arguments or ENV. Prepare a regular file
owned by your user, with owner-only access, no group/other permissions, and exactly
one credential prefixed with `sf_`. This file is **not a PIN**. Keep credentials
out of chat/logs. Obtain the permission ID from the UI or
`GET /api/v1/signing-permissions`.

```bash
ASSIGNMENT_ID='<permission-uuid>'
bash tests/ci/smoke-test-physical-token.sh \
  --base-url https://sealforge.example.com \
  --assignment-id "$ASSIGNMENT_ID" \
  --api-key-file /secure/path/client.key \
  --test-file /path/unsigned.exe \
  --ca-file /path/https-ca.pem \
  --signing-ca-file /path/signing-and-tsa-ca.pem
```

Fill the placeholder with the exact canonical UUID. If trusted public
HTTPS/signing CAs are already in the system store, the corresponding CA argument
can be omitted; no TLS-verification bypass option exists. `--base-url` must be an
HTTPS origin without credentials, path/query/fragment. `--assignment-id` is the
full canonical UUID shown in Signing Permissions. `--test-file` is at most
16 MiB, has an EXE/DLL extension, and uses a safe filename. `--timeout` sets a
1–900 second job wait, default 180. Use `--help` for parameters.

The script:

1. Validates credential-file owner/mode and the explicit assignment UUID, then
   accepts only a usable permission owned by this client from
   `GET /api/v1/signing-permissions`.
2. Uploads the artifact to the actual API with explicit `assignmentId`.
3. Tracks queue → Worker → exact native target/key match → Jsign → mandatory
   timestamp → verification within a bounded wait.
4. Downloads only a `ReadyForDownload` job using the same API Client and runs
   independent `osslsigncode verify`.
5. Removes temporary test output. It does not start/stop the stack, reconfigure
   the token, or retry failed signing.

The script accepts EXE/DLL test samples only. MSI/NUPKG coverage is separately
exercised by automated SoftHSM regression tests. The operator must verify the
physical token's identity and the host to which it is attached.

## Negative acceptance checks

A different API Client must receive 404 when querying/downloading the same job.
Missing or unauthorized assignments must reject new jobs. Revoking a permission
for a prepared queued test job must make the Worker finish it with
`SIGNING_PERMISSION_DENIED` before private-key access. Automated
integration/security tests also cover these checks; do not modify production
permissions arbitrarily for testing.

On failure, inspect ErrorCode in Admin Jobs and audit records. PIN/key failures
are not automatically retried: follow encrypted PIN provisioning, soft-lock
re-enable, and fresh-MFA procedures. Existing installations must follow the
[deployment guide](deployment-docker-compose.md).
