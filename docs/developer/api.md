# SealForge API Reference

## Overview

SealForge exposes a REST API for submitting and cancelling signing jobs,
checking job status, downloading signed artifacts, and administering the system.

**Base URL**: `https://your-sealforge-host:your-sealforge-port/api/v1`
**Swagger UI**: Available at `/swagger` when running in development mode.

### Client compatibility

The `/api/v1` contract is stable across Server 1.x releases. SealForge CLI 1.x
supports Server 1.x over `/api/v1`; server minor and patch versions within 1.x
remain compatible and do not need to match the CLI version exactly (for example,
CLI 1.1.0 works with Server 1.1.3). New CLI features may require a newer 1.x
server. A new major version starts a new compatibility line. See the
[CLI compatibility guide](https://github.com/SealForgeProject/cli/blob/main/docs/compatibility.md).

## Authentication

### API Key (Bearer Token)

All `/api/v1/*` requests require an API key sent in the `Authorization` header
using the Bearer scheme:

```http
Authorization: Bearer ***
```

API keys are managed through the Admin UI and validated by their hashed value.
There is **no** `X-Api-Key` header support, fallback, or legacy compatibility
path. Requests without a valid Bearer token receive `401 Unauthorized`.

**Important**: The API key is not a user password. API keys are long-lived
credentials intended for automated CI/CD clients. User passwords are used only
for interactive Admin UI login, which also requires TOTP MFA.

### Interactive Session (Cookie)

Admin endpoints use cookie-based authentication established through the Blazor
Admin UI login flow. These endpoints require an active interactive session with
MFA and the `Admin` role.

### API rate limits

Each API client has a per-minute request limit evaluated over a 60-second
sliding window. The system default is **100 requests/minute** and is configured
in **Admin → Settings → Limits** (bounded 1–10,000; zero is never unlimited).
**Admin → Clients** can set an optional per-client override from 1 to 10,000.
An explicit override stays authoritative even when it equals the current
system value; clearing it returns the client to the system setting. The
effective value and its source are shown on the client details screen.

All authenticated API calls — listing signing permissions, submitting,
cancelling, polling status, downloading, and authenticated `/health` requests
— share that client's counter. Two clients never share a counter, and changing
the limit or rotating the key does not reset request history. Invalid keys
(`401`), missing scopes (`403`), and anonymous `/health` probes do not consume
quota. Rejected calls do not enter history and do not extend the window.
Accepted-request history is stored in PostgreSQL, so the sliding window
survives Web restarts and is shared by every Web instance serving the same
database. An administrator can review exhausted windows in **Admin → Rate
Limits** and clear one with fresh MFA; the unlock is audited.

When the limit is exceeded the response is `429 Too Many Requests` with
`Retry-After` in whole seconds (at least 1) and:

```json
{
  "error": "Rate limit exceeded.",
  "errorCode": "API_RATE_LIMITED"
}
```

The same JSON body is returned by the API-key challenge response and by the
authenticated `/health` endpoint.

## API Flow

```
GET  /api/v1/signing-permissions        → List your own available permissions
POST /api/v1/jobs                       → Submit the artifact for signing
GET  /api/v1/jobs/{jobId}               → Check the job status
POST /api/v1/jobs/{jobId}/cancel        → Cancel a job the worker is not handling
GET  /api/v1/jobs/{jobId}/download      → Download the signed artifact
```

There is **no synchronous endpoint**. Clients must poll status after submission.

## Job Statuses

| Status | Description |
|--------|-------------|
| `Created` | Job received, not yet queued |
| `Queued` | Job added to the processing queue |
| `PendingApproval` | The permission requires an administrator to approve the job before it enters the processing queue |
| `AwaitingPin` | The job is on hold until an administrator provisions a usable PIN. This is not a job approval request |
| `Processing` | Worker has claimed the job |
| `ReadyForDownload` | Signing, timestamping, and verification succeeded |
| `Failed` | Signing, timestamping, or verification failed; `WORKER_INTERRUPTED` means a worker stopped before completion |
| `Cancelled` | The owner or an administrator cancelled the job |
| `Rejected` | An administrator rejected the job before processing |
| `Expired` | Output TTL expired before download |
| `BlockedByTokenState` | Token/key access is soft-locked; an administrator must re-enable it. After unlock the same job can be requeued |

## List Signing Permissions

`GET /api/v1/signing-permissions` lists the API client's **own** available
permissions. Only active permissions that pass authorization are returned;
another principal's permissions are never returned. This endpoint requires the
`submit` scope.

```http
GET /api/v1/signing-permissions
Authorization: Bearer ***
```

**curl**:

```bash
curl -s https://sealforge.example.com/api/v1/signing-permissions \
  -H "Authorization: Bearer ${SEALFORGE_API_KEY}" | jq .
```

**Response** `200 OK`:

```json
[
  {
    "assignmentId": "b7c1e0f2-9a34-4c1d-8e56-1f0a2b3c4d5e",
    "name": "release-signing",
    "requiresAdminApproval": true,
    "certificateLabel": "Example EV Code Signing Token",
    "certificateThumbprint": "0123456789ABCDEF0123456789ABCDEF01234567"
  }
]
```

`assignmentId` is the permission ID that must be explicitly selected alongside
`artifact` when submitting a signing job. If no suitable permission exists, an
empty array (`[]`) is returned.
`requiresAdminApproval` indicates whether submissions using that permission
will wait for administrator approval. Every permission can submit any supported
artifact type; `.vsto.zip` bundles additionally require the permission's
certificate to be RSA (see below).

The response advertises job idempotency without changing the array shape:

```http
SealForge-Job-Idempotency: v1
```

`SealForge-Job-Idempotency: v1` is advertised by default; clients
should require it (or an equivalent deployment check) before advertising or
automatically relying on idempotent retries. A mixed deployment is not
supported: the idempotency header must be hidden until every Web instance that
can receive `POST /api/v1/jobs` runs the same idempotency contract. Operators
can suppress the header with `SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE=off` during a
rolling upgrade, then enable it only after all old Web instances are gone. The
default single-Web deployment may leave it enabled (`on`).

## Submit Signing Job

Submit an artifact for signing via multipart form.

**Important**: `artifactType` is **not** a client-supplied field. The server
detects and validates the artifact type from the file extension and content
structure. Supported types are `.exe`, `.dll`, `.msi`, `.nupkg`, and
`.vsto.zip`. Unsupported extensions return `415 Unsupported Artifact Type`.
Extension/content mismatches (e.g. a `.msi` containing PE content or a
`.vsto.zip` without a valid VSTO manifest layout) return `400 Invalid Artifact`.

A `.vsto.zip` archive is a transport container for one VSTO/ClickOnce add-in
layout: one active deployment manifest (`.vsto`), its referenced application
manifest (`.manifest`), and all locally referenced payload files. Local WiX
layouts and ClickOnce publish layouts (including `Application Files/...`
subdirectories, Windows path separators, and `mapFileExtensions` physical
`.deploy` files) are accepted. Unsafe paths, symlinks, duplicate or
case-colliding entries, ambiguous deployment manifests, missing references, and
archive/XML limits fail closed before a job is queued. The worker signs both
manifests with the permission's RSA certificate and mandatory RFC 3161
timestamps, updates application payload hashes and the deployment dependency
size/hash, and verifies the emitted bundle before it can be downloaded. The
permission's certificate must be RSA; a non-RSA certificate is rejected with
`400 Bad Request` before any job is created. The response is the complete
signed `.vsto.zip`; unreferenced regular files are preserved byte-for-byte.

The Web preflight limits a `.vsto.zip` bundle to 10,000 ZIP entries, 2 GiB
total uncompressed size, 1 GiB per entry, and 16 MiB per manifest. ZIP entry
names must use forward slashes; backslash entries, drive letters, absolute or
non-normalized paths, symlinks, duplicate or case-colliding entries, ambiguous
deployment manifests, missing referenced files, and manifest references that
escape the bundle are rejected before the job is queued (`400 Bad Request`).
Payload `.dll`/`.exe` files are not modified by the VSTO job; sign them with
their own jobs first and keep the token's timestamp authority configured
(mandatory RFC 3161 SHA-256).

A `.vsto.zip` job that fails after it is queued reports the failure
asynchronously with one of these `errorCode` values:

| `errorCode` | Meaning |
|---|---|
| `VSTO_BUNDLE_INVALID` | The bundle layout, manifest XML, or referenced manifests are not a valid VSTO/ClickOnce bundle |
| `VSTO_LIMIT_EXCEEDED` | The bundle exceeds an archive or manifest size/entry limit |
| `VSTO_CERTIFICATE_NOT_RSA` | The certificate cannot sign VSTO manifests because it is not an RSA certificate (normally rejected at submission with `400`; worker defense in depth) |
| `VSTO_TIMESTAMP_FAILED` | The mandatory RFC 3161 SHA-256 timestamp could not be obtained or verified |
| `VSTO_MANIFEST_SIGN_FAILED` | The application or deployment manifest signature could not be produced |
| `VSTO_VERIFICATION_FAILED` | The signed bundle failed worker verification; the output is not downloadable |

See [VSTO / ClickOnce manifest signing](../operator/vsto-signing.md) for bundle
layout and Windows trust requirements.

**Important**: `assignmentId` is mandatory; it must be sent exactly once and
must be a canonical UUID. This value is the permission ID shown on the Signing
Permissions screen or in the `GET /api/v1/signing-permissions` response. A
missing, empty, multiple, or unparseable value returns `400 Bad Request` with
`{"error":"An explicit assignmentId is required."}`. If the permission is not
authorized (inactive, expired, revoked, unsuitable certificate, etc.), the
request is rejected with `403 Forbidden`. The permission is re-validated when
the upload completes; if it has changed in the meantime (revision difference),
the request also returns `403 Forbidden`.

`clientCorrelationId` is optional and limited to 255 characters; longer values
return `400 Bad Request`. It is echoed on status responses and excluded from the
idempotency request digest.

### Optional idempotency key

`POST /api/v1/jobs` accepts an optional `Idempotency-Key` request header. When
supplied it must be exactly one header value containing a single canonical
quoted lowercase non-empty UUID. Generate a fresh key for every new artifact,
build, or selection; reuse a key only when retrying the same HTTP submission.
Empty UUIDs (all zeros) and malformed values return `400 Bad Request`. For
example:

```http
Idempotency-Key: "ea33b744-f128-4a99-bdab-53ac302610b6"
```

Empty, unquoted, uppercase, malformed, comma-joined, or repeated header values
return `400 Bad Request`. Keyed requests also reject multiple `artifact` files
and repeated conflicting scalar fields. An unkeyed request keeps the existing
behavior.

The key is scoped to one API client and one job. Generate a new key for each
new signing job/build (for example one key per artifact and selection); retries
of the same HTTP submission keep the same key. `clientCorrelationId` can relate
multiple jobs and is not part of the request digest. The server stores the
request's canonical digest (file-byte SHA-256, accepted file name,
`assignmentId`, selection mode, and normalized extension set or case-sensitive
sorted exact entries). Multipart boundaries, field order, and
`clientCorrelationId` are excluded. The key and request digest are committed
atomically with the job row under the partial unique index
`(ApiClientId, IdempotencyKey)`; raw API keys and idempotency keys are never
logged.

| Outcome | Response |
|---|---|
| First successful keyed submission | `201 Created`, normal status body, `Location: /api/v1/jobs/{jobId}` |
| Same key and same request, existing job | `200 OK`, same `jobId` and `Location`, immutable first-submission fields/status, `Idempotency-Replayed: true` |
| Same key, different bytes, permission, or selection | `422 Unprocessable Entity` with `errorCode: "IDEMPOTENCY_KEY_REUSED"` |
| Same key while another submission is still executing beyond the short wait limit | `409 Conflict` with `errorCode: "IDEMPOTENCY_IN_PROGRESS"` and `Retry-After` (short delay) |

The short wait is a PostgreSQL transaction advisory lock scoped to the exact
`(ApiClientId, IdempotencyKey)` pair. Only that key-specific lock timeout maps to
`409 IDEMPOTENCY_IN_PROGRESS`; unrelated database or connection errors keep the
normal server error flow. The partial unique index remains the cross-version
safety net. An ambiguous commit (for example a dropped connection during
`COMMIT`) preserves the submitted input instead of deleting it on a negative
read; the retention sweep removes truly unreferenced input later.

A replay returns only the original submission snapshot (initial `Queued` or
`PendingApproval` status and immutable fields), never live status, failure
detail, or output digest. The key remains bound to the job's lifetime: while a
job is pending approval, failed, cancelled, or its downloadable output is gone,
the same key never opens a new job. Deliberately resubmitting requires a new
key. If the current permission was revoked, changed, or no longer authorizes
the job (including pending approval), the replay is `403 Forbidden` and never
revives the old authority. Requests that fail validation before a job is
created do not consume the key.

```http
POST /api/v1/jobs
Content-Type: multipart/form-data

--boundary
Content-Disposition: form-data; name="artifact"; filename="my-app.exe"
Content-Type: application/octet-stream

[binary data]
--boundary
Content-Disposition: form-data; name="assignmentId"
Content-Type: text/plain

b7c1e0f2-9a34-4c1d-8e56-1f0a2b3c4d5e
--boundary
Content-Disposition: form-data; name="clientCorrelationId"
Content-Type: text/plain

build-123
--boundary--
```

**curl**:

```bash
curl -X POST https://sealforge.example.com/api/v1/jobs \
  -H "Authorization: Bearer ${SEALFORGE_API_KEY}" \
  -F "artifact=@my-app.exe" \
  -F "assignmentId=b7c1e0f2-9a34-4c1d-8e56-1f0a2b3c4d5e" \
  -F "clientCorrelationId=build-123"
```

With idempotency (generate a fresh key for each new file/build and keep this
key when retrying this exact submission):

```bash
IDEMPOTENCY_KEY="\"$(python3 -c 'import uuid; print(uuid.uuid4())')\""
curl -X POST https://sealforge.example.com/api/v1/jobs \
  -H "Authorization: Bearer ${SEALFORGE_API_KEY}" \
  -H "Idempotency-Key: ${IDEMPOTENCY_KEY}" \
  -F "artifact=@my-app.exe" \
  -F "assignmentId=b7c1e0f2-9a34-4c1d-8e56-1f0a2b3c4d5e" \
  -F "clientCorrelationId=build-123"
```

**PowerShell**:

```powershell
$headers = @{
    Authorization = "Bearer $env:SEALFORGE_API_KEY"
}
$form = @{
    artifact = Get-Item -Path ".\my-app.exe"
    assignmentId = "b7c1e0f2-9a34-4c1d-8e56-1f0a2b3c4d5e"
    clientCorrelationId = "build-123"
}
Invoke-RestMethod -Uri "https://sealforge.example.com/api/v1/jobs" `
  -Method Post `
  -Headers $headers `
  -Form $form
```

For a keyed request, generate a fresh UUID per new file/build and add
`Idempotency-Key = '"<fresh-canonical-uuid>"'` to `$headers`; reuse that key
only when retrying this exact submission. The optional header is not added to
`.NET` or Jenkins integrations until that client is tested against a server advertising
`SealForge-Job-Idempotency: v1`; never automatically re-POST an ambiguous
response against an older server that may ignore the header.

**Response** `201 Created`:

The initial status is `Queued` or `PendingApproval`, depending on the selected
permission. Poll both statuses with the same job ID. A client cannot approve or
reject a job; an administrator makes that decision in Admin → Jobs.

```json
{
  "jobId": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "status": "Queued",
  "fileName": "my-app.exe",
  "artifactType": "Exe",
  "clientCorrelationId": "build-123",
  "createdAt": "2026-06-15T10:30:00Z",
  "completedAt": null,
  "failureReason": null,
  "errorCode": null,
  "innerExtensions": [],
  "innerEntries": []
}
```

### Signing files inside a .nupkg

By default a `.nupkg` is signed as a package only. To give selected files
inside the package their own Authenticode signature, use either the
extension selector or an exact package-path list.

**Extension selector** — every matching `.exe`/`.dll` is a candidate. Files
that already have an Authenticode signature are preserved; only unsigned
files are signed:

```bash
curl -X POST https://sealforge.example.com/api/v1/jobs \
  -H "Authorization: Bearer ${SEALFORGE_API_KEY}" \
  -F "artifact=@wix-setup.nupkg" \
  -F "assignmentId=b7c1e0f2-9a34-4c1d-8e56-1f0a2b3c4d5e" \
  -F "innerExtensions=.exe" \
  -F "innerExtensions=.dll"
```

**Exact package paths** — only the listed entries are signed. Every path must
be an unsigned `.exe`/`.dll` inside the package:

```bash
curl -X POST https://sealforge.example.com/api/v1/jobs \
  -H "Authorization: Bearer ${SEALFORGE_API_KEY}" \
  -F "artifact=@wix-setup.nupkg" \
  -F "assignmentId=b7c1e0f2-9a34-4c1d-8e56-1f0a2b3c4d5e" \
  -F "innerEntries=lib/net8.0/MyCompany.Tool.dll" \
  -F "innerEntries=tools/net8.0/any/MyTool.exe"
```

Rules:

- Both selectors are valid only for `.nupkg` artifacts; any other artifact
  type returns `400 Bad Request`.
- `innerExtensions` and `innerEntries` are mutually exclusive.
- An unknown extension returns `400 Bad Request`. Allowed values are `.exe`
  and `.dll`.
- Exact entries are package-relative ZIP paths, case-sensitive, with forward
  slashes only. Globs are not accepted. The default/effective target threshold
  is 64 files; the hard technical ceiling is 256 entries. A permission can
  lower or raise the effective threshold up to that ceiling, and larger
  submissions are rejected with `NUPKG_INNER_LIMIT_EXCEEDED` (or require
  approval according to the permission policy).

### Per-permission inner-signing limits

The runtime defaults live in **Admin → Settings → Limits** and each
`SigningAssignment` can override the fields independently from **Admin →
Signing Permissions → Details → Limits**. A blank permission field follows the
system setting; an explicit value stays fixed and is shown with its source.
The hard technical ceilings always apply, even to `Allow` and administrator
approval.

| Field | Default | Allowed range / hard ceiling |
|---|---|---|
| ZIP entries (all entries, files and directories) | 50,000 | 100–65,534 (ZIP64 is rejected) |
| Selected inner targets (`.exe`/`.dll`) | 64 recommended | 1–256 hard ceiling |
| Uncompressed bytes per selected target | 512 MiB | 1–2,048 MiB |
| Total uncompressed bytes of all package entries | 1,024 MiB | 1–4,096 MiB |

Policy behavior when a package exceeds the effective thresholds:

- `Reject` returns `NUPKG_INNER_LIMIT_EXCEEDED` before queuing.
- `RequireAdminApproval` holds an approvable excess in `PendingApproval`, but
  only if it is still within the hard ceilings. Packages above the hard
  ceilings are rejected immediately and never create an approval job.
- `Allow` uses the hard technical ceilings directly; per-permission threshold
  values are passive in this mode. The permission's normal approval requirement
  is never removed by any policy.

The effective thresholds and overrun decision are captured on the job at
enqueue so a later numeric threshold change affects only new jobs. Old jobs
without captured fields fall back to the current runtime limits; the worker
rechecks the hard ceilings and current permission authority and never extends
the four-minute inner-signing budget. Changing only numeric thresholds does
not bump the permission authorization revision (queued jobs stay authorized);
principal, certificate, enabled state, approval, or policy changes still do.
Disabling/enabling or migrating a token preserves custom thresholds; a
permission transferred to another user or API client does not silently carry
the previous owner's custom thresholds.
- Omitting both fields keeps package-only signing.
- Extension mode preserves already-signed candidates. If every candidate is
  already signed, the job fails with `NUPKG_INNER_NONE_UNSIGNED`.
- Exact mode fails with `NUPKG_INNER_ALREADY_SIGNED` if a selected entry is
  already signed. It never appends or replaces a signature.
- The job status response echoes `innerExtensions` and `innerEntries`
  (`[]` for package-only); they are visible to the submitting user and to
  administrators in the job details view.
- The worker signs and verifies each selected file, rebuilds the package, and
  only then signs the package itself. Nothing is downloadable until both
  layers pass.

An exact selected file that already carries an Authenticode signature fails
the job. Extension mode preserves already-signed files instead; the signature
is never appended to or replaced. Packages that are already author-signed are
refused. The failure is asynchronous, so poll the job status for:

```json
{
  "status": "Failed",
  "errorCode": "NUPKG_INNER_ALREADY_SIGNED",
  "failureReason": "Selected file 'tools/wix.exe' is already Authenticode-signed. Exclude it from innerEntries."
}
```

| `errorCode` | Meaning |
|---|---|
| `NUPKG_INNER_ALREADY_SIGNED` | An exact selected file already has an Authenticode signature |
| `NUPKG_INNER_NONE_UNSIGNED` | Extension mode matched files but every candidate was already signed |
| `NUPKG_ALREADY_SIGNED` | The package already has an author signature |
| `NUPKG_INNER_NONE_FOUND` | No file matched the selected extensions |
| `NUPKG_INNER_UNSAFE_ENTRY` | The package contains an unsafe entry path |
| `NUPKG_INNER_DUPLICATE_ENTRY` | The package contains a duplicated entry path |
| `NUPKG_INNER_LIMIT_EXCEEDED` | The package exceeds the inner-signing limits. Limits apply to the whole package: entries = all ZIP central-directory entries, files and directories (default 50,000; hard ceiling 65,534 because the ZIP end record is not ZIP64), targets = selected `.exe`/`.dll` targets (default threshold 64; hard ceiling 256), per-file = uncompressed size of each selected target (default 512 MiB; hard ceiling 2,048 MiB), total = uncompressed size of all entries (default 1 GiB; hard ceiling 4 GiB). The failure message names the limit and the observed value. Per-permission thresholds override the runtime defaults, and the signing permission policy may reject, require administrator approval within the hard ceilings, or allow the hard ceilings. |
| `NUPKG_INNER_MISSING_ENTRY` | A selected entry disappeared from the package |
| `NUPKG_INNER_INVALID_PE` | A selected file is not a valid Windows executable |
| `NUPKG_INNER_INVALID_ARCHIVE` | The package is not a readable NuGet ZIP archive |
| `NUPKG_INNER_TIMEOUT` | The inner stage exceeded its time budget or the job lease |
| `NUPKG_INNER_FAILED` | Any other inner-signing failure |

## Check Job Status

```http
GET /api/v1/jobs/{jobId}
```

`jobId` is a GUID (e.g. `a1b2c3d4-e5f6-7890-abcd-ef1234567890`). This endpoint
requires the `status` scope.

**Ownership:** Only the API client that submitted the job can query its status.
For another API client's job (and for a job ID that does not exist at all), the
response is `404 Not Found`; the job's existence is not leaked. For API client
jobs, ownership matches on `ApiClientId`, and interactive user jobs (those with
`UserId` set) cannot be queried through the API.

**curl**:

```bash
curl -s https://sealforge.example.com/api/v1/jobs/a1b2c3d4-e5f6-7890-abcd-ef1234567890 \
  -H "Authorization: Bearer ${SEALFORGE_API_KEY}" | jq .
```

**PowerShell**:

```powershell
$headers = @{ Authorization = "Bearer $env:SEALFORGE_API_KEY" }
Invoke-RestMethod -Uri "https://sealforge.example.com/api/v1/jobs/a1b2c3d4-e5f6-7890-abcd-ef1234567890" `
  -Headers $headers
```

**Response** `200 OK`:

```json
{
  "jobId": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "status": "Queued",
  "fileName": "my-app.exe",
  "artifactType": "Exe",
  "clientCorrelationId": "build-123",
  "createdAt": "2026-06-15T10:30:00Z",
  "completedAt": null,
  "failureReason": null,
  "errorCode": null,
  "innerExtensions": [],
  "innerEntries": []
}
```

**`ReadyForDownload` response**:

```json
{
  "jobId": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "status": "ReadyForDownload",
  "fileName": "my-app.exe",
  "artifactType": "Exe",
  "clientCorrelationId": "build-123",
  "createdAt": "2026-06-15T10:30:00Z",
  "completedAt": "2026-06-15T10:30:45Z",
  "failureReason": null,
  "errorCode": null,
  "innerExtensions": [],
  "innerEntries": [],
  "outputSha256": "6252bcc5e752a4e2b028c67545cfafec628f49c2d7c9a4b636f01fa122222418"
}
```

`outputSha256` is the lowercase 64-character SHA-256 of the exact final stored
output bytes (for NuGet, the complete rebuilt package including all inner and
outer signatures). It is included only when all of these are true: the job is
owned by the calling API client, its status is `ReadyForDownload`, its output
reference is present, its retention deadline has not passed, and the stored
digest is valid. Older jobs with no digest omit the field entirely; other
statuses (queued, pending approval, processing, failed, cancelled, rejected,
expired, or retention-expired) omit it. Another client still receives `404`.
The status query never reads the artifact file or changes retention, and
`outputSha256` does not itself grant download permission. Submit, cancel, and
idempotent replay responses never expose it.

**`Failed` response**:

```json
{
  "jobId": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "status": "Failed",
  "fileName": "my-app.exe",
  "artifactType": "Exe",
  "clientCorrelationId": "build-123",
  "createdAt": "2026-06-15T10:30:00Z",
  "completedAt": "2026-06-15T10:30:10Z",
  "failureReason": "Authenticode signer certificate-chain verification failed.",
  "errorCode": "CHAIN_BROKEN",
  "innerExtensions": [],
  "innerEntries": []
}
```

`failureReason` is a short message; `errorCode` is a stable, machine-readable
classification (e.g. `SIGNING_PERMISSION_DENIED`, `SIGNING_TARGET_MISMATCH`,
`SIGNING_CONFIGURATION_INVALID`). Detailed error text (`FailureDetail`) is
visible only on the admin side and is not included in the public response.

**Response** `404 Not Found`:

```json
{
  "error": "Signing job not found."
}
```

## Cancel Signing Job

```http
POST /api/v1/jobs/{jobId}/cancel
Authorization: Bearer ***
```

Requires the `submit` scope and the submitting API client's key. No request
body is needed. Cancellation is available for jobs awaiting approval, queued
jobs, and PIN/token-held jobs without a worker lease. A job already leased or
processing cannot be cancelled. Owners can still cancel jobs if the signing
permission is revoked, provided their API client key remains valid.

```bash
curl --request POST \
  "https://sealforge.example.com/api/v1/jobs/${JOB_ID}/cancel" \
  -H "Authorization: Bearer ${SEALFORGE_API_KEY}"
```

| Response | Meaning |
| --- | --- |
| `200 OK` | Status response with `status: "Cancelled"` and `completedAt` |
| `401 Unauthorized` / `403 Forbidden` | Missing or invalid authentication / missing `submit` scope |
| `404 Not Found` | The job is absent or is not owned by this API client |
| `409 Conflict` | The job is leased, processing, terminal, or lost a state-change race. Poll its status before retrying |

## Download Signed Artifact

Available only while the status is `ReadyForDownload`. Other statuses return
`403 Forbidden` with a JSON error body. This endpoint requires the `download`
scope.

```http
GET /api/v1/jobs/{jobId}/download
```

**Ownership:** Same as for status queries; another API client's job or a
non-existent job returns `404 Not Found`. Statuses other than
`ReadyForDownload` return `403 Forbidden` (even when it is the submitting API
client's own job).

**curl**:

```bash
curl -o my-app-signed.exe \
  https://sealforge.example.com/api/v1/jobs/a1b2c3d4-e5f6-7890-abcd-ef1234567890/download \
  -H "Authorization: Bearer ${SEALFORGE_API_KEY}"
```

**PowerShell**:

```powershell
$headers = @{ Authorization = "Bearer $env:SEALFORGE_API_KEY" }
Invoke-RestMethod -Uri "https://sealforge.example.com/api/v1/jobs/a1b2c3d4-e5f6-7890-abcd-ef1234567890/download" `
  -Headers $headers `
  -OutFile "my-app-signed.exe"
```

**Response** `200 OK`, `application/octet-stream` binary content.

**Response** `403 Forbidden` — when the status is not `ReadyForDownload`;
returns `{"error":"Download is not available for this job."}`.

**Response** `404 Not Found` — when the job does not exist, belongs to
another client, or its output artifact reference is unavailable
(`{"error":"Artifact not available."}`).

### Verify the signed output before use

The download endpoint keeps returning the existing binary stream and
`Content-Disposition` file name; there is no new endpoint. Status queries are
not downloads and do not count as download activity or start the short
post-download retention window.

Verification order for CI or scripts:

1. Get the job with `GET /api/v1/jobs/{jobId}` and require
   `status == "ReadyForDownload"` and a valid `outputSha256` in the same
   response. A missing/invalid digest (for example from an older server) must
   fail verification; do not report success.
2. Download with `GET /api/v1/jobs/{jobId}/download` into a unique temporary
   file in the same directory as the final target. Check the HTTP status before
   saving any bytes; never treat an HTTP error body as signed output.
3. Hash the streamed bytes with SHA-256 (do not load the whole artifact into
   memory) and compare in constant time with `outputSha256`.
4. Only on an exact match, verify the temporary source has not changed and
   atomically move it over the target (`rename`/`os.replace` on the same
   filesystem). Capture the target's existence and identity before waiting for
   the shared per-path lock, revalidate after acquiring the lock, and check
   again immediately before replacement; abort without replacing if the target
   was created, deleted, or changed while waiting. For in-place signing, pass
   `--input-sha256` with the submitted input's SHA-256: revalidate the open
   file's identity and the current path identity after the final read, not only
   the bytes read through an old descriptor. The shared lock only coordinates
   cooperating verifier invocations for the same path; it does not exclude
   arbitrary external writers, so use a build/artifact-specific output path when
   another process may write the same destination.
5. On mismatch, truncated transfer, missing/invalid digest, changed target,
   timeout, or HTTP error: delete the temporary file, preserve the existing
   target, never submit a new job, and exit non-zero with a stable error code.
   One absolute `--timeout` deadline covers status polling, download retries,
   the streaming read loop, final local digest calculations, and the final
   target check before `os.replace`.

The runnable sample in this repository implements this flow:

```bash
export SEALFORGE_API_KEY='...'   # do not put keys in command arguments or logs
python3 scripts/ci/download-verified-artifact.py \
  --base-url "https://sealforge.example.com" \
  --job-id "${JOB_ID}" \
  --output "./my-app-signed.exe"
```

It polls the existing job ID, validates that each status response's `jobId`
matches the requested job, honors `Retry-After` on `429`, fails fast on
`401`/`403`, treats terminal job failures and `BlockedByTokenState` as
operator-action failures, rejects missing/invalid digests, verifies a second
time before atomic replacement, protects the target with a shared per-path lock
and identity checks before and after waiting and immediately before
replacement, bounds the whole operation (including final local hashing) with
one absolute timeout, and cleans its temporary file on every failure. The lock
is advisory among cooperating verifier runs, not an exclusion lock against
unrelated writers. For in-place signing, add
`--input-sha256 "<submitted-input-sha256>"` so the existing output path must
still be the submitted input before waiting and immediately before replacement,
including its open-file and path identity after the final read.
The test suite for this sample uses a fake HTTP server
(`python3 -B tests/ci/test-signed-download-verification.py`).

## Health Endpoint

The health check endpoint returns the latest snapshot from a **background health
collection service that runs every 30 seconds**. It does **not** run a live
health check per request; snapshot staleness is at most ~30 seconds.

The endpoint operates in two modes depending on authentication. It does **not**
return `401 Unauthorized` or `403 Forbidden` — unauthenticated callers always
receive a valid response.

### Purpose

- **Docker / orchestrator liveness probes** — call without authentication; you
  receive a minimal status check that includes `checkedAt`.
- **Operational dashboards** — call with an API key that has the `health:read`
  scope; you receive a full component-level breakdown with `checkedAt`.

### Request

```http
GET /health
```

### Mode 1 — Anonymous / Unauthenticated (Minimal)

No authentication required. Returns `status` and `checkedAt` (the ISO 8601 UTC
timestamp of when the background service collected this data). Cookie-based
interactive sessions (a logged-in admin browser) also receive the minimal
response — the endpoint only inspects the `Authorization` header.

**curl**:

```bash
curl https://sealforge.example.com/health
```

**Response** `200 OK`:

```json
{"status":"Healthy","checkedAt":"2026-06-15T10:30:00.0000000+00:00"}
```

Possible aggregate values for `status` are `Healthy`, `Warning`, and `Unhealthy`. The
`checkedAt` value is the UTC timestamp of the most recent background health
collection (at most ~30 seconds old).

Example warning response:

```json
{"status":"Warning","checkedAt":"2026-06-15T10:30:00.0000000+00:00"}
```

An unhealthy response uses HTTP `503 Service Unavailable`:

```json
{"status":"Unhealthy","checkedAt":"2026-06-15T10:30:00.0000000+00:00"}
```

### Mode 2 — Authenticated (Detailed)

If the request contains a valid `Authorization: Bearer ***` header and the key
has the `health:read` scope, the endpoint returns a full component breakdown
with `checkedAt`.

**curl**:

```bash
curl -H "Authorization: Bearer ***" https://sealforge.example.com/health
```

**Response** `200 OK`:

```json
{
  "status": "Healthy",
  "duration": 15.345,
  "components": [
    {
      "name": "disk-space",
      "status": "Healthy",
      "duration": 0.105,
      "description": "Sufficient space available on artifact disk.",
      "data": {
        "thresholdPercentage": 90.0,
        "volumes": {
          "artifactStorage": {
            "path": "/var/lib/sealforge/artifacts",
            "totalBytes": 107374182400,
            "availableBytes": 64424509440,
            "usedPercentage": 40.0
          }
        }
      }
    },
    {
      "name": "postgres",
      "status": "Healthy",
      "duration": 8.2,
      "description": "PostgreSQL connection is healthy.",
      "data": {
        "provider": "Npgsql",
        "pgdataVolume": {
          "path": "/var/lib/sealforge/pgdata",
          "totalBytes": 53687091200,
          "availableBytes": 34913288192,
          "usedPercentage": 35.0
        }
      }
    },
    {
      "name": "token-health",
      "status": "NotConfigured",
      "duration": 250.0,
      "description": "Token is not registered. Signing readiness remains blocked.",
      "data": {
        "workerStatusApiUrl": "http://sealforge-worker-jsign:8081/",
        "tokenStatus": "NotConfigured",
        "tokenRegistered": false,
        "moduleConfigured": true,
        "moduleAvailable": true,
        "configurationComplete": true,
        "tokenDetected": true,
        "tokenLabel": "Example EV Code Signing Token",
        "tokenSerialNumber": "0123456789ABCDEF",
        "pinConfigured": true,
        "toolsReady": true,
        "timestampReachable": true,
        "timestampUrl": "https://tsa.example.com",
        "pkcs11Module": { "state": "Loaded", "failureCode": "", "reason": "" },
        "token": { "state": "TokenPresent", "label": "Example EV Code Signing Token", "serialNumber": "0123456789ABCDEF", "reason": "" },
        "signingReadiness": { "state": "Blocked", "reasonCode": "TOKEN_NOT_CONFIGURED", "reason": "No signing token is registered." },
        "checkedAtUtc": "2026-06-15T10:29:59.0000000+00:00",
        "lockedInstanceCount": 0,
        "jsignAvailable": true,
        "verificationAvailable": true
      }
    },
    {
      "name": "worker",
      "status": "Healthy",
      "duration": 15.0,
      "description": "Worker is running with active leases.",
      "data": {
        "activeLeases": 1,
        "staleLeases": 0,
        "lastHeartbeat": "2026-06-15T10:29:55.0000000+00:00"
      }
    }
  ],
  "checkedAt": "2026-06-15T10:30:00.0000000+00:00"
}
```

#### Fields (detailed response — Mode 2 only)

All fields in the table below are returned **only** in authenticated (Mode 2)
responses. The anonymous (Mode 1) response contains only `status` and
`checkedAt`.

| Field | Type | Description |
|-------|------|-------------|
| `status` | string | Aggregate status: `Healthy`, `Warning`, or `Unhealthy` |
| `duration` | number | Total check duration in milliseconds |
| `components` | array | Per-component health entries |
| `components[].name` | string | Component key (`disk-space`, `postgres`, `token-health`, `worker`, `trust-bundle`, `rate-limit-persistence`) |
| `components[].status` | string | Component status: `Healthy`, `Warning`, `Unhealthy`, or `NotConfigured` for an unregistered token |
| `components[].duration` | number | Component check duration in milliseconds |
| `components[].description` | string | Human-readable component health description |
| `components[].data` | object | Data dictionary that varies by component and configuration |
| `components[].data.volumes` | object | **disk-space** — map of volume name → volume info (path, totalBytes, availableBytes, usedPercentage) |
| `components[].data.thresholdPercentage` | number | **disk-space** — usage percentage that triggers `Warning` status |
| `components[].data.provider` | string | **postgres** — connection provider (`"Npgsql"`) |
| `components[].data.pgdataVolume` | object | **postgres** — present only when `HealthChecks__PgDataPath` is configured. Fields: `path`, `totalBytes`, `availableBytes`, `usedPercentage`. When not configured, the postgres `data` object contains only `provider` |
| `components[].data.tokenStatus` | string | **token-health** — token state (`Detected`, `NotDetected`, `NotConfigured`, `Unavailable`) |
| `components[].data.tokenRegistered` | bool | **token-health** — whether a token has an active registration |
| `components[].data.moduleConfigured` | bool | **token-health** — whether the PKCS#11 module path is configured |
| `components[].data.moduleAvailable` | bool | **token-health** — whether the PKCS#11 module is accessible on disk |
| `components[].data.configurationComplete` | bool | **token-health** — whether all required token configuration is present |
| `components[].data.tokenDetected` | bool | **token-health** — whether the hardware token has been detected |
| `components[].data.tokenLabel` | string | **token-health** — human-readable token label |
| `components[].data.tokenSerialNumber` | string | **token-health** — token serial number |
| `components[].data.pinConfigured` | bool | **token-health** — whether the token PIN has been configured |
| `components[].data.toolsReady` | bool | **token-health** — whether the signing and verification tools are ready |
| `components[].data.timestampReachable` | bool | **token-health** — whether the timestamp authority is reachable |
| `components[].data.timestampUrl` | string | **token-health** — configured timestamp authority URL |
| `components[].data.pkcs11ModulePath` | string | **token-health** — PKCS#11 module path of the enrolled token (may be empty) |
| `components[].data.checkedAtUtc` | string | **token-health** — ISO 8601 UTC timestamp of when the Worker collected the token status; the top-level `checkedAt` is the Web health snapshot time |
| `components[].data.lockedInstanceCount` | number | **token-health** — number of locked key access instances |
| `components[].data.jsignAvailable` | bool | **token-health** — whether the Jsign tool is available |
| `components[].data.verificationAvailable` | bool | **token-health** — whether the verification tool is available |
| `components[].data.activeLeases` | number | **worker** — number of signing jobs with an active lease |
| `components[].data.staleLeases` | number | **worker** — number of expired leases (indicates an unresponsive worker) |
| `components[].data.lastHeartbeat` | string | **worker** — most recent worker lease time (ISO 8601; empty string when there is no lease) |
| `checkedAt` | string | ISO 8601 UTC timestamp of when the background service collected this snapshot (at most ~30 seconds old) |

Some components provide additional data, and this dictionary varies by
component/configuration (e.g. `pkcs11Module`, `loadedLibraries`,
`pcscDiagnostic`, `token`, `signingReadiness`, `lockedInstances`).

### HTTP Status Semantics

The HTTP status code is set by ASP.NET Core's default health-check middleware
**before** the custom ResponseWriter runs:

- `200 OK` — aggregate status `Healthy` or `Warning`
- `503 Service Unavailable` — aggregate status `Unhealthy`

A `Warning` component does not change the HTTP status — the endpoint still
returns `200`.

When no token is registered, the detailed `token-health` component reports
`NotConfigured`; the aggregate remains based on operational health checks.
Signing readiness stays `Blocked`. Timestamp authority is not required until a
token is registered; registered-token TSA failures remain reportable.

### Background Collection

Health data is collected every **30 seconds** by a background service
(`HealthSnapshotService`) and cached in memory. All requests to `/health` and
the Admin Health page read from this cache. A manual **Refresh** on the Admin
Health page forces an immediate re-check and cache update.

### Error Responses

Rate-limited API keys receive `429 Too Many Requests` with `Retry-After` in
whole seconds and:

```json
{
  "error": "Rate limit exceeded.",
  "errorCode": "API_RATE_LIMITED"
}
```

The response also includes `Content-Type: application/json` and
`Cache-Control: no-store`. No other error responses are returned — the endpoint
never produces `401` or `403`.

### Behavior When the Database Is Down

If PostgreSQL is unreachable, the aggregate health status becomes `Unhealthy`
and the endpoint returns HTTP `503 Service Unavailable`. The `/health` endpoint
itself remains available — it is exempt from the `DatabaseUnavailableMiddleware`
redirect applied to interactive UI paths.

API clients calling `/api/*` endpoints are **not** redirected to
`/database-unavailable`. When the database is down, API endpoints return their
own configured error responses (e.g. the restore endpoint
returns `503 Service Unavailable` with `{"error":"..."}`).

When the database becomes unreachable or recovers, the health endpoint's
background snapshot service may return stale data until the next collection
cycle (at most 30 seconds). After recovery, the snapshot updates automatically.

## Admin Endpoints

Admin endpoints require an interactive session with MFA and the `Admin` role.
They are not part of the `/api/v1` group and do not use API key authentication.

The following are **Blazor Server pages** (HTML UI, not JSON APIs):

| Page | Route | Purpose |
|------|-------|---------|
| Admin Tokens | `/admin/tokens` | Token inventory + Add Token wizard: Scan & Select → PIN → Verify & Save; Migrate wizard for current-token certificate changes and new-token replacement (tokens appear automatically while the wizard is open; no manual Detect step); browser-encrypted PIN entry, token-owned RFC 3161 timestamp URL and PIN-lifetime settings (one job/session/restart), MFA-protected key re-enable after soft-lock, and a complete certificate inventory (no default certificate is selected) |
| Admin Settings | `/admin/settings` | PostgreSQL-backed runtime configuration: retention/session thresholds with recommended defaults, PKCS#11 modules (`pkcs11.modules`) selected from the bundled OpenSC and `/usr/lib/pkcs11` candidates, the bundled OpenSC toggle (`pkcs11.include_opensc`), and bounded NUPKG inner-signing limits (`nupkg.inner.*`) |
| Signing Permissions | `/admin/signing-permissions` | Grant an enrolled certificate to a user or API client (selected from a dropdown; fresh-MFA admin) |
| Health | `/admin/health` | Health snapshot + security warnings (25s background refresh) |
| Users / Clients / Jobs / Audit / Realms / Backup / Rate Limits | `/admin/*` | Standard administration pages. Realms (`/admin/realms`) manages the built-in Local realm and provider-backed external realms, with an Add menu, editable LDAP connection settings and explicit LDAPS/StartTLS/Insecure transport selection, enable/disable, guarded deletion, and a fresh-MFA **Sync users** action; the external directory itself is never modified. LDAP user details replace Edit with **Sync from realm**; username, display name, DN and immutable directory ID are directory-owned. Clients (`/admin/clients`) shows each machine credential's accountable owner, scopes, expiry, IP allowlist, signing permissions and soft-delete lifecycle; User Details has a Clients & Permissions tab for owned clients and direct permissions. |

### Audit Log Export

```http
GET /admin/audit/export?startDate=...&endDate=...&format=...&eventType=...&outcome=...&actor=...&limit=...&offset=...
```

Query parameters:

| Parameter | Required | Description |
|-----------|----------|-------------|
| `startDate` | No | Start date (ISO 8601). Legacy `from` is also accepted. |
| `endDate` | No | End date (ISO 8601). Legacy `to` is also accepted. |
| `format` | No | Output format: `json` (default) or `csv` |
| `eventType` | No | Filter by event type |
| `outcome` | No | Filter by outcome |
| `actor` | No | Free-text actor filter: matches user display names, API client names, and actor types |
| `limit` | No | Maximum records to return (capped by the server) |
| `offset` | No | Record offset for pagination |

### Rate Limit List

```http
GET /admin/rate-limits
```

Lists active login IP/username blocks, password-reset blocks, and API clients
whose 60-second traffic window is currently exhausted. The response contains
`entries` (login blocks), `passwordResetEntries`, and `apiClientEntries`
(`clientId`, `name`, `blockedUntil`, `acceptedRequests`, `effectiveLimit`).

### Rate Limit Unlock

```http
POST /admin/rate-limits/unlock
Content-Type: application/json

{
  "type": "ip",
  "value": "192.168.1.100"
}
```

`type` is one of `ip`, `username`, `consume`, `generate`, or `apiClient`; for
`apiClient`, `value` is the API client UUID. Login and password-reset unlocks
record a `LoginRateLimitUnlocked` audit event. An API-client unlock clears that
client's accepted-request window so its next request is allowed, and records an
`ApiClientRateLimitUnlocked` audit event. An invalid API client UUID returns
`400 Bad Request`.

Unlocking weakens an active brute-force protection, so it requires **fresh
MFA**: the caller's last MFA verification must be inside the runtime
`MfaFreshnessWindow` (default 5 minutes). With a stale verification the endpoint
returns `403 Forbidden` and the block stays in place; the admin UI asks for a
one-time TOTP code and retries the same unlock.

System backup and recovery are [host TUI operations](../operator/tui-installer.md#system-backup-and-recovery).

## Error Responses

| HTTP Status | Meaning |
|-------------|---------|
| `400 Bad Request` | Missing/invalid fields, missing `assignmentId`, extension/content mismatch, invalid `.vsto.zip` bundle layout, or a `.vsto.zip` submitted with a non-RSA certificate |
| `401 Unauthorized` | API key missing or invalid |
| `403 Forbidden` | Signing permission denied, artifact not ready for download, or access denied |
| `404 Not Found` | Job ID does not exist, the job belongs to another API client, or the output artifact is not ready |
| `409 Conflict` | Job state conflict (e.g. already completed) or an uncompleted keyed submission still in progress (`IDEMPOTENCY_IN_PROGRESS`) |
| `413 Payload Too Large` | Artifact exceeds the configured maximum upload size (`SEALFORGE_MAX_UPLOAD_SIZE`, default 1024 MiB) |
| `415 Unsupported Artifact Type` | File extension is not supported (.exe, .dll, .msi, .nupkg, and compound .vsto.zip only) |
| `422 Unprocessable Entity` | Idempotency key reused with a different file, permission, or selection (`IDEMPOTENCY_KEY_REUSED`) |
| `429 Too Many Requests` | API rate limit exceeded (`API_RATE_LIMITED`); honor `Retry-After` |
| `500 Internal Server Error` | Unexpected server error |
| `503 Service Unavailable` | Temporary service issue |
| `507 Insufficient Storage` | Storage volume does not have enough capacity to process this artifact |

Application-level error responses use `Content-Type: application/json` and a
consistent JSON format. An unexpected `500 Internal Server Error` may use
ASP.NET Core `ProblemDetails` instead:

```json
{
  "error": "Human-readable error message"
}
```

## Runnable CI Integration Example

Submit once with a fresh idempotency key per new artifact/build. If the HTTP
response to this POST is lost, retry the **same HTTP submission** with the same
key; a new file or build needs a new key. Check for the `SealForge-Job-Idempotency:
v1` support header before enabling automatic retries in clients such as .NET or
Jenkins, and never auto-retry an ambiguous POST against a server that may ignore
the key.

```bash
# Step 1: submit the artifact once per new file/build.
# Derive the key file from the pipeline/build ID, artifact name and bytes,
# assignment and optional selection. Retrying the same HTTP submission reuses
# it; a new build, file content/name, assignment or selection gets a new key.
KEY_SCOPE=$(python3 - "${ARTIFACT_PATH}" "${CI_PIPELINE_ID}" \
  "${SEALFORGE_ASSIGNMENT_ID}" "${SEALFORGE_INNER_SELECTION:-}" <<'KEYGEN'
import hashlib
import pathlib
import sys

artifact = pathlib.Path(sys.argv[1])
digest = hashlib.sha256()
for value in sys.argv[2:]:
    digest.update(value.encode("utf-8"))
    digest.update(b"\0")
digest.update(artifact.name.encode("utf-8"))
digest.update(b"\0")
with artifact.open("rb") as source:
    for chunk in iter(lambda: source.read(1024 * 1024), b""):
        digest.update(chunk)
print(digest.hexdigest())
KEYGEN
)
KEY_DIR="${IDEMPOTENCY_KEY_DIR:-.sealforge-idempotency-keys}"
mkdir -p "${KEY_DIR}"
KEY_FILE="${KEY_DIR}/${KEY_SCOPE}.key"
# Serialize concurrent runs for the same key scope so they all read one key.
exec 9>"${KEY_DIR}/${KEY_SCOPE}.lock"
flock 9
if [[ ! -s "${KEY_FILE}" ]]; then
  KEY_TMP="$(mktemp "${KEY_FILE}.tmp.XXXXXX")"
  python3 -c 'import uuid; print(f"\"{uuid.uuid4()}\"")' > "${KEY_TMP}"
  mv "${KEY_TMP}" "${KEY_FILE}"
fi
IDEMPOTENCY_KEY="$(cat "${KEY_FILE}")"
flock -u 9
exec 9>&-
BODY_FILE="$(mktemp)"
HEADERS_FILE="$(mktemp)"
trap 'rm -f "${BODY_FILE}" "${HEADERS_FILE}"' EXIT

while true; do
  STATUS=$(curl -sS -D "${HEADERS_FILE}" -o "${BODY_FILE}" -w '%{http_code}' \
    -X POST "${SEALFORGE_URL}/api/v1/jobs" \
    -H "Authorization: Bearer ${SEALFORGE_API_KEY}" \
    -H "Idempotency-Key: ${IDEMPOTENCY_KEY}" \
    -F "artifact=@${ARTIFACT_PATH}" \
    -F "assignmentId=${SEALFORGE_ASSIGNMENT_ID}" \
    -F "clientCorrelationId=${CI_PIPELINE_ID}") || STATUS="000"
  if [[ "${STATUS}" == "429" ]]; then
    RETRY_AFTER=$(awk 'tolower($1)=="retry-after:" {gsub("\r","",$2); print $2}' "${HEADERS_FILE}" | tail -n1)
    sleep "${RETRY_AFTER:-1}"
    continue
  fi
  break
done
if [[ "${STATUS}" != "201" && "${STATUS}" != "200" ]]; then
  cat "${BODY_FILE}" >&2
  exit 1
fi
JOB_ID=$(jq -er '.jobId | select(type == "string" and test("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))' "${BODY_FILE}") \
  || { echo "Response did not contain a valid jobId" >&2; exit 1; }

# Step 2: poll, download, verify SHA-256 and atomically publish the artifact
python3 scripts/ci/download-verified-artifact.py \
  --base-url "${SEALFORGE_URL}" \
  --job-id "${JOB_ID}" \
  --output "${ARTIFACT_PATH}.signed"
```

`SEALFORGE_ASSIGNMENT_ID` is the permission ID from
`GET /api/v1/signing-permissions`. Check for its
`SealForge-Job-Idempotency: v1` response header before enabling automatic
keyed retries; if the header is absent, do not auto-retry an ambiguous POST.
The loop above retries `429` with the same saved key and checks the POST status
plus the returned `jobId`; rerun it with the same build/file/assignment and
selection to reuse that saved key when retrying a lost response, and never
auto-retry against a server that may ignore it. Set
`SEALFORGE_INNER_SELECTION` to a stable encoding of the inner-selection fields
when the submission selects inner files; changing any of those inputs creates
a new key scope. The verification script never submits a new job. It preserves an existing target on every failure, deletes its temporary
file, fails on a missing/invalid digest (including an older server), honors
`Retry-After` on `429`, fails fast on `401`/`403`, and reports
`BlockedByTokenState` as requiring an administrator (do not convert it to a new
submission). After an administrator unlocks the token, rerun the check with the
same job ID. For multiple files in one build, send one file per request and use
a distinct idempotency key for each file; a keyed request rejects multiple
artifact files.

> **Note**: Jenkins, GitLab CI, TeamCity, and other systems use their own
> variable, secret, and conditional syntax. Separate CLI, Jenkins, and MSBuild
> integrations are maintained outside this server repository; the HTTP
> contract and the sample here are authoritative.

## Polling and Backoff Guidance

Because SealForge does **not** provide a synchronous submit-and-poll endpoint,
clients **must** poll for job completion. Follow these guidelines to reduce
server load and handle transient errors.

### Recommended Polling Interval

| Job Age | Poll Interval | Rationale |
|---------|--------------|-----------|
| 0–30 seconds | Every 5 seconds | Typical signing jobs complete quickly |
| 30–120 seconds | Every 10 seconds | Extended processing (large artifacts, slow tokens) |
| > 120 seconds | Every 20 seconds | Unlikely for the current workload; avoid unnecessary load |

### Backoff on HTTP Errors

On `429 Too Many Requests`, honor `Retry-After` first (it is in whole seconds
and at least 1). On `401 Unauthorized` or `403 Forbidden`, fail fast and do not
loop. For transient network errors or `5xx` responses, apply bounded
exponential backoff:

```
Wait 2s → 4s → 8s → 16s → max 30s
```

After 5 consecutive errors, fail the check and alert operations.

### Polling and idempotent submission

All status queries are idempotent and safe to repeat. Use the `jobId` returned
at submission for all subsequent polls. Status queries do not read artifact
storage, do not start or extend retention, and do not expose `outputSha256`
outside the eligible `ReadyForDownload` case. Optional submission idempotency
is described in [Optional idempotency key](#optional-idempotency-key); status
queries and replays both count toward the client's API rate limit.

### Timeout

If a job has not reached a terminal status (`ReadyForDownload`, `Failed`,
`Cancelled`, `Rejected`, `Expired`) within **30 minutes**, consider it stalled
and contact operations. `PendingApproval` can legitimately take longer: allow
for your team's approval window. `BlockedByTokenState` is an operator-action
hold rather than a terminal job status: contact an administrator to unlock key
access; the same job may be requeued after unlock, so resume polling the same
`jobId` and never submit a new job automatically.

### Terminal Statuses to Stop Polling

Stop polling when the status is any of:

- `ReadyForDownload` — proceed to download and verify `outputSha256`
- `Failed` — inspect `failureReason` and `errorCode`; retry by submitting a new
  job with a new idempotency key if a new submission is intended
- `Cancelled` — the owner or an administrator cancelled the job
- `Rejected` — an administrator rejected the job
- `Expired` — output TTL expired before download

`AwaitingPin` is a hold, not a terminal status. Contact an administrator for
PIN setup or re-entry, then resume polling. `BlockedByTokenState` is also not a
terminal job status: an administrator must unlock key access; after unlock the
same job may return to the queue.
