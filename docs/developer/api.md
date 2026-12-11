# SealForge API Reference

## Overview

SealForge exposes a REST API for submitting and cancelling signing jobs,
checking job status, downloading signed artifacts, and administering the system.

**Base URL**: `https://your-sealforge-host:your-sealforge-port/api/v1`
**Swagger UI**: Available at `/swagger` when running in development mode.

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
| `BlockedByTokenState` | Token soft-locked; admin review required |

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
will wait for administrator approval.

## Submit Signing Job

Submit an artifact for signing via multipart form.

**Important**: `artifactType` is **not** a client-supplied field. The server
detects and validates the artifact type from the file extension and content
structure. Supported types are `.exe`, `.dll`, `.msi`, and `.nupkg`.
Unsupported extensions return `415 Unsupported Artifact Type`. Extension/content
mismatches (e.g. a `.msi` containing PE content) return `400 Invalid Artifact`.

**Important**: `assignmentId` is mandatory; it must be sent exactly once and
must be a canonical UUID. This value is the permission ID shown on the Signing
Permissions screen or in the `GET /api/v1/signing-permissions` response. A
missing, empty, multiple, or unparseable value returns `400 Bad Request` with
`{"error":"An explicit assignmentId is required."}`. If the permission is not
authorized (inactive, expired, revoked, unsuitable certificate, etc.), the
request is rejected with `403 Forbidden`. The permission is re-validated when
the upload completes; if it has changed in the meantime (revision difference),
the request also returns `403 Forbidden`.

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
  slashes only. Globs are not accepted. At most 64 entries are allowed.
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
| `NUPKG_INNER_LIMIT_EXCEEDED` | The package exceeds the inner-signing limits. Limits apply to the whole package: entries = all ZIP central-directory entries, files and directories (default 50,000; hard ceiling 65,534 because the ZIP end record is not ZIP64), files = selected `.exe`/`.dll` targets (64), per-file = uncompressed size of each selected target (512 MiB), total = uncompressed size of all entries (1 GiB). The failure message names the limit and the observed value. The signing permission policy may reject, require administrator approval, or allow the hard safety ceilings. |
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
  "errorCode": null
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
  "errorCode": null
}
```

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
  "failureReason": "Verification failed: signature does not match",
  "errorCode": "VERIFY_FAILED"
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

Rate-limited API keys receive `429 Too Many Requests` with
`{"error":"Rate limit exceeded"}`. No other error responses are returned — the
endpoint never produces `401` or `403`.

The response also includes `Cache-Control: no-store`.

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

Lists all locked IPs and usernames with their lock expiry and failure counts.

### Rate Limit Unlock

```http
POST /admin/rate-limits/unlock
Content-Type: application/json

{
  "type": "ip",
  "value": "192.168.1.100"
}
```

Manually unlocks a locked IP or username. This action is recorded as a
`LoginRateLimitUnlocked` audit event.

Unlocking weakens an active brute-force protection, so it requires **fresh
MFA**: the caller's last MFA verification must be inside the runtime
`MfaFreshnessWindow` (default 5 minutes). With a stale verification the endpoint
returns `403 Forbidden` and the block stays in place; the admin UI asks for a
one-time TOTP code and retries the same unlock.

System backup and recovery are [host TUI operations](../operator/tui-installer.md#system-backup-and-recovery).

## Error Responses

| HTTP Status | Meaning |
|-------------|---------|
| `400 Bad Request` | Missing/invalid fields, missing `assignmentId`, or extension/content mismatch |
| `401 Unauthorized` | API key missing or invalid |
| `403 Forbidden` | Signing permission denied, artifact not ready for download, or access denied |
| `404 Not Found` | Job ID does not exist, the job belongs to another API client, or the output artifact is not ready |
| `409 Conflict` | Job state conflict (e.g. already completed) |
| `413 Payload Too Large` | Artifact exceeds the configured maximum upload size (`SEALFORGE_MAX_UPLOAD_SIZE`, default 1024 MiB) |
| `415 Unsupported Artifact Type` | File extension is not supported (.exe, .dll, .msi, .nupkg only) |
| `429 Too Many Requests` | Rate limit exceeded |
| `500 Internal Server Error` | Unexpected server error |
| `503 Service Unavailable` | Temporary service issue |
| `507 Insufficient Storage` | Storage volume does not have enough capacity to process this artifact |

Application-level error responses use a consistent JSON format. An unexpected
`500 Internal Server Error` may use ASP.NET Core `ProblemDetails` instead:

```json
{
  "error": "Human-readable error message"
}
```

## Generic CI Integration Example

```yaml
# Generic CI pipeline step — adapt to your CI system
steps:
  - name: Submit signing job
    run: |
      RESPONSE=$(curl -X POST "${SEALFORGE_URL}/api/v1/jobs" \
        -H "Authorization: Bearer ${SEALFORGE_API_KEY}" \
        -F "artifact=@${ARTIFACT_PATH}" \
        -F "assignmentId=${SEALFORGE_ASSIGNMENT_ID}" \
        -F "clientCorrelationId=${CI_PIPELINE_ID}")
      JOB_ID=$(echo "$RESPONSE" | jq -r '.jobId')

  - name: Wait for signing
    run: |
      # Poll until the job finishes or needs operator action.
      while true; do
        STATUS=$(curl -s "${SEALFORGE_URL}/api/v1/jobs/${JOB_ID}" \
          -H "Authorization: Bearer ${SEALFORGE_API_KEY}" | jq -r '.status')
        case "$STATUS" in
          ReadyForDownload) break ;;
          Failed|Cancelled|Rejected|Expired) exit 1 ;;
          PendingApproval) sleep 20 ;;
          AwaitingPin) echo "Admin intervention required (PIN)"; exit 1 ;;
          BlockedByTokenState) echo "Token soft-locked; admin review required"; exit 1 ;;
          *) sleep 5 ;;
        esac
      done

  - name: Download signed artifact
    run: |
      curl -o "${ARTIFACT_PATH}.signed" \
        "${SEALFORGE_URL}/api/v1/jobs/${JOB_ID}/download" \
        -H "Authorization: Bearer ${SEALFORGE_API_KEY}"
```

> **Note**: The above example is generic. Jenkins, GitLab CI, TeamCity, and
> other systems each have their own syntax for variables, secrets, and
> conditionals; adapt it according to your CI system's documentation. The
> `SEALFORGE_ASSIGNMENT_ID` value is the permission ID granted to the API client
> (`GET /api/v1/signing-permissions`).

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

### Exponential Backoff on HTTP Errors

If a poll returns a non-2xx status (network error, 429 Too Many Requests,
503 Service Unavailable), apply exponential backoff:

```
Wait 2s → 4s → 8s → 16s → max 30s
```

After 5 consecutive errors, fail the job and alert operations.

### Idempotency

All status queries are idempotent and safe to repeat. Use the `jobId` returned
at submission for all subsequent polls.

### Timeout

If a job has not reached a terminal status (`ReadyForDownload`, `Failed`,
`Cancelled`, `Rejected`, `Expired`, `BlockedByTokenState`) within **30
minutes**, consider it stalled and contact operations. `PendingApproval` can
legitimately take longer: allow for your team's approval window.

### Terminal Statuses to Stop Polling

Stop polling when the status is any of:

- `ReadyForDownload` — proceed to download
- `Failed` — inspect `failureReason` and `errorCode`; retry by submitting a new
  job
- `Cancelled` — the owner or an administrator cancelled the job
- `Rejected` — an administrator rejected the job
- `Expired` — output TTL expired before download
- `BlockedByTokenState` — token soft-locked; contact an admin

`AwaitingPin` is a hold, not a terminal status. Contact an administrator for
PIN setup or re-entry, then resume polling.
