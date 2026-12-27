# SealForge test verification

## Full verification

The full test suite exercises PostgreSQL persistence, migrations, API,
authorization, and audit scenarios together. Release acceptance also requires
container/deployment contracts and the source manifest check. Software fixtures
do not prove physical-token operation; verify hardware separately using the
[physical end-to-end procedure](../operator/physical-token-smoke-test.md).

```bash
# Prerequisite: Docker for PostgreSQL Testcontainers
dotnet restore
dotnet build
dotnet test
```

**Docker is required for full verification.** PostgreSQL Testcontainers starts
`postgres:18-alpine` containers for the relevant test fixtures.

Without Docker, PostgreSQL-backed tests fail intentionally. A Docker-free
"full verification" is INVALID and is never silently accepted as success.

## Docker availability policy

| Docker | Meaning |
|---------|---------|
| Available | Full verification can run; the entire suite, including PostgreSQL-backed tests, must pass. |
| Unavailable | Full verification is NOT VERIFIED. Developers can run explicit unit subsets only; this is not release-grade verification. |

Local full verification does not require CI: local Docker is sufficient.
Testcontainers uses the local Docker daemon; local development needs no remote runner.

## Unit-only runs

For quick iteration, developers can run explicit Docker-free test subsets.
These runs are convenience shortcuts, **not release verification**.

```bash
# Select a specific class that genuinely does not use containers:
dotnet test tests/SealForge.Tests/SealForge.Tests.csproj --no-build --filter 'FullyQualifiedName~SigningPermissionDomainTests'
```

There is no `RequiresDocker` category; excluding that category does not separate
Docker-backed tests. Select subsets explicitly by real class name.

> Unit-only runs do not cover PostgreSQL behavior, migration compatibility,
> audit/access-event persistence, or integration-test API flows. Full
> verification requires Docker.

## Database fixtures

| Fixture | Backend | Docker required | Scope |
|---------|---------|----------------|--------|
| PostgreSQL Testcontainers | postgres:18-alpine | Yes | PostgreSQL persistence and API integration tests |
| EF Core InMemory | In-memory | No | Domain/unit tests |

Relational persistence, migrations, and database constraints are tested against
PostgreSQL. In-memory tests are not substitutes for these behaviors or
PostgreSQL transaction semantics.

## Test project layout

```text
tests/SealForge.Tests/
├── ApiIntegrationTests.cs          # REST API integration (PostgreSQL required)
├── PostgreSqlPersistenceTests.cs   # Entity persistence (PostgreSQL required)
├── PostgreSqlFixture.cs            # Shared container fixture
├── SecurityAuthTests.cs            # Auth/MFA/audit tests
├── AsyncJobApiAndOrchestrationTests.cs  # Job queue/retention tests
├── HealthEndpointIntegrationTests.cs    # GET /health (stub dependencies)
├── AdminManagementTests.cs             # User/signing domain + auth
├── AdminRateLimitEndpointsTests.cs     # Admin rate-limit endpoints
├── ReleaseBuilderContractTests.cs      # Release-builder signed-mode script regression
├── WorkerRegistrationAndJsignSafeguardsTests.cs  # Worker safeguards
└── ...
```

Tests should exercise runtime behavior. Source-text, Markdown, Compose, and
design-document assertions are not part of the unit suite; deployment and
release checks live in `tests/ci/` and the release scripts.

Test totals and duration are not hardcoded in this document. Read current results
from each verification run's own output and delivery report.

Run `python3 -B tests/ci/test-signed-download-verification.py` to exercise the
runnable CI download verification sample against a fake HTTP server (SHA-256
match/mismatch, truncation, missing/invalid digest, HTTP errors, 429 retry, and
target preservation).

Run `python3 -B tests/ci/test-system-backup.py` to check archives and cutover
ordering. Set `SEALFORGE_TEST_BACKUP_POSTGRES=1` to also exercise native
PostgreSQL backup and restore in two temporary Docker projects. The test
does not connect to the SealForge deployment database.

Run `bash tests/ci/verify-tls-store.sh` to exercise the managed TLS certificate
store: single-identity generation, fail-closed validation, PEM import, CSR
round trip, rollback and IP SAN handling. It uses host `openssl`, temporary
directories and fixture certificates only.

NUPKG inner-signing tests cover extension-mode preservation, exact-path
selection, all-signed failures, package-candidate classification, the Web
picker's disabled/checked rows, and the 24-hour unreferenced prepared-input
sweep. Run the focused `NupkgPreflightTests`,
`NupkgInnerSigningProcessorTests`, `NupkgLimitPolicyEvaluatorTests`, and
`UserJobsUiTests` classes while iterating; the full suite remains the release
gate.

VSTO/ClickOnce tests cover bundle preflight/layout rules (local and ClickOnce
publish layouts, limits, unsafe or backslash entry names), the
`supportsVsto`/RSA permission gate, processor authorization, manifest signing
and timestamp/verification round trips, and the API contract (`supportsVsto`,
`SealForge-Vsto-Signing: v1`, `403` when VSTO is not enabled). Run the focused
`VstoBundlePreflightTests`, `VstoProcessorTests`, `VstoSigningTests`,
`VstoApiIntegrationTests`, and `VstoWindowsArtifactTests` classes while
iterating; the full suite remains the release gate.

## UI test selectors

Production markup carries no test-only attributes such as `data-testid`.
Tests find controls the same way a user or assistive technology does:

- Use role and accessible name (`button[name="Add"]`, `menuitem[name="LDAP"]`),
  a form field's label, or visible row text.
- Add `aria-label` only to controls that have no visible text, such as
  icon-only buttons. It must describe the action for screen readers.
- Scope repeated actions to their row, card, or dialog before selecting a
  button with a common label such as `Details` or `Delete`.
- Use existing semantic classes, or add a class that names the product region or
  action (`sf-token-wizard-scan-next`) when text alone is ambiguous. Do not add
  attributes or classes that exist only to encode test order.

Prefer accessible names over positional CSS. A selector that breaks when the
text changes should be reconsidered before the text is changed.

## Warning policy

The target is **zero warnings**; a clean build reports `0 Warning(s)`.
Previous runs' warning lists are not current verification evidence. `NU1900`
from an unreachable NuGet source means package vulnerability scanning did not
finish. Correct the source and rerun restore/build; suppressing the warning or
disabling the security scan is not a fix.

## Generated output directories

`graphify-out/` and `src/graphify-out/` contain generated code-analysis output.
They are excluded by `.graphifyignore` and are not treated as test/CI alarms.

## Docker Hub image publication

The tag-triggered release workflow publishes the Docker Hub images after the
full test suite passes. Registry credentials and the release signing keys exist
only in the protected `release` environment; branch and pull-request workflows
never receive them.

The workflow pushes multi-architecture (`linux/amd64`, `linux/arm64`) Web and
Worker images, records their image index digests in the signed
`release-metadata.json`, and creates the GitHub Release with the signed source
bundle. Production consumers run
`deploy/scripts/verify-production-images.sh` before Compose; the preflight
accepts linux/amd64 (primary) and linux/arm64 (alternative) hosts and rejects
manifests that do not publish the host platform. Read the tag and digests from
the signed release metadata rather than entering them manually. Local results
are not CI results: report the exact-head CI run separately.

## CI and release status

Full verification runs through `.github/workflows/ci.yml`:

- **Name:** `CI` — use this as the required status check in branch protection.
- **Triggers:** every branch `push`, `pull_request`, and `v*` tag push.

`release.yml` runs only for `v*` tags. It calls CI, builds and pushes
multi-architecture images to Docker Hub, builds the signed source bundle and
release metadata with the protected minisign secret, and creates the GitHub
Release. The GPG tag key stays local; PR and branch workflows never receive
release secrets.

`.github/workflows/vsto-windows-validation.yml` runs as a job of the `CI`
workflow on every push and pull request (as a reusable workflow, it also gates
the tag-triggered release): it generates a signed VSTO fixture on
`ubuntu-latest`, then on `windows-latest` runs `mage.exe -Verify` on both
manifests, checks the RFC 3161 timestamp element, and runs a tampered-manifest
negative test. It can also be dispatched manually. It proves Windows `mage.exe`
compatibility, not an Outlook add-in load (hosted Windows runners have no
Office).

Read CI results only from actual runs for the exact commit SHA. A commit with
`[skip ci]`, or outside trigger scope, has no PASS when no run exists. Report
local verification and remote CI separately.
