#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
work="$(mktemp -d "${TMPDIR:-/tmp}/sealforge-image-preflight.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

fake_bin="$work/bin"
fixtures="$work/fixtures"
mkdir -p "$fake_bin" "$fixtures"
other_digest="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

python3 - "$fixtures" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])

def index(platforms: list[tuple[str, str]], label: str) -> bytes:
    manifests = []
    for i, (os_name, arch) in enumerate(platforms):
        manifests.append({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "size": 100 + i,
            "digest": "sha256:" + format(i + 1, "064x"),
            "platform": {"os": os_name, "architecture": arch},
        })
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": manifests,
        "annotations": {"fixture": label},
    }, separators=(",", ":")).encode()

for component in ("web", "worker"):
    for name, platforms in {
        "match": [("linux", "amd64"), ("linux", "arm64"), ("unknown", "unknown")],
        "arm64-only": [("linux", "arm64")],
        "amd64-only": [("linux", "amd64")],
        "both": [("linux", "arm64"), ("linux", "amd64")],
        "unsupported-platform": [("linux", "ppc64le")],
    }.items():
        (root / f"{component}-{name}.json").write_bytes(index(platforms, f"{component}-{name}"))

for name, platforms in {
    "match": [("linux", "amd64"), ("linux", "arm64")],
    "missing-host-platform": [("linux", "amd64")],
}.items():
    data = index(platforms, f"nginx-{name}")
    (root / f"nginx-{name}.json").write_bytes(data)
    (root / f"nginx-{name}.pin").write_text(hashlib.sha256(data).hexdigest())
PY

cat > "$fake_bin/docker" <<'DOCKER'
#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${1:-}" == info ]]; then
    exit 0
fi

if [[ "$1" == compose && "$2" == --project-directory && "$4" == -f && "$6" == config && "$7" == --format && "$8" == json && "$9" == nginx ]]; then
    if [[ "${FAKE_DOCKER_MODE:-match}" == malformed-official-pin ]]; then
        printf '{"services":{"nginx":{"image":"docker.io/library/nginx:latest"}}}\n'
    else
        printf '{"services":{"nginx":{"image":"docker.io/library/nginx:1.30.8-alpine@sha256:%s"}}}\n' "${FAKE_NGINX_DIGEST}"
    fi
    exit 0
fi

printf 'unexpected fake docker call: %s\n' "$*" >&2
exit 1
DOCKER
chmod 0755 "$fake_bin/docker"

cat > "$fake_bin/curl" <<'CURL'
#!/usr/bin/env bash
set -Eeuo pipefail

out=""
headers=""
url=""
while (($#)); do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -D) headers="$2"; shift 2 ;;
        -H|--retry) shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done

if [[ "$url" == https://auth.docker.io/token* ]]; then
    payload='{"token":"fixture-token"}'
    if [[ -n "$out" ]]; then printf '%s\n' "$payload" >"$out"; else printf '%s\n' "$payload"; fi
    exit 0
fi

mode="${FAKE_DOCKER_MODE:-match}"
fixture_mode="$mode"
case "$mode" in
    digest-mismatch|header-mismatch|missing-digest-header|single-manifest) fixture_mode=match ;;
esac
body_file=""
if [[ "$url" == https://registry-1.docker.io/v2/library/nginx/manifests/sha256:* ]]; then
    if [[ "$mode" == missing-host-platform ]]; then
        body_file="$FAKE_FIXTURES/nginx-missing-host-platform.json"
    else
        body_file="$FAKE_FIXTURES/nginx-match.json"
    fi
elif [[ "$url" == https://registry-1.docker.io/v2/sealforge/web/manifests/* ]]; then
    body_file="$FAKE_FIXTURES/web-${fixture_mode}.json"
elif [[ "$url" == https://registry-1.docker.io/v2/sealforge/worker-jsign/manifests/* ]]; then
    body_file="$FAKE_FIXTURES/worker-${fixture_mode}.json"
else
    printf 'unexpected fake curl URL: %s\n' "$url" >&2
    exit 22
fi

if [[ "$mode" == single-manifest ]]; then
    printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}' >"$out"
else
    cp -- "$body_file" "$out"
fi

digest="$(sha256sum "$out" | awk '{print $1}')"
if [[ "$mode" == header-mismatch ]]; then
    digest="0000000000000000000000000000000000000000000000000000000000000000"
fi
if [[ "$mode" != missing-digest-header ]]; then
    printf 'Docker-Content-Digest: sha256:%s\r\n' "$digest" >"$headers"
else
    printf 'Content-Type: application/json\r\n' >"$headers"
fi
CURL
chmod 0755 "$fake_bin/curl"

cat > "$fake_bin/uname" <<'UNAME'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${1:-}" == -m ]]; then
    printf '%s\n' "${FAKE_HOST_ARCH:-aarch64}"
else
    exec /usr/bin/uname "$@"
fi
UNAME
chmod 0755 "$fake_bin/uname"

run_preflight() {
    local version="$1"
    local docker_mode="$2"
    local host_arch="${3:-aarch64}"
    local fixture_mode="$docker_mode"
    case "$fixture_mode" in
        digest-mismatch|header-mismatch|missing-digest-header|single-manifest) fixture_mode=match ;;
    esac
    local web_digest worker_digest nginx_mode nginx_digest
    web_digest="$(sha256sum "$fixtures/web-${fixture_mode}.json" | awk '{print $1}')"
    worker_digest="$(sha256sum "$fixtures/worker-${fixture_mode}.json" | awk '{print $1}')"
    if [[ "$docker_mode" == digest-mismatch ]]; then
        web_digest="$other_digest"
        worker_digest="$other_digest"
    fi
    nginx_mode=match
    [[ "$docker_mode" == missing-host-platform ]] && nginx_mode=missing-host-platform
    nginx_digest="$(cat "$fixtures/nginx-${nginx_mode}.pin")"

    env \
        PATH="$fake_bin:$PATH" \
        SEALFORGE_IMAGE_VERSION="$version" \
        SEALFORGE_WEB_IMAGE_DIGEST="$web_digest" \
        SEALFORGE_WORKER_IMAGE_DIGEST="$worker_digest" \
        FAKE_FIXTURES="$fixtures" \
        FAKE_DOCKER_MODE="$docker_mode" \
        FAKE_HOST_ARCH="$host_arch" \
        FAKE_NGINX_DIGEST="$nginx_digest" \
        bash "$ROOT/deploy/scripts/verify-production-images.sh"
}

LAST_OUTPUT=""
run_expect_rc() {
    local expected="$1"
    local label="$2"
    shift 2

    set +e
    LAST_OUTPUT="$("$@" 2>&1)"
    local actual=$?
    set -e

    if [[ "$actual" != "$expected" ]]; then
        printf 'FAIL: %s (expected rc=%s, got rc=%s)\n%s\n' \
            "$label" "$expected" "$actual" "$LAST_OUTPUT" >&2
        exit 1
    fi
    printf 'PASS: %s (rc=%s)\n' "$label" "$actual"
}

# ---------------------------------------------------------------------------
# Cross-contract version grammar: builder and preflight accept/reject the
# IDENTICAL set.  Asserted here because the preflight sources
# deploy/scripts/version-grammar.sh (shared with build-release.sh).
# ---------------------------------------------------------------------------
source "$ROOT/deploy/scripts/version-grammar.sh"

cross_contract_report=""
for version in \
    v1.2.3 \
    v1.2.3-alpha.1 \
    v1.2.3-- \
    v1.2.3-alpha.-; do
    if is_strict_semver "$version"; then
        cross_contract_report+="ACCEPT: $version"$'\n'
    else
        printf 'FAIL: cross-contract — shared validator rejected %s (expected ACCEPT)\n' "$version" >&2
        exit 1
    fi
done
for version in \
    v1.2.3+build.5 \
    v1.2.3.4 \
    v1.2.3..x \
    v01.2.3 \
    v1.2.3-01; do
    if ! is_strict_semver "$version"; then
        cross_contract_report+="REJECT: $version"$'\n'
    else
        printf 'FAIL: cross-contract — shared validator accepted %s (expected REJECT)\n' "$version" >&2
        exit 1
    fi
done
printf 'Cross-contract version grammar matrix (shared deploy/scripts/version-grammar.sh):\n%s' "$cross_contract_report"

# ---------------------------------------------------------------------------
# Builder path: exercise build-release.sh --version directly to prove
# the builder sources version-grammar.sh and calls is_strict_semver
# (not its former inline regex).  The builder must accept/reject the
# IDENTICAL set as the preflight.
# ---------------------------------------------------------------------------
builder_accept_count=0
builder_reject_count=0
for version in \
    v1.2.3 \
    v1.2.3-alpha.1 \
    v1.2.3-- \
    v1.2.3-alpha.-; do
    tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/sealforge-builder-grammar.XXXXXX")"
    set +e
    stderr_output="$(bash "$ROOT/tests/ci/build-release.sh" --version "$version" --check --output-dir "$tmpdir" 2>&1 >/dev/null)"
    actual=$?
    set -e
    rm -rf -- "$tmpdir"
    # Version check must pass — the builder may fail later (dirty tree,
    # manifest mismatch) but must NOT fail on version grammar.
    if [[ "$stderr_output" == *"invalid release version"* ]]; then
        printf 'FAIL: builder-path — build-release.sh rejected %s (expected ACCEPT via is_strict_semver)\n' "$version" >&2
        printf 'stderr: %s\n' "$stderr_output" >&2
        exit 1
    fi
    builder_accept_count=$((builder_accept_count + 1))
done
for version in \
    v1.2.3+build.5 \
    v1.2.3.4 \
    v1.2.3..x \
    v01.2.3 \
    v1.2.3-01; do
    tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/sealforge-builder-grammar.XXXXXX")"
    set +e
    stderr_output="$(bash "$ROOT/tests/ci/build-release.sh" --version "$version" --check --output-dir "$tmpdir" 2>&1 >/dev/null)"
    actual=$?
    set -e
    rm -rf -- "$tmpdir"
    # Version check must fail with "invalid release version".
    if [[ "$stderr_output" != *"invalid release version"* ]]; then
        printf 'FAIL: builder-path — build-release.sh accepted %s (expected REJECT via is_strict_semver)\n' "$version" >&2
        printf 'stderr: %s\n' "$stderr_output" >&2
        exit 1
    fi
    builder_reject_count=$((builder_reject_count + 1))
done
printf 'Builder-path version grammar: %s accept / %s reject (matches preflight matrix)\n' "$builder_accept_count" "$builder_reject_count"

# ---------------------------------------------------------------------------
# Preflight regression matrix (registry API path; fake docker rejects buildx)
# ---------------------------------------------------------------------------

for version in \
    v1.2.3 \
    v1.2.3-alpha.1 \
    v1.2.3-- \
    v1.2.3-alpha.-; do
    run_expect_rc 0 "valid strict SemVer and Docker tag $version" run_preflight "$version" match
done

for version in \
    v1.2.3+build.5 \
    v1.2.3-alpha+build.5 \
    v1.2.3.4 \
    v1.2.3..x \
    v01.2.3 \
    v1.2.3-01; do
    # '+' is valid SemVer metadata but invalid in the Docker tag used by buildx.
    run_expect_rc 1 "invalid SemVer/Docker tag rejected: $version" run_preflight "$version" match
done

for bad_mode in header-mismatch missing-digest-header single-manifest; do
    run_expect_rc 1 \
        "malformed or unverifiable registry manifest rejected: $bad_mode" \
        run_preflight v1.2.3 "$bad_mode"
done
run_expect_rc 1 \
    "digest header/body mismatch rejected" \
    run_preflight v1.2.3 header-mismatch
[[ "$LAST_OUTPUT" == *"digest header does not match the response body"* ]] || {
    printf 'FAIL: digest header/body mismatch did not report the response-body check\n%s\n' "$LAST_OUTPUT" >&2
    exit 1
}

run_expect_rc 1 \
    "mismatched tag-to-register digest rejected" \
    run_preflight v1.2.3 digest-mismatch
[[ "$LAST_OUTPUT" == *"does not match the protected release register"* ]] || {
    printf 'FAIL: digest mismatch did not report the register comparison failure\n%s\n' "$LAST_OUTPUT" >&2
    exit 1
}

run_expect_rc 0 \
    "arm64 host accepts an arm64 manifest" \
    run_preflight v1.2.3 match aarch64

run_expect_rc 0 \
    "amd64 host accepts an amd64 manifest" \
    run_preflight v1.2.3 amd64-only x86_64

run_expect_rc 0 \
    "multi-arch manifest accepted on arm64" \
    run_preflight v1.2.3 both aarch64

run_expect_rc 0 \
    "multi-arch manifest accepted on amd64" \
    run_preflight v1.2.3 both x86_64

run_expect_rc 1 \
    "amd64 host rejects an arm64-only manifest" \
    run_preflight v1.2.3 arm64-only x86_64
[[ "$LAST_OUTPUT" == *"does not publish the host platform linux/amd64"* ]] || {
    printf 'FAIL: arm64-only manifest did not report the missing host platform\n%s\n' "$LAST_OUTPUT" >&2
    exit 1
}

run_expect_rc 1 \
    "arm64 host rejects an amd64-only manifest" \
    run_preflight v1.2.3 amd64-only aarch64
[[ "$LAST_OUTPUT" == *"does not publish the host platform linux/arm64"* ]] || {
    printf 'FAIL: amd64-only manifest did not report the missing host platform\n%s\n' "$LAST_OUTPUT" >&2
    exit 1
}

run_expect_rc 1 \
    "unsupported platform rejected" \
    run_preflight v1.2.3 unsupported-platform aarch64
[[ "$LAST_OUTPUT" == *"unsupported platform"* ]] || {
    printf 'FAIL: platform-set failure did not report the unsupported platform\n%s\n' "$LAST_OUTPUT" >&2
    exit 1
}

run_expect_rc 1 \
    "unsupported host architecture rejected" \
    run_preflight v1.2.3 match riscv64
[[ "$LAST_OUTPUT" == *"unsupported host architecture"* ]] || {
    printf 'FAIL: host failure did not report the unsupported host architecture\n%s\n' "$LAST_OUTPUT" >&2
    exit 1
}

# Official nginx index: malformed pin (no alpine suffix) must reject.
run_expect_rc 1 \
    "malformed official nginx pin rejected" \
    run_preflight v1.2.3 malformed-official-pin aarch64

# Official nginx index: missing host platform must reject.
run_expect_rc 1 \
    "missing host platform in official nginx index rejected" \
    run_preflight v1.2.3 missing-host-platform aarch64

printf 'Production image preflight regression matrix: PASS\n'
