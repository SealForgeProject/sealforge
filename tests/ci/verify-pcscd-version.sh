#!/usr/bin/env bash
set -Eeuo pipefail

# Verify the worker image contains the pinned pcsc-lite version.
# Requires Docker. Fails when Docker is unavailable — version
# verification is mandatory; silently skipping defeats its purpose.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

WORKER_IMAGE="${SEALFORGE_WORKER_IMAGE:-sealforge-worker-hotplug:test}"
MINIMUM_VERSION="2.5.5"
PINNED_VERSION="${SEALFORGE_PCSCD_PINNED_VERSION:-2.5.5}"
readonly DOCKER_TIMEOUT=30

# ── Docker availability ──

if ! command -v docker >/dev/null 2>&1; then
    printf 'FAIL: docker CLI is not installed\n' >&2
    exit 1
fi

if ! docker info >/dev/null 2>&1; then
    printf 'FAIL: Docker Engine is not reachable\n' >&2
    exit 1
fi

# ── Check if the test image exists ──

if ! docker image inspect "$WORKER_IMAGE" >/dev/null 2>&1; then
    printf 'FAIL: worker test image %s is not available\n' "$WORKER_IMAGE" >&2
    exit 1
fi

# ── Cleanup trap ──

cleanup() {
    # Kill any dangling docker run spawned under timeout
    if [[ -n "${version_pid:-}" ]] && kill -0 "$version_pid" 2>/dev/null; then
        kill "$version_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# ── Run pcscd --version inside the image ──

# The image ENTRYPOINT is the .NET worker, so pcscd must be invoked
# explicitly via --entrypoint. pcscd lives at /usr/local/sbin (source build).
version_output=""
if version_output="$(timeout "$DOCKER_TIMEOUT" \
    docker run --rm \
        --entrypoint /usr/local/sbin/pcscd \
        "$WORKER_IMAGE" \
        --version 2>&1)"; then
    : # captured in version_output
else
    rc=$?
    if (( rc == 124 )); then
        printf 'FAIL: pcscd --version timed out after %ss\n' "$DOCKER_TIMEOUT" >&2
    else
        printf 'FAIL: could not run pcscd --version (exit %d): %s\n' "$rc" "$version_output" >&2
    fi
    exit 1
fi

# ── Parse version ──

detected_version="$(printf '%s\n' "$version_output" | grep -oP 'pcsc-lite version \K[0-9]+\.[0-9]+\.[0-9]+' || true)"

if [[ -z "$detected_version" ]]; then
    printf 'FAIL: could not parse pcsc-lite version from output:\n%s\n' "$version_output" >&2
    exit 1
fi

printf 'PASS: pcsc-lite detected version: %s\n' "$detected_version"

# ── Version comparison ──

compare_versions() {
    local a_major="${1%%.*}"; local a_rest="${1#*.}"
    local a_minor="${a_rest%%.*}"; local a_patch="${a_rest##*.}"

    local b_major="${2%%.*}"; local b_rest="${2#*.}"
    local b_minor="${b_rest%%.*}"; local b_patch="${b_rest##*.}"

    if (( a_major != b_major )); then
        (( a_major > b_major )) && return 0 || return 1
    fi
    if (( a_minor != b_minor )); then
        (( a_minor > b_minor )) && return 0 || return 1
    fi
    (( a_patch >= b_patch )) && return 0 || return 1
}

if compare_versions "$detected_version" "$MINIMUM_VERSION"; then
    printf 'PASS: pcsc-lite %s meets minimum %s\n' "$detected_version" "$MINIMUM_VERSION"
else
    printf 'FAIL: pcsc-lite %s is below minimum %s\n' "$detected_version" "$MINIMUM_VERSION" >&2
    exit 1
fi

# ── Pinned version check ──

if [[ "$detected_version" == "$PINNED_VERSION" ]]; then
    printf 'PASS: pcsc-lite version matches pinned version %s\n' "$PINNED_VERSION"
elif [[ -n "${SEALFORGE_PCSCD_EXACT_PIN:-}" ]]; then
    printf 'FAIL: pcsc-lite %s does not match exact pinned version %s\n' \
        "$detected_version" "$PINNED_VERSION" >&2
    exit 1
else
    printf 'PASS: pcsc-lite exact pin not required (%s >= %s)\n' \
        "$detected_version" "$MINIMUM_VERSION"
fi

printf '%s\n' 'pcsc-lite version verification passed.'
