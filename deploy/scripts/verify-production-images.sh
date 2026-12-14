#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

# Verify the operator-provided production image contract before Compose reads
# docker-compose.prod.yml. Docker Hub authentication is read from the Docker
# config when present; public images also work anonymously. The preflight
# resolves tag-only references through the Registry v2 API so the registry tag
# is bound to the digest recorded in the protected release register before
# Compose uses it. No Docker buildx plugin is required.

VERSION="${SEALFORGE_IMAGE_VERSION:?SEALFORGE_IMAGE_VERSION is required from the protected release register}"
REGISTRY="${SEALFORGE_REGISTRY:-docker.io/sealforge}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
source "$ROOT/deploy/scripts/version-grammar.sh"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sealforge-image-preflight.XXXXXX")"
trap 'rm -rf -- "$WORK_DIR"' EXIT

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

[[ "$REGISTRY" =~ ^[A-Za-z0-9._:/-]+$ ]] \
    || fail "SEALFORGE_REGISTRY contains invalid characters."

pass() {
    printf 'PASS: %s\n' "$*"
}

is_strict_semver "$VERSION" \
    || fail "SEALFORGE_IMAGE_VERSION is not a strict SemVer release tag: $VERSION"

case "$(uname -m)" in
    x86_64|amd64) HOST_PLATFORM="linux/amd64" ;;
    aarch64|arm64) HOST_PLATFORM="linux/arm64" ;;
    *) fail "unsupported host architecture: $(uname -m); supported: linux/amd64, linux/arm64" ;;
esac

command -v docker >/dev/null 2>&1 || fail "docker CLI is required"
command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v python3 >/dev/null 2>&1 || fail "python3 is required"
docker info >/dev/null 2>&1 || fail "Docker Engine is unavailable; authenticate and start Docker before the preflight"

docker_config_auth_header() {
    local registry="$1"
    local config="${DOCKER_CONFIG:-${HOME:-/root}/.docker}/config.json"
    [[ -f "$config" ]] || return 0
    python3 - "$config" "$registry" <<'PY'
import base64
import json
import re
import sys

path, registry = sys.argv[1:]
try:
    with open(path, encoding="utf-8") as source:
        config = json.load(source)
except Exception:
    raise SystemExit(0)

auths = config.get("auths") or {}
if not isinstance(auths, dict):
    raise SystemExit(0)

def normalize(key):
    value = key.strip().rstrip("/")
    for prefix in ("https://", "http://"):
        if value.startswith(prefix):
            value = value[len(prefix):]
    return value

if registry == "docker.io":
    targets = {"docker.io", "index.docker.io", "index.docker.io/v1", "registry-1.docker.io"}
else:
    targets = {registry, normalize(registry)}

for key, entry in auths.items():
    if normalize(key) not in targets or not isinstance(entry, dict):
        continue
    auth = entry.get("auth")
    if not isinstance(auth, str) or not re.fullmatch(r"[A-Za-z0-9+/=]+", auth):
        continue
    try:
        decoded = base64.b64decode(auth, validate=True).decode("utf-8")
    except Exception:
        continue
    if ":" not in decoded:
        continue
    print(f"Basic {auth}")
    raise SystemExit(0)
PY
}

# Fetch one manifest (tag or digest reference) and print its verified top-level
# digest and platforms from the same response. Output lines are TAB-separated:
# DIGEST <64-hex>, MEDIA_TYPE <type>, PLATFORM <os>/<arch>.
inspect_index_manifest() {
    local reference="$1"
    local registry remainder host repo ref auth_header="" token=""
    local token_json="$WORK_DIR/token.json"
    local headers_file="$WORK_DIR/headers.txt"
    local body_file="$WORK_DIR/manifest.json"

    [[ "$reference" =~ ^([^/]+)/(.+)$ ]] \
        || fail "invalid image reference: $reference"
    registry="${BASH_REMATCH[1]}"
    remainder="${BASH_REMATCH[2]}"
    if [[ "$remainder" == *@* ]]; then
        repo="${remainder%%@*}"
        ref="${remainder#*@}"
        [[ "$ref" =~ ^sha256:[0-9a-f]{64}$ ]] \
            || fail "invalid digest reference: $reference"
    else
        repo="${remainder%:*}"
        ref="${remainder##*:}"
        [[ "$repo" != "$remainder" && -n "$ref" ]] \
            || fail "image reference must carry a tag or digest: $reference"
    fi
    [[ "$repo" =~ ^[a-z0-9._/-]+$ ]] \
        || fail "invalid image repository in reference: $reference"
    [[ "$ref" =~ ^[A-Za-z0-9_][A-Za-z0-9._:-]{0,127}$ ]] \
        || fail "invalid image tag or digest reference: $reference"

    if [[ "$registry" == "docker.io" ]]; then
        host="registry-1.docker.io"
    else
        host="$registry"
    fi
    [[ "$host" =~ ^[A-Za-z0-9._:-]+$ ]] \
        || fail "invalid image registry host: $host"

    local -a auth_args=()
    if [[ "$host" == "registry-1.docker.io" ]]; then
        auth_header="$(docker_config_auth_header docker.io)" || auth_header=""
        if [[ -n "$auth_header" ]]; then
            auth_args+=(-H "Authorization: $auth_header")
        fi
        rm -f -- "$token_json"
        curl -fsSL --retry 3 "${auth_args[@]}" \
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository:${repo}:pull" \
            -o "$token_json" \
            || fail "could not authenticate to Docker Hub for $reference; check network access and retry"
        token="$(python3 - "$token_json" <<'PY'
import json
import re
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    data = json.load(source)
token = data.get("token", "")
if not isinstance(token, str) or not token or not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", token):
    raise SystemExit(1)
print(token)
PY
)" || fail "Docker Hub returned an invalid pull token for $reference"
    else
        auth_header="$(docker_config_auth_header "$host")" || auth_header=""
    fi

    local -a header_args=(
        -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
    )
    if [[ -n "$token" ]]; then
        header_args+=(-H "Authorization: Bearer $token")
    elif [[ -n "$auth_header" ]]; then
        header_args+=(-H "Authorization: $auth_header")
    fi

    rm -f -- "$headers_file" "$body_file"
    curl -fsSL --retry 3 -D "$headers_file" -o "$body_file" "${header_args[@]}" \
        "https://${host}/v2/${repo}/manifests/${ref}" \
        || fail "could not inspect $reference; run docker login docker.io and verify the protected release register"

    python3 - "$headers_file" "$body_file" "$reference" <<'PY'
import hashlib
import json
import re
import sys

headers_path, body_path, reference = sys.argv[1:]
try:
    with open(body_path, "rb") as source:
        body = source.read()
except OSError:
    raise SystemExit(f"ERROR: registry returned no manifest body for {reference}")

if not body:
    raise SystemExit(f"ERROR: registry returned an empty manifest for {reference}")

with open(headers_path, encoding="iso-8859-1") as source:
    digest_headers = []
    for line in source:
        name, separator, value = line.partition(":")
        if separator and name.strip().lower() == "docker-content-digest":
            digest_headers.append(value.strip())

if len(digest_headers) != 1 or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest_headers[0]):
    raise SystemExit(
        f"ERROR: registry response has no single canonical Docker-Content-Digest for {reference}"
    )

actual = "sha256:" + hashlib.sha256(body).hexdigest()
if digest_headers[0] != actual:
    raise SystemExit(
        f"ERROR: registry digest header does not match the response body for {reference}"
    )

if "@sha256:" in reference:
    _, requested = reference.rsplit("@", 1)
    if actual != requested:
        raise SystemExit(
            f"ERROR: registry digest does not match the requested digest reference for {reference}"
        )

try:
    manifest = json.loads(body.decode("utf-8"))
except Exception:
    raise SystemExit(f"ERROR: registry returned invalid JSON for {reference}")

media_type = manifest.get("mediaType", "") if isinstance(manifest, dict) else ""
if media_type not in (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
):
    raise SystemExit(
        f"ERROR: registry reference is not an image index for {reference} (mediaType={media_type or 'missing'})"
    )

manifests = manifest.get("manifests")
if not isinstance(manifests, list) or not manifests:
    raise SystemExit(f"ERROR: image index has no manifests for {reference}")

print(f"DIGEST\t{actual[len('sha256:'):]}")
print(f"MEDIA_TYPE\t{media_type}")
for entry in manifests:
    if not isinstance(entry, dict):
        raise SystemExit(f"ERROR: invalid manifest entry in image index for {reference}")
    platform = entry.get("platform")
    if not isinstance(platform, dict):
        continue
    os_name = platform.get("os")
    arch = platform.get("architecture")
    if isinstance(os_name, str) and isinstance(arch, str) and os_name and arch:
        print(f"PLATFORM\t{os_name}/{arch}")
PY
}

verify_official_nginx() {
    local nginx_ref
    nginx_ref="$(docker compose --project-directory "$ROOT" -f "$ROOT/docker-compose.yml" config --format json nginx 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["services"]["nginx"]["image"])')" || fail "docker compose config --format json nginx failed or produced invalid JSON"
    [[ -n "$nginx_ref" ]] \
        || fail "nginx image reference empty from compose config"
    if [[ "$nginx_ref" =~ ^docker\.io/library/nginx:[0-9]+\.[0-9]+\.[0-9]+-alpine@sha256:([0-9a-f]{64})$ ]]; then
        local pin="${BASH_REMATCH[1]}"
        local parsed line key value host_seen=false digest=""
        if ! parsed="$(inspect_index_manifest "docker.io/library/nginx@sha256:${pin}")"; then
            exit 1
        fi
        while IFS=$'\t' read -r key value; do
            case "$key" in
                DIGEST) digest="$value" ;;
                PLATFORM)
                    [[ "$value" == "$HOST_PLATFORM" ]] && host_seen=true ;;
            esac
        done <<<"$parsed"
        [[ "$digest" == "$pin" ]] \
            || fail "official nginx image digest does not match the compose pin"
        [[ "$host_seen" == true ]] \
            || fail "official nginx image does not publish platform $HOST_PLATFORM"
        pass "official nginx image verified for $HOST_PLATFORM"
    else
        fail "nginx image from compose config is not a pinned official alpine index: $nginx_ref"
    fi
}

inspect_image() {
    local component="$1"
    local digest_var="SEALFORGE_${component^^}_IMAGE_DIGEST"
    local digest="${!digest_var:-}"
    local tag_reference=""
    local parsed line key value
    local actual_digest=""
    local digest_count=0
    local platform_count=0
    local host_platform_seen=false
    local platform

    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] \
        || fail "$digest_var must be the 64-character lowercase SHA-256 index digest from the protected release register"

    case "$component" in
        WEB) tag_reference="${REGISTRY}/web:${VERSION}" ;;
        WORKER) tag_reference="${REGISTRY}/worker-jsign:${VERSION}" ;;
        *) fail "unknown production image component: $component" ;;
    esac

    if ! parsed="$(inspect_index_manifest "$tag_reference")"; then
        exit 1
    fi
    while IFS=$'\t' read -r key value; do
        case "$key" in
            DIGEST)
                digest_count=$((digest_count + 1))
                actual_digest="$value"
                ;;
            PLATFORM)
                platform="$value"
                # Attestation manifests (provenance/SBOM) surface as
                # unknown/unknown in the index — they are not runnable platforms
                # and must not fail the platform gate.
                [[ "$platform" == "unknown/unknown" ]] && continue
                platform_count=$((platform_count + 1))
                [[ "$platform" == "linux/amd64" || "$platform" == "linux/arm64" ]] \
                    || fail "$tag_reference publishes unsupported platform: $platform (supported: linux/amd64, linux/arm64)"
                [[ "$platform" == "$HOST_PLATFORM" ]] && host_platform_seen=true
                ;;
        esac
    done <<<"$parsed"

    [[ "$digest_count" -eq 1 && "$actual_digest" =~ ^[0-9a-f]{64}$ ]] \
        || fail "registry inspection did not return exactly one top-level sha256 image index digest for $tag_reference"

    [[ "$actual_digest" == "$digest" ]] \
        || fail "registry digest does not match the protected release register for $tag_reference"

    [[ "$platform_count" -gt 0 ]] \
        || fail "$tag_reference does not publish a detectable runnable platform"
    [[ "$host_platform_seen" == true ]] \
        || fail "$tag_reference does not publish the host platform $HOST_PLATFORM"

    pass "$component image tag digest and $HOST_PLATFORM manifest verified"
}

inspect_image WEB
inspect_image WORKER
verify_official_nginx

pass "production image preflight passed for $VERSION ($HOST_PLATFORM)"
