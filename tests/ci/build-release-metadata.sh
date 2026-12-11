#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

# Generate and minisign the release metadata consumed by the TUI.
# Run this after the Docker Hub images are published and their index digests
# are recorded. The tag must point exactly at HEAD.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
source "$ROOT/deploy/scripts/version-grammar.sh"

VERSION=""
WEB_DIGEST=""
WORKER_DIGEST=""
SIGNING_KEY=""
SIGNING_PUBLIC_KEY=""
TAG_SIGNER_FINGERPRINT=""
OUTPUT_DIR=""

usage() {
    cat <<'EOF'
Usage: tests/ci/build-release-metadata.sh [options]

Options:
  --version VERSION        Release tag/version (required).
  --web-digest DIGEST      Web image index digest, sha256:<64-hex> (required).
  --worker-digest DIGEST   Worker image index digest, sha256:<64-hex> (required).
  --signing-key FILE       Minisign secret key (required).
  --signing-public-key FILE
                           Minisign public key; avoids a second password prompt.
  --tag-signer-fingerprint FP
                           Pinned GPG fingerprint for the annotated release tag (required).
  --output-dir DIR         Destination directory (default: ./dist/release).
  --help, -h               Show this help.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --web-digest) WEB_DIGEST="$2"; shift 2 ;;
        --worker-digest) WORKER_DIGEST="$2"; shift 2 ;;
        --signing-key) SIGNING_KEY="$2"; shift 2 ;;
        --signing-public-key) SIGNING_PUBLIC_KEY="$2"; shift 2 ;;
        --tag-signer-fingerprint) TAG_SIGNER_FINGERPRINT="$2"; shift 2 ;;
        --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
        --help|-h) usage; exit 0 ;;
        *) printf 'ERROR: unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done

[[ -n "$VERSION" ]] || { printf '%s\n' 'ERROR: --version is required.' >&2; exit 1; }
is_strict_semver "$VERSION" || { printf 'ERROR: invalid release version: %s\n' "$VERSION" >&2; exit 1; }
[[ -n "$WEB_DIGEST" && -n "$WORKER_DIGEST" ]] || { printf '%s\n' 'ERROR: both --web-digest and --worker-digest are required.' >&2; exit 1; }
[[ -n "$SIGNING_KEY" && -f "$SIGNING_KEY" ]] || { printf '%s\n' 'ERROR: --signing-key is required and must be a file.' >&2; exit 1; }
[[ "$TAG_SIGNER_FINGERPRINT" =~ ^[0-9A-Fa-f]{16,64}$ ]] || { printf '%s\n' 'ERROR: --tag-signer-fingerprint is required and must be a GPG fingerprint.' >&2; exit 1; }
command -v minisign >/dev/null 2>&1 || { printf '%s\n' 'ERROR: minisign is required.' >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { printf '%s\n' 'ERROR: python3 is required.' >&2; exit 1; }
OUTPUT_DIR="${OUTPUT_DIR:-$ROOT/dist/release}"

normalize_digest() {
    local value="${1#sha256:}"
    [[ "$value" =~ ^[0-9a-f]{64}$ ]] || {
        printf 'ERROR: invalid image digest: %s\n' "$1" >&2
        exit 1
    }
    printf 'sha256:%s\n' "$value"
}

WEB_DIGEST="$(normalize_digest "$WEB_DIGEST")"
WORKER_DIGEST="$(normalize_digest "$WORKER_DIGEST")"

git -C "$ROOT" show-ref --verify --quiet "refs/tags/$VERSION" \
    || { printf 'ERROR: release tag is missing locally: %s\n' "$VERSION" >&2; exit 1; }
[[ "$(git -C "$ROOT" cat-file -t "refs/tags/$VERSION")" == tag ]] \
    || { printf 'ERROR: release tag must be annotated and signed: %s\n' "$VERSION" >&2; exit 1; }
[[ "$(git -C "$ROOT" rev-parse "refs/tags/$VERSION^{commit}")" == "$(git -C "$ROOT" rev-parse HEAD)" ]] \
    || { printf 'ERROR: release tag %s does not point at HEAD.\n' "$VERSION" >&2; exit 1; }
status_output="$(git -C "$ROOT" verify-tag --raw "$VERSION" 2>&1)" \
    || { printf 'ERROR: release tag signature verification failed: %s\n' "$VERSION" >&2; printf '%s\n' "$status_output" >&2; exit 1; }
actual_fingerprint="$(printf '%s\n' "$status_output" | python3 -c '
import re
import sys
for line in sys.stdin:
    if line.startswith("[GNUPG:] VALIDSIG "):
        fields = line.split()
        fingerprints = [value for value in fields[2:] if re.fullmatch(r"[0-9A-Fa-f]{40,64}", value)]
        print(fingerprints[-1].upper() if fingerprints else "")
        break
')"
[[ "$actual_fingerprint" == "${TAG_SIGNER_FINGERPRINT^^}" ]] \
    || { printf 'ERROR: release tag signer fingerprint mismatch (expected %s, got %s)\n' "$TAG_SIGNER_FINGERPRINT" "${actual_fingerprint:-none}" >&2; exit 1; }

commit="$(git -C "$ROOT" rev-parse HEAD)"
mkdir -p -- "$OUTPUT_DIR"
metadata="$OUTPUT_DIR/release-metadata.json"
signature="$OUTPUT_DIR/release-metadata.json.minisig"
public_key="$(mktemp "${TMPDIR:-/tmp}/sealforge-public.XXXXXX")"
trap 'rm -f "$public_key"' EXIT

python3 - "$metadata" "$VERSION" "$commit" "$WEB_DIGEST" "$WORKER_DIGEST" <<'PY'
import json
import sys

path, tag, commit, web_digest, worker_digest = sys.argv[1:]
data = {
    "schema": 1,
    "tag": tag,
    "commit": commit,
    "platforms": ["linux/amd64", "linux/arm64"],
    "web": {
        "repository": "docker.io/sealforge/web",
        "digest": web_digest,
    },
    "worker": {
        "repository": "docker.io/sealforge/worker-jsign",
        "digest": worker_digest,
    },
}
with open(path, "w", encoding="utf-8") as target:
    json.dump(data, target, indent=2, sort_keys=True)
    target.write("\n")
PY

minisign -S -q -s "$SIGNING_KEY" -x "$signature" -m "$metadata"
if [[ -n "$SIGNING_PUBLIC_KEY" ]]; then
    [[ -f "$SIGNING_PUBLIC_KEY" ]] \
        || { printf 'ERROR: --signing-public-key is not readable: %s\n' "$SIGNING_PUBLIC_KEY" >&2; exit 1; }
    public_key="$SIGNING_PUBLIC_KEY"
    trap 'rm -f "$public_key"' EXIT
else
    public_key="$(mktemp "${TMPDIR:-/tmp}/sealforge-public.XXXXXX")"
    trap 'rm -f "$public_key"' EXIT
    minisign -R -s "$SIGNING_KEY" -p "$public_key" >/dev/null
fi
minisign -V -q -x "$signature" -p "$public_key" -m "$metadata"

python3 - "$ROOT/scripts/bootstrap.sh" "$ROOT/tui/sealforge-tui.sh" "$public_key" <<'PY'
import re
import sys
from pathlib import Path

bootstrap, tui, derived = map(Path, sys.argv[1:])
pattern = re.compile(r"^RW[A-Za-z0-9+/=]+$")

def read_public(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.search(r"RW[A-Za-z0-9+/=]+", line)
        if match:
            return match.group(0)
    raise SystemExit(f"minisign public key not found in {path}")

actual = read_public(derived)
for path in (bootstrap, tui):
    if read_public(path) != actual:
        raise SystemExit(f"embedded minisign public key does not match the signing key: {path}")
print("Embedded minisign public keys: PASS")
PY

printf 'Signed release metadata generated in %s\n' "$OUTPUT_DIR"
printf '  %s\n  %s\n' "$(basename "$metadata")" "$(basename "$signature")"
