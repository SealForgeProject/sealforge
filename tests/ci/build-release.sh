#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
source "$ROOT/deploy/scripts/version-grammar.sh"
VERSION=""
OUTPUT_DIR=""
SIGNING_KEY=""
SIGNING_PUBLIC_KEY=""
TAG_SIGNER_FINGERPRINT=""
ALLOW_DIRTY=false
CHECK_ONLY=false

usage() {
    cat <<'EOF'
Usage: tests/ci/build-release.sh [options]

Options:
  --version VERSION       Release tag/version (required).
  --output-dir DIR       Destination directory (default: ./dist/release).
  --signing-key FILE     Minisign secret key (required for a signed release).
  --signing-public-key FILE
                         Minisign public key; avoids a second password prompt.
                         Must match the secret key and the embedded trust root.
  --tag-signer-fingerprint FP
                         Pinned GPG fingerprint required for an annotated signed tag.
  --allow-dirty          Allow a dirty worktree (local inspection only).
  --check                Build and verify hashes without producing a signature.
  --help                 Show this help.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
        --signing-key) SIGNING_KEY="$2"; shift 2 ;;
        --signing-public-key) SIGNING_PUBLIC_KEY="$2"; shift 2 ;;
        --tag-signer-fingerprint) TAG_SIGNER_FINGERPRINT="$2"; shift 2 ;;
        --allow-dirty) ALLOW_DIRTY=true; shift ;;
        --check) CHECK_ONLY=true; shift ;;
        --help|-h) usage; exit 0 ;;
        *) printf 'ERROR: unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
done

[[ -n "$VERSION" ]] || { printf '%s\n' 'ERROR: --version is required (release version must be explicit, never inferred).' >&2; exit 1; }
is_strict_semver "$VERSION" \
    || { printf 'ERROR: invalid release version: %s\n' "$VERSION" >&2; exit 1; }
OUTPUT_DIR="${OUTPUT_DIR:-$ROOT/dist/release}"

if [[ "$ALLOW_DIRTY" != true ]]; then
    [[ -z "$(git -C "$ROOT" status --porcelain --untracked-files=all)" ]] \
        || { printf '%s\n' "ERROR: release build requires a clean git worktree (use --allow-dirty only for local checks)." >&2; exit 1; }
fi

# Defense-in-depth: in signed mode, reject assume-unchanged / skip-worktree
# index flags that can hide worktree modifications from status checks.
# The Python packager reads from verified HEAD blobs, so this is a safety
# net — any file flagged here is a sign something tried to bypass.
if [[ "$CHECK_ONLY" != true ]]; then
    flagged="$(git -C "$ROOT" ls-files -v | grep -E '^[a-z]|^S' || true)"
    if [[ -n "$flagged" ]]; then
        printf 'ERROR: signed release rejected — worktree has assume-unchanged or skip-worktree flagged files:\n%s\n' "$flagged" >&2
        exit 1
    fi
fi

command -v python3 >/dev/null 2>&1 || { printf '%s\n' 'ERROR: python3 is required.' >&2; exit 1; }
if [[ "$CHECK_ONLY" != true ]]; then
    [[ -n "$SIGNING_KEY" && -f "$SIGNING_KEY" ]] \
        || { printf '%s\n' 'ERROR: --signing-key is required for a signed release.' >&2; exit 1; }
    command -v minisign >/dev/null 2>&1 || { printf '%s\n' 'ERROR: minisign is required for a signed release.' >&2; exit 1; }
    [[ "$ALLOW_DIRTY" != true ]] \
        || { printf '%s\n' 'ERROR: --allow-dirty is forbidden for a signed release; signing must happen on a clean verified tree.' >&2; exit 1; }
fi

verify_release_tag() {
    [[ "$TAG_SIGNER_FINGERPRINT" =~ ^[0-9A-Fa-f]{16,64}$ ]] \
        || { printf '%s\n' 'ERROR: --tag-signer-fingerprint is required and must be a GPG fingerprint.' >&2; exit 1; }
    local tag_commit head_commit status_output actual_fingerprint
    git show-ref --verify --quiet "refs/tags/$VERSION" \
        || { printf 'ERROR: signed release tag is missing locally: %s\n' "$VERSION" >&2; exit 1; }
    [[ "$(git cat-file -t "refs/tags/$VERSION")" == tag ]] \
        || { printf 'ERROR: release tag must be annotated and signed: %s\n' "$VERSION" >&2; exit 1; }
    tag_commit="$(git rev-parse "refs/tags/$VERSION^{commit}")"
    head_commit="$(git rev-parse HEAD)"
    [[ "$tag_commit" == "$head_commit" ]] \
        || { printf 'ERROR: release tag %s must point exactly at HEAD %s (stale tags must not be signed)\n' "$VERSION" "$head_commit" >&2; exit 1; }
    status_output="$(git verify-tag --raw "$VERSION" 2>&1)" \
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
        || { printf 'ERROR: release tag signer fingerprint mismatch (expected pinned %s, got %s)\n' "$TAG_SIGNER_FINGERPRINT" "${actual_fingerprint:-none}" >&2; exit 1; }
    printf 'Release tag signature: PASS (%s, signer %s)\n' "$VERSION" "$actual_fingerprint"
}

if [[ "$CHECK_ONLY" != true ]]; then
    verify_release_tag
fi

rm -rf -- "$OUTPUT_DIR"
mkdir -p -- "$OUTPUT_DIR"
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/sealforge-release.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT

tarball="$OUTPUT_DIR/sealforge-${VERSION}.tar.gz"
manifest="$OUTPUT_DIR/install-manifest.sha256"
signature="$manifest.minisig"

python3 - "$ROOT" "$tarball" "$manifest" "$VERSION" <<'PY'
from __future__ import annotations

import gzip
import hashlib
import io
import subprocess
import sys
import tarfile
from pathlib import Path

root, tarball_path, manifest_path, version = sys.argv[1:]
root_path = Path(root)

# Enumerate files from the verified HEAD tree (not the mutable worktree).
# git ls-tree -r HEAD -z outputs: <mode> <type> <hash>\t<path>\0
# Only regular blobs (mode 100xxx) are packaged; symlinks (120000),
# submodules (160000), and gitlinks are rejected.
raw = subprocess.check_output(
    ["git", "-C", root, "ls-tree", "-r", "-z", "HEAD"], text=False
)
excluded = {"install-manifest.sha256", "install-manifest.sha256.minisig"}
file_entries: list[tuple[str, str]] = []  # (hash, path)
for entry in raw.split(b"\0"):
    if not entry:
        continue
    # Parse: b'100644 blob <sha>\t<path>'
    space1 = entry.find(b" ")
    space2 = entry.find(b" ", space1 + 1)
    tab = entry.find(b"\t", space2 + 1)
    mode = entry[:space1].decode("utf-8")
    obj_type = entry[space1 + 1:space2].decode("utf-8")
    obj_hash = entry[space2 + 1:tab].decode("utf-8")
    path = entry[tab + 1:].decode("utf-8")
    if path in excluded:
        continue
    if obj_type != "blob" or not mode.startswith("100"):
        raise SystemExit(
            f"HEAD tree entry is not a regular file (mode {mode}, type {obj_type}): {path}"
        )
    file_entries.append((obj_hash, path))

if not file_entries:
    raise SystemExit("HEAD tree contains no regular tracked files")

if any(Path(p).is_absolute() or ".." in Path(p).parts for _, p in file_entries):
    raise SystemExit("tracked path escapes the repository")


def mode_for(relative: str) -> int:
    """Return the only modes permitted in a release bundle."""
    if relative.endswith(".sh"):
        return 0o750
    return 0o640


empty_digest = hashlib.sha256(b"").hexdigest()
directories: set[str] = set()
for _, relative in file_entries:
    parent = Path(relative).parent
    while parent != Path("."):
        directories.add(parent.as_posix())
        parent = parent.parent

buffer = io.BytesIO()
with tarfile.open(fileobj=buffer, mode="w") as archive:
    for relative in sorted(directories):
        info = tarfile.TarInfo(relative + "/")
        info.type = tarfile.DIRTYPE
        info.mode = 0o750
        info.uid = 0
        info.gid = 0
        info.uname = "root"
        info.gname = "root"
        info.mtime = 0
        archive.addfile(info)
    for obj_hash, relative in sorted(file_entries, key=lambda x: x[1]):
        # Read content from verified HEAD blob, never the mutable worktree.
        content = subprocess.check_output(
            ["git", "-C", root, "cat-file", "blob", obj_hash], text=False
        )
        info = tarfile.TarInfo(relative)
        info.size = len(content)
        info.uid = 0
        info.gid = 0
        info.uname = "root"
        info.gname = "root"
        info.mtime = 0
        info.mode = mode_for(relative)
        archive.addfile(info, io.BytesIO(content))

raw_tar = buffer.getvalue()
with open(tarball_path, "wb") as output:
    with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
        compressed.write(raw_tar)

member_records: dict[str, tuple[str, str, str]] = {}
with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as archive:
    for member in archive.getmembers():
        relative = member.name.rstrip("/") if member.isdir() else member.name
        if member.isdir():
            member_type = "d"
            digest = empty_digest
        elif member.isfile():
            member_type = "f"
            handle = archive.extractfile(member)
            if handle is None:
                raise SystemExit(f"release tar member has no content: {relative}")
            digest = hashlib.sha256(handle.read()).hexdigest()
        else:
            raise SystemExit(f"release tar member is not a regular file or directory: {relative}")
        if relative in member_records:
            raise SystemExit(f"duplicate release tar member: {relative}")
        member_records[relative] = (
            digest,
            f"{member.mode & 0o7777:04o}",
            member_type,
        )

canonical = hashlib.sha256()
for relative in sorted(member_records):
    digest, mode, member_type = member_records[relative]
    canonical.update(relative.encode("utf-8"))
    canonical.update(b"\0")
    canonical.update(member_type.encode("ascii"))
    canonical.update(b"\0")
    canonical.update(mode.encode("ascii"))
    canonical.update(b"\0")
    canonical.update(digest.encode("ascii"))
    canonical.update(b"\n")
content_digest = canonical.hexdigest()
lines = [
    f"# SealForge {version} release manifest",
    "# Canonical release manifest v2: path + NUL + type + NUL + mode + NUL + SHA-256 + LF.",
    f"{content_digest}  0640  a  sealforge-{version}.tar.gz",
]
for relative in sorted(member_records):
    digest, mode, member_type = member_records[relative]
    lines.append(f"{digest}  {mode}  {member_type}  {relative}")
Path(manifest_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
PY

# Verify the checked-in manifest is a tracked regular blob at HEAD (R10-F2).
# The repository only carries a manifest while preparing a release, so an
# absent manifest is allowed for --check; a signed build always requires it.
if git -C "$ROOT" ls-files --error-unmatch install-manifest.sha256 >/dev/null 2>&1; then
    manifest_type="$(git -C "$ROOT" cat-file -t "HEAD:install-manifest.sha256" 2>/dev/null || echo "missing")"
    if [[ "$manifest_type" != "blob" ]]; then
        printf 'ERROR: install-manifest.sha256 at HEAD is a %s, not a regular file; a signed release requires a regular blob manifest.\n' "$manifest_type" >&2
        exit 1
    fi
    # Verify the tree entry is a regular file (mode 100xxx), not a symlink (120000).
    manifest_mode="$(git -C "$ROOT" ls-tree HEAD install-manifest.sha256 | awk '{print substr($1,1,3)}')"
    if [[ "$manifest_mode" != "100" ]]; then
        printf 'ERROR: install-manifest.sha256 at HEAD is not a regular file (mode %s); a signed release requires a regular blob manifest.\n' "$manifest_mode" >&2
        exit 1
    fi
    # Compare HEAD blob content (not worktree) against the generated manifest.
    if ! git -C "$ROOT" cat-file blob "HEAD:install-manifest.sha256" | cmp -s - "$manifest"; then
        printf '%s\n' 'ERROR: checked-in install-manifest.sha256 differs from the canonical release content manifest.' >&2
        exit 1
    fi
elif [[ "$CHECK_ONLY" != true ]]; then
    printf '%s\n' 'ERROR: install-manifest.sha256 is not tracked at HEAD; a signed release requires a tracked canonical manifest.' >&2
    exit 1
else
    printf 'Note: no tracked install-manifest.sha256; generated %s for release preparation.\n' "$manifest"
fi

if [[ "$CHECK_ONLY" != true ]]; then
    minisign -S -q -s "$SIGNING_KEY" -x "$signature" -m "$manifest"
    if [[ -n "$SIGNING_PUBLIC_KEY" ]]; then
        [[ -f "$SIGNING_PUBLIC_KEY" ]] \
            || { printf 'ERROR: --signing-public-key is not readable: %s\n' "$SIGNING_PUBLIC_KEY" >&2; exit 1; }
        public_key="$SIGNING_PUBLIC_KEY"
        trap 'rm -rf "$work_dir"' EXIT
    else
        public_key="$(mktemp "${TMPDIR:-/tmp}/sealforge-public.XXXXXX")"
        rm -f -- "$public_key"
        trap 'rm -rf "$work_dir" "$public_key"' EXIT
        minisign -R -s "$SIGNING_KEY" -p "$public_key" >/dev/null
    fi
    minisign -V -q -x "$signature" -p "$public_key" -m "$manifest"
    python3 - "$ROOT/scripts/bootstrap.sh" "$ROOT/tui/sealforge-tui.sh" "$public_key" <<'PY'
import re
import sys
from pathlib import Path

bootstrap, tui, derived = map(Path, sys.argv[1:])

def read_public(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.search(r"RW[A-Za-z0-9+/=]+", line)
        if match:
            return match.group(0)
    raise SystemExit(f"minisign public key not found in {path}")

actual = read_public(derived)
for path in (bootstrap, tui):
    if read_public(path) != actual:
        raise SystemExit(f"embedded minisign public key does not match the offline signing key: {path}")
print("Embedded minisign public keys: PASS (pinned signer match)")
PY
fi

cp -- "$ROOT/scripts/bootstrap.sh" "$OUTPUT_DIR/bootstrap.sh"
chmod 0755 "$OUTPUT_DIR/bootstrap.sh"
sha256sum "$OUTPUT_DIR/bootstrap.sh" >"$OUTPUT_DIR/bootstrap.sh.sha256"

printf 'Release artifacts generated in %s\n' "$OUTPUT_DIR"
printf '  %s\n' "$(basename "$tarball")" "$(basename "$manifest")"
if [[ "$CHECK_ONLY" != true ]]; then
    printf '  %s\n' "$(basename "$signature")"
fi
printf '  bootstrap.sh\n  bootstrap.sh.sha256\n'
