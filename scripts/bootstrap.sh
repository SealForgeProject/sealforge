#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

# Download the latest stable signed source release and launch its TUI manager.
readonly REPOSITORY="${SEALFORGE_RELEASE_REPOSITORY:-SealForgeProject/sealforge}"
readonly RELEASE_PUBLIC_KEY=$(cat <<'EOF'
untrusted comment: minisign public key B2784CE7F302E31E
RWQe4wLz50x4sjslxVyNqOpxlF1EzVkh8NUnbXO5f9yu46h0FtDu6d0M
EOF
)

fail() { printf 'SealForge TUI: ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
SealForge TUI — install, configure, manage, or uninstall the Docker Compose stack.

Usage:
  sudo bash -c "$(curl -fsSL https://getsealforge.com/install)"

Arguments are passed to the TUI, for example:
  sudo bash -c "$(curl -fsSL https://getsealforge.com/install)" sealforge-install --dir /opt/sealforge
EOF
}

[[ "${1:-}" != "--help" && "${1:-}" != "-h" ]] || { usage; exit 0; }
[[ "$REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] \
    || fail "SEALFORGE_RELEASE_REPOSITORY must be owner/repository."

[[ "$(uname -s)" == Linux ]] || fail "A Linux host is required."
(( EUID == 0 )) || fail "Run with sudo."

for command_name in curl python3 tar sha256sum; do
    command -v "$command_name" >/dev/null 2>&1 || fail "$command_name is required."
done

if ! command -v minisign >/dev/null 2>&1; then
    [[ -r /etc/os-release ]] || fail "Install minisign from your distribution packages, then retry."
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}:${ID_LIKE:-}" in
        debian:*|ubuntu:*|linuxmint:*|pop:*) apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y minisign ;;
        fedora:*|rhel:*|centos:*|rocky:*|almalinux:*) dnf install -y minisign ;;
        arch:*|manjaro:*|endeavouros:*) pacman -Sy --noconfirm minisign ;;
        alpine:*) apk add --no-cache minisign ;;
        opensuse*:*|sles:*|suse:*) zypper --non-interactive install minisign ;;
        *) fail "Install minisign using your distribution package manager, then retry." ;;
    esac
    command -v minisign >/dev/null 2>&1 || fail "Could not install minisign."
fi

release_json="$(mktemp)"
release_dir="$(mktemp -d "${TMPDIR:-/tmp}/sealforge-release.XXXXXX")"
cleanup() { rm -f -- "$release_json"; rm -rf -- "$release_dir"; }
trap cleanup EXIT

curl -fsSL --retry 3 \
    "https://api.github.com/repos/${REPOSITORY}/releases/latest" \
    -o "$release_json" || fail "Could not find the latest stable release."
version="$(python3 - "$release_json" <<'PY'
import json, re, sys
with open(sys.argv[1], encoding="utf-8") as source:
    release = json.load(source)
tag = release.get("tag_name", "")
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", tag):
    raise SystemExit("Latest stable release has an invalid version tag.")
print(tag)
PY
)" || fail "Could not read the latest stable release tag."
archive="sealforge-${version}.tar.gz"
base="https://github.com/${REPOSITORY}/releases/download/${version}"
manifest="$release_dir/install-manifest.sha256"
signature="$manifest.minisig"
tarball="$release_dir/$archive"
public_key="$release_dir/release.pub"

printf '%s\n' "$RELEASE_PUBLIC_KEY" >"$public_key"
curl -fsSL --retry 3 "$base/install-manifest.sha256" -o "$manifest" \
    || fail "The latest release is missing its signed manifest."
curl -fsSL --retry 3 "$base/install-manifest.sha256.minisig" -o "$signature" \
    || fail "The latest release is missing its manifest signature."
minisign -V -q -x "$signature" -p "$public_key" -m "$manifest" \
    || fail "Release manifest signature verification failed."
curl -fsSL --retry 3 "$base/$archive" -o "$tarball" \
    || fail "The latest release is missing $archive."

mkdir "$release_dir/extracted"
python3 - "$manifest" "$tarball" "$archive" "$release_dir/extracted" <<'PY'
import hashlib
import io
import posixpath
import re
import sys
import tarfile
from pathlib import Path

manifest_path, tar_path, archive_name, destination = sys.argv[1:]
entry_pattern = re.compile(r"^([0-9a-f]{64})  ([0-7]{4})  ([fda])  ([A-Za-z0-9._/-]+)$")
records = {}
archive_digest = None
with open(manifest_path, encoding="utf-8") as source:
    for raw in source:
        line = raw.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        match = entry_pattern.fullmatch(line)
        if not match:
            raise SystemExit(f"Invalid release manifest entry: {line}")
        digest, mode, kind, name = match.groups()
        if name in records or (kind == "a" and archive_digest is not None):
            raise SystemExit(f"Duplicate release manifest entry: {name}")
        if (name.startswith("/") or "\\" in name or "//" in name
                or any(part in ("", ".", "..") for part in name.rstrip("/").split("/"))):
            raise SystemExit(f"Unsafe release path: {name}")
        if kind == "a":
            if name != archive_name:
                raise SystemExit(f"Unexpected release archive: {name}")
            archive_digest = digest
        else:
            records[name] = (digest, mode, kind)
if archive_digest is None or not records:
    raise SystemExit("Release manifest is incomplete.")

empty_digest = hashlib.sha256(b"").hexdigest()
observed = {}
with tarfile.open(tar_path, "r:gz") as archive:
    for member in archive:
        name = member.name.rstrip("/") if member.isdir() else member.name
        if member.isdir():
            kind, digest = "d", empty_digest
        elif member.isfile():
            kind = "f"
            stream = archive.extractfile(member)
            if stream is None:
                raise SystemExit(f"Could not read release file: {name}")
            digest = hashlib.sha256(stream.read()).hexdigest()
        else:
            raise SystemExit(f"Release contains a link or special file: {name}")
        mode = f"{member.mode & 0o7777:04o}"
        if name in observed:
            raise SystemExit(f"Duplicate release archive path: {name}")
        if records.get(name) != (digest, mode, kind):
            raise SystemExit(f"Release file does not match signed manifest: {name}")
        observed[name] = (digest, mode, kind)
    if observed.keys() != records.keys():
        missing = sorted(records.keys() - observed.keys())
        extra = sorted(observed.keys() - records.keys())
        raise SystemExit(f"Release archive entries differ from manifest (missing={missing}, extra={extra}).")

canonical = hashlib.sha256()
for name, (digest, mode, kind) in sorted(observed.items()):
    canonical.update(name.encode("utf-8") + b"\0" + kind.encode("ascii") + b"\0"
                     + mode.encode("ascii") + b"\0" + digest.encode("ascii") + b"\n")
if canonical.hexdigest() != archive_digest:
    raise SystemExit("Release archive digest does not match the signed manifest.")

root = Path(destination)
with tarfile.open(tar_path, "r:gz") as archive:
    for member in archive:
        name = member.name.rstrip("/") if member.isdir() else member.name
        target = root.joinpath(*name.split("/"))
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
            target.chmod(member.mode & 0o777)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, target.open("xb") as output:
                output.write(source.read())
            target.chmod(member.mode & 0o777)
PY

tui="$release_dir/extracted/tui/sealforge-tui.sh"
[[ -f "$tui" && ! -L "$tui" ]] \
    || fail "Latest release does not contain the SealForge TUI. Publish a new release with the TUI before using this installer."

printf 'Verified SealForge %s release. Opening the TUI...\n' "$version"
if [[ -r /dev/tty ]]; then
    SEALFORGE_RELEASE_TAG="$version" bash "$tui" "$@" </dev/tty
else
    fail "An interactive terminal is required (use SSH -t)."
fi
