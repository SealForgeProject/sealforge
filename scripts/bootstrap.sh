#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

# Download the latest stable signed source release and launch its TUI manager.
# The first run also installs this file as /usr/local/bin/sealforge-tui. Later
# runs use it as a launcher: verify the latest release, cache it, execute it.
readonly REPOSITORY="${SEALFORGE_RELEASE_REPOSITORY:-SealForgeProject/sealforge}"
readonly LAUNCHER_PATH="${SEALFORGE_TUI_LAUNCHER_PATH:-/usr/local/bin/sealforge-tui}"
readonly CACHE_ROOT="${SEALFORGE_TUI_CACHE_DIR:-/var/cache/sealforge/tui}"
readonly CACHE_KEEP=2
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
  sudo sealforge-tui [TUI options]

The first command verifies the latest stable release, installs
/usr/local/bin/sealforge-tui and opens the TUI. Later runs re-check the latest
stable release and run it from a verified root-owned cache. If GitHub cannot
be reached, the newest cached release runs with a warning.

Arguments are passed to the TUI, for example:
  sudo bash -c "$(curl -fsSL https://getsealforge.com/install)" sealforge-install --dir /opt/sealforge
  sudo sealforge-tui --dir /opt/sealforge
EOF
}

LAUNCHER_MODE=false
script_path="${BASH_SOURCE[0]:-}"
if [[ "${1:-}" == "--launcher" ]]; then
    LAUNCHER_MODE=true
    shift
elif [[ -n "$script_path" && -f "$LAUNCHER_PATH" && ! -L "$LAUNCHER_PATH" ]] \
    && [[ "$(readlink -f -- "$script_path")" == \
          "$(readlink -f -- "$LAUNCHER_PATH")" ]]; then
    LAUNCHER_MODE=true
fi
[[ "${1:-}" != "--help" && "${1:-}" != "-h" ]] || { usage; exit 0; }
[[ "$REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] \
    || fail "SEALFORGE_RELEASE_REPOSITORY must be owner/repository."
[[ "$LAUNCHER_PATH" == /* ]] || fail "The launcher path must be absolute."
[[ "$CACHE_ROOT" == /* && "$CACHE_ROOT" != "/" ]] \
    || fail "The launcher cache directory must be an absolute, non-root path."

[[ "$(uname -s)" == Linux ]] || fail "A Linux host is required."
(( EUID == 0 )) || fail "Run with sudo."

for command_name in curl python3 tar sha256sum flock; do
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

# A cached release is trusted only when the version directory and its path up
# to the cache root are root-owned and not writable by group or other.
cache_trusted() {
    local dir="$1" current="$1" mode path
    [[ -d "$dir" && ! -L "$dir" ]] || return 1
    [[ -d "$dir/tui" && ! -L "$dir/tui" ]] || return 1
    [[ -f "$dir/tui/sealforge-tui.sh" && ! -L "$dir/tui/sealforge-tui.sh" ]] \
        || return 1
    (( EUID == 0 )) || return 0
    # The launcher entry point and its directory must carry the same root-only
    # ownership rule as the version directory and cache parents.
    for path in "$dir/tui" "$dir/tui/sealforge-tui.sh"; do
        [[ "$(stat -c '%u:%g' "$path" 2>/dev/null)" == "0:0" ]] || return 1
        mode="$(stat -c '%a' "$path" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]+$ ]] || return 1
        ((( 8#$mode & 0022 ) == 0)) || return 1
    done
    while [[ "$current" == "$CACHE_ROOT" || "$current" == "$CACHE_ROOT"/* ]]; do
        [[ -d "$current" && ! -L "$current" ]] || return 1
        [[ "$(stat -c '%u:%g' "$current" 2>/dev/null)" == "0:0" ]] || return 1
        mode="$(stat -c '%a' "$current" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]+$ ]] || return 1
        ((( 8#$mode & 0022 ) == 0)) || return 1
        [[ "$current" == "$CACHE_ROOT" ]] && return 0
        current="$(dirname -- "$current")"
    done
    return 1
}

cleanup_stale_staging() {
    local entry
    shopt -s nullglob
    for entry in "$CACHE_ROOT"/.staging.*; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        rm -rf -- "$entry" || true
    done
    shopt -u nullglob
}

newest_cached() {
    local entry tag
    local -a versions=()
    local pattern='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
    shopt -s nullglob
    for entry in "$CACHE_ROOT"/v*; do
        [[ -d "$entry" && ! -L "$entry" ]] || continue
        tag="${entry##*/}"
        [[ "$tag" =~ $pattern ]] || continue
        versions+=("$tag")
    done
    shopt -u nullglob
    ((${#versions[@]} > 0)) || return 1
    printf '%s\n' "${versions[@]}" | sort -V | tail -n 1
}

prune_cache() {
    local entry tag i
    local -a versions=()
    local -A keep=()
    local pattern='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
    shopt -s nullglob
    for entry in "$CACHE_ROOT"/v*; do
        [[ -d "$entry" && ! -L "$entry" ]] || continue
        tag="${entry##*/}"
        [[ "$tag" =~ $pattern ]] || continue
        versions+=("$tag")
    done
    shopt -u nullglob
    ((${#versions[@]} > CACHE_KEEP)) || return 0
    mapfile -t versions < <(printf '%s\n' "${versions[@]}" | sort -V)
    # Keep the release selected for this run even when a withdrawn latest tag
    # is older than the cache, then fill the remaining slots with newer tags.
    keep["$version"]=1
    for ((i = ${#versions[@]} - 1; i >= 0 && ${#keep[@]} < CACHE_KEEP; i--)); do
        keep["${versions[i]}"]=1
    done
    for tag in "${versions[@]}"; do
        [[ -n "${keep[$tag]:-}" ]] || rm -rf -- "$CACHE_ROOT/$tag" || true
    done
}

install_launcher() {
    local source="$1" tmp
    [[ -f "$source" && ! -L "$source" ]] \
        || fail "The verified release does not contain the launcher."
    [[ ! -L "$LAUNCHER_PATH" ]] \
        || fail "Refusing to replace symlinked launcher: $LAUNCHER_PATH"
    if [[ -e "$LAUNCHER_PATH" ]]; then
        [[ -f "$LAUNCHER_PATH" ]] \
            || fail "Refusing to replace non-regular launcher: $LAUNCHER_PATH"
        if (( EUID == 0 )); then
            [[ "$(stat -c '%u:%g' "$LAUNCHER_PATH" 2>/dev/null)" == "0:0" ]] \
                || fail "Refusing to replace launcher not owned by root:root: $LAUNCHER_PATH"
        fi
        if cmp -s -- "$source" "$LAUNCHER_PATH" \
            && { (( EUID != 0 )) \
                 || [[ "$(stat -c '%a' "$LAUNCHER_PATH" 2>/dev/null)" == "755" ]]; }; then
            return 0
        fi
    fi
    mkdir -p -- "$(dirname -- "$LAUNCHER_PATH")" \
        || fail "Could not create the launcher directory."
    tmp="$(mktemp "$LAUNCHER_PATH.tmp.XXXXXX")" \
        || fail "Could not create a temporary launcher."
    if ! install -m 0755 -- "$source" "$tmp"; then
        rm -f -- "$tmp"
        fail "Could not install the launcher."
    fi
    if (( EUID == 0 )); then
        if ! chown root:root -- "$tmp" || ! chmod 0755 -- "$tmp"; then
            rm -f -- "$tmp"
            fail "Could not set launcher ownership."
        fi
    fi
    if ! mv -f -- "$tmp" "$LAUNCHER_PATH"; then
        rm -f -- "$tmp"
        fail "Could not install the launcher."
    fi
    printf 'Installed launcher: %s\n' "$LAUNCHER_PATH"
}

mkdir -p -- "$CACHE_ROOT" || fail "Could not create the launcher cache."
(( EUID != 0 )) || chmod 0755 -- "$CACHE_ROOT" \
    || fail "Could not secure the launcher cache."
exec 9>"$CACHE_ROOT/.lock" || fail "Could not open the launcher cache lock."
flock -w 300 9 || fail "Another SealForge TUI launcher is holding the cache lock."
cleanup_stale_staging

release_json="$(mktemp)"
release_dir="$(mktemp -d "${TMPDIR:-/tmp}/sealforge-release.XXXXXX")"
staging=""
cleanup() {
    rm -f -- "$release_json"
    rm -rf -- "$release_dir"
    [[ -z "$staging" ]] || rm -rf -- "$staging"
}
trap cleanup EXIT

version=""
if curl -fsSL --retry 3 \
    "https://api.github.com/repos/${REPOSITORY}/releases/latest" \
    -o "$release_json"; then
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
    cached_only=false
elif [[ "$LAUNCHER_MODE" == "true" ]]; then
    version="$(newest_cached)" \
        || fail "Could not check the latest release and no verified cached release exists."
    cached_only=true
    printf 'SealForge TUI: WARNING: latest release check failed; using cached %s.\n' \
        "$version" >&2
else
    fail "Could not find the latest stable release."
fi
cache_dir="$CACHE_ROOT/$version"

if ! cache_trusted "$cache_dir"; then
    [[ "$cached_only" == "false" ]] \
        || fail "Cached SealForge $version failed the trust check."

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

    staging="$(mktemp -d "$CACHE_ROOT/.staging.XXXXXX")" \
        || fail "Could not create a release staging directory."
    python3 - "$manifest" "$tarball" "$archive" "$staging" <<'PY'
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

    if (( EUID == 0 )); then
        chown -R root:root -- "$staging" \
            || fail "Could not set release ownership."
    fi
    chmod -R go-w -- "$staging" || fail "Could not secure the release tree."
    if [[ -e "$cache_dir" || -L "$cache_dir" ]]; then
        cache_trusted "$cache_dir" \
            || fail "Cache path $cache_dir failed the trust check."
        rm -rf -- "$staging"
    else
        mv -- "$staging" "$cache_dir" \
            || fail "Could not promote the verified release."
    fi
    staging=""
    printf 'Verified SealForge %s release. Opening the TUI...\n' "$version"
else
    printf 'Using verified cached SealForge %s release.\n' "$version"
fi

tui="$cache_dir/tui/sealforge-tui.sh"
[[ -f "$tui" && ! -L "$tui" ]] \
    || fail "Latest release does not contain the SealForge TUI. Publish a new release with the TUI before using this installer."

launcher_source="$cache_dir/scripts/bootstrap.sh"
if [[ -f "$launcher_source" && ! -L "$launcher_source" ]]; then
    install_launcher "$launcher_source"
elif [[ "$LAUNCHER_MODE" == "true" ]]; then
    printf 'SealForge TUI: WARNING: cached release has no launcher; keeping %s.\n' \
        "$LAUNCHER_PATH" >&2
else
    fail "Latest release does not contain scripts/bootstrap.sh. Install the launcher again with the published bootstrap."
fi

prune_cache
flock -u 9 || true
exec 9>&-

if [[ -r /dev/tty ]]; then
    SEALFORGE_RELEASE_TAG="$version" bash "$tui" "$@" </dev/tty
else
    fail "An interactive terminal is required (use SSH -t)."
fi
