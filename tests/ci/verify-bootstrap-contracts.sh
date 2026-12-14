#!/usr/bin/env bash
# Offline release-selection, signature-call, cache and TTY handoff contract.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

bash -n scripts/bootstrap.sh
bash scripts/bootstrap.sh --help | grep -q 'getsealforge.com/install'
bash scripts/bootstrap.sh --help | grep -q 'sealforge-tui'

command -v script >/dev/null 2>&1 || { echo 'SKIP: util-linux script(1) required'; exit 0; }

test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT
mkdir -p "$test_root/bin" "$test_root/release"
launcher="$test_root/install/bin/sealforge-tui"
cache="$test_root/cache"
download_log="$test_root/downloads.log"

cat >"$test_root/release/release.json" <<'JSON'
{"tag_name":"v9.8.7","draft":false,"prerelease":false,"published_at":"2026-11-18T12:00:00Z"}
JSON

test_bootstrap="$PWD/scripts/bootstrap.sh"
if (( EUID != 0 )); then
    # The fixture performs no privileged operation; bypass only the production
    # root guard so the download/verification/TTY contract runs unprivileged.
    test_bootstrap="$test_root/bootstrap.sh"
    sed 's/(( EUID == 0 )) || fail "Run with sudo."/true # contract-test root bypass/' \
        "$PWD/scripts/bootstrap.sh" >"$test_bootstrap"
fi

python3 - "$test_root/release" "$test_bootstrap" <<'PY'
import gzip, hashlib, io, sys, tarfile
from pathlib import Path

root = Path(sys.argv[1])
launcher = Path(sys.argv[2]).read_bytes()
files = {
    "tui/sealforge-tui.sh":
        b'#!/usr/bin/env bash\n[[ -t 0 ]] || exit 8\n'
        b'printf "TUI_TTY_OK args=%s tag=%s\\n" "$*" "${SEALFORGE_RELEASE_TAG:-}"\n',
    "scripts/bootstrap.sh": launcher,
}
dirs = {"scripts", "tui"}
empty = hashlib.sha256(b"").hexdigest()
records = {}
for name in dirs:
    records[name] = (empty, "0750", "d")
for name, data in files.items():
    records[name] = (hashlib.sha256(data).hexdigest(), "0750", "f")

raw = io.BytesIO()
with tarfile.open(fileobj=raw, mode="w") as tar:
    for name in sorted(dirs, key=lambda p: (p.count("/"), p)):
        item = tarfile.TarInfo(name + "/")
        item.type, item.mode = tarfile.DIRTYPE, 0o750
        tar.addfile(item)
    for name, data in sorted(files.items()):
        item = tarfile.TarInfo(name)
        item.size, item.mode = len(data), 0o750
        tar.addfile(item, io.BytesIO(data))

canonical = hashlib.sha256()
for name, (digest, mode, kind) in sorted(records.items()):
    canonical.update(name.encode() + b"\0" + kind.encode() + b"\0" +
                     mode.encode() + b"\0" + digest.encode() + b"\n")
archive_name = "sealforge-v9.8.7.tar.gz"
manifest = [f"{canonical.hexdigest()}  0640  a  {archive_name}"]
manifest += [f"{digest}  {mode}  {kind}  {name}"
             for name, (digest, mode, kind) in sorted(records.items())]
with (root / archive_name).open("wb") as target:
    with gzip.GzipFile(filename="", mode="wb", fileobj=target, mtime=0) as compressed:
        compressed.write(raw.getvalue())
(root / "install-manifest.sha256").write_text("\n".join(manifest) + "\n")
(root / "install-manifest.sha256.minisig").write_text("fixture signature\n")
PY

cat >"$test_root/bin/curl" <<'CURL'
#!/usr/bin/env bash
set -Eeuo pipefail
out=""
url=""
while (($#)); do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
if [[ -n "${SEALFORGE_TEST_DOWNLOAD_LOG:-}" ]]; then
    printf '%s\n' "$url" >>"$SEALFORGE_TEST_DOWNLOAD_LOG"
fi
[[ "${SEALFORGE_TEST_OFFLINE:-}" != 1 ]] || exit 22
case "$url" in
    */releases/latest) source="$SEALFORGE_TEST_RELEASE_DIR/release.json" ;;
    */releases/download/v9.8.7/install-manifest.sha256) source="$SEALFORGE_TEST_RELEASE_DIR/install-manifest.sha256" ;;
    */releases/download/v9.8.7/install-manifest.sha256.minisig) source="$SEALFORGE_TEST_RELEASE_DIR/install-manifest.sha256.minisig" ;;
    */releases/download/v9.8.7/sealforge-v9.8.7.tar.gz) source="$SEALFORGE_TEST_RELEASE_DIR/sealforge-v9.8.7.tar.gz" ;;
    *) echo "Unexpected download URL: $url" >&2; exit 22 ;;
esac
cp "$source" "$out"
CURL

cat >"$test_root/bin/minisign" <<'MINISIGN'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$*" == *"install-manifest.sha256"* ]]
[[ -s "${!#}" ]]
MINISIGN
chmod +x "$test_root/bin/"*

common_env=(
    env
    "PATH=$test_root/bin:$PATH"
    "SEALFORGE_TEST_RELEASE_DIR=$test_root/release"
    "SEALFORGE_TUI_LAUNCHER_PATH=$launcher"
    "SEALFORGE_TUI_CACHE_DIR=$cache"
    "SEALFORGE_TEST_DOWNLOAD_LOG=$download_log"
)

run_tty() {
    local rendered
    printf -v rendered '%q ' "$@"
    script -q -e -c "$rendered" /dev/null
}

fail_test() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

# A staging directory left behind by an interrupted launcher run must be
# removed once the next launcher takes the cache lock.
mkdir -p "$cache/.staging.stale-release"
printf 'stale\n' >"$cache/.staging.stale-release/payload"

: >"$download_log"
output="$(run_tty "${common_env[@]}" bash "$test_bootstrap" --dry-run)"
grep -q 'Verified SealForge v9.8.7 release' <<<"$output" \
    || fail_test "first run did not verify the release"
grep -q "Installed launcher: $launcher" <<<"$output" \
    || fail_test "first run did not install the launcher"
grep -q 'TUI_TTY_OK args=--dry-run tag=v9.8.7' <<<"$output" \
    || fail_test "first run did not execute the verified TUI"
[[ -x "$launcher" ]] || fail_test "installed launcher is not executable"
[[ -f "$cache/v9.8.7/tui/sealforge-tui.sh" ]] \
    || fail_test "verified release was not seeded into the cache"
grep -q 'sealforge-v9.8.7.tar.gz' "$download_log" \
    || fail_test "first run did not download the release archive"
[[ ! -e "$cache/.staging.stale-release" ]] \
    || fail_test "launcher did not clean a stale staging directory"

: >"$download_log"
output="$(run_tty "${common_env[@]}" "PATH=$test_root/install/bin:$test_root/bin:$PATH" \
    sealforge-tui --dry-run)"
grep -q 'Using verified cached SealForge v9.8.7 release' <<<"$output" \
    || fail_test "PATH-invoked launcher did not use the cached release"
grep -q 'TUI_TTY_OK args=--dry-run tag=v9.8.7' <<<"$output" \
    || fail_test "PATH-invoked launcher did not execute the cached TUI"

# Offline with no verified cache must fail closed, never execute a guess.
if run_tty "${common_env[@]}" SEALFORGE_TEST_OFFLINE=1 \
    "SEALFORGE_TUI_CACHE_DIR=$test_root/empty-cache" \
    "$launcher" --dry-run >/dev/null 2>&1; then
    fail_test "offline launcher ran without a verified cache"
fi

# A withdrawn latest release must not delete the version selected for this run.
cp -a "$cache/v9.8.7" "$cache/v9.8.8"
cp -a "$cache/v9.8.7" "$cache/v9.8.9"
rm -rf "$cache/v9.8.7"
: >"$download_log"
output="$(run_tty "${common_env[@]}" "$launcher" --dry-run)"
grep -q 'TUI_TTY_OK args=--dry-run tag=v9.8.7' <<<"$output" \
    || fail_test "pruning removed the selected older release"
[[ -d "$cache/v9.8.7" ]] \
    || fail_test "pruning deleted the selected older release"
rm -rf "$cache/v9.8.8" "$cache/v9.8.9"

# The documented `bash -c "$(curl ...)"` entry point has no BASH_SOURCE. A
# rerun after installation must not abort on an unbound variable.
bootstrap_source="$(<"$test_bootstrap")"
: >"$download_log"
output="$(run_tty "${common_env[@]}" \
    bash -c "$bootstrap_source" sealforge-tui --dry-run)"
grep -q 'Using verified cached SealForge v9.8.7 release' <<<"$output" \
    || fail_test "bash -c rerun did not use the cached release"
grep -q 'TUI_TTY_OK args=--dry-run tag=v9.8.7' <<<"$output" \
    || fail_test "bash -c rerun did not execute the cached TUI"

# A symlink at the launcher path must never be replaced, even on a cache hit.
symlink_launcher="$test_root/symlink-launcher"
symlink_target="$test_root/symlink-target"
ln -s "$symlink_target" "$symlink_launcher"
if run_tty "${common_env[@]}" \
    "SEALFORGE_TUI_LAUNCHER_PATH=$symlink_launcher" \
    bash "$test_bootstrap" --dry-run >/dev/null 2>&1; then
    fail_test "bootstrap replaced a symlinked launcher path"
fi
[[ ! -e "$symlink_target" ]] \
    || fail_test "bootstrap wrote through a symlinked launcher path"

: >"$download_log"
output="$(run_tty "${common_env[@]}" "$launcher" --dry-run)"
grep -q 'Using verified cached SealForge v9.8.7 release' <<<"$output" \
    || fail_test "launcher did not report the cached release"
grep -q 'TUI_TTY_OK args=--dry-run tag=v9.8.7' <<<"$output" \
    || fail_test "launcher did not execute the cached TUI"
grep -q 'sealforge-v9.8.7.tar.gz' "$download_log" \
    && fail_test "cached launcher run downloaded the release archive again"
grep -q 'releases/latest' "$download_log" \
    || fail_test "launcher run did not check the latest release"

: >"$download_log"
output="$(run_tty "${common_env[@]}" SEALFORGE_TEST_OFFLINE=1 \
    "$launcher" --dry-run)"
grep -qi 'WARNING:.*cached v9.8.7' <<<"$output" \
    || fail_test "offline launcher did not warn about the cached release"
grep -q 'TUI_TTY_OK args=--dry-run tag=v9.8.7' <<<"$output" \
    || fail_test "offline launcher did not execute the cached TUI"

# A symlinked cached TUI script must be rejected, whatever its target is.
cached_tui="$cache/v9.8.7/tui/sealforge-tui.sh"
mv "$cached_tui" "$test_root/cached-tui-real.sh"
ln -s "$test_root/cached-tui-real.sh" "$cached_tui"
if run_tty "${common_env[@]}" SEALFORGE_TEST_OFFLINE=1 \
    "$launcher" --dry-run >/dev/null 2>&1; then
    fail_test "launcher executed a symlinked cached TUI script"
fi
rm -f "$cached_tui"
mv "$test_root/cached-tui-real.sh" "$cached_tui"

if (( EUID == 0 )); then
    root_cache="$test_root/root-cache"
    mkdir -p "$root_cache"
    cp -a "$cache/v9.8.7" "$root_cache/v9.8.7"
    chown -R 0:0 "$root_cache"

    chown 65534:65534 "$root_cache/v9.8.7/tui/sealforge-tui.sh"
    if run_tty "${common_env[@]}" SEALFORGE_TEST_OFFLINE=1 \
        "SEALFORGE_TUI_CACHE_DIR=$root_cache" "$launcher" --dry-run >/dev/null 2>&1; then
        fail_test "launcher accepted a cached TUI script not owned by root"
    fi
    chown 0:0 "$root_cache/v9.8.7/tui/sealforge-tui.sh"

    chown 65534:65534 "$root_cache/v9.8.7/tui"
    if run_tty "${common_env[@]}" SEALFORGE_TEST_OFFLINE=1 \
        "SEALFORGE_TUI_CACHE_DIR=$root_cache" "$launcher" --dry-run >/dev/null 2>&1; then
        fail_test "launcher accepted a cached tui directory not owned by root"
    fi
    chown 0:0 "$root_cache/v9.8.7/tui"

    bad_launcher="$test_root/non-root-launcher"
    install -m 0755 "$launcher" "$bad_launcher"
    chown 65534:65534 "$bad_launcher"
    if run_tty "${common_env[@]}" "SEALFORGE_TUI_LAUNCHER_PATH=$bad_launcher" \
        bash "$test_bootstrap" --dry-run >/dev/null 2>&1; then
        fail_test "bootstrap replaced a launcher not owned by root"
    fi
else
    printf 'SKIP: root-only launcher ownership checks require root\n'
fi

if SEALFORGE_RELEASE_REPOSITORY='not-a-repository' bash scripts/bootstrap.sh --dry-run >/dev/null 2>&1; then
    echo 'FAIL: invalid release repository was accepted' >&2
    exit 1
fi

printf 'Latest stable release bootstrap contract: PASS\n'
