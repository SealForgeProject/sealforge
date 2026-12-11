#!/usr/bin/env bash
# Offline release-selection, signature-call and TTY handoff contract.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

bash -n scripts/bootstrap.sh
bash scripts/bootstrap.sh --help | grep -q 'getsealforge.com/install'

command -v script >/dev/null 2>&1 || { echo 'SKIP: util-linux script(1) required'; exit 0; }

test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT
mkdir -p "$test_root/bin" "$test_root/release"

cat >"$test_root/release/release.json" <<'JSON'
{"tag_name":"v9.8.7","draft":false,"prerelease":false,"published_at":"2026-11-18T12:00:00Z"}
JSON

python3 - "$test_root/release" <<'PY'
import gzip, hashlib, io, sys, tarfile
from pathlib import Path

root = Path(sys.argv[1])
files = {"tui/sealforge-tui.sh":
         b'#!/usr/bin/env bash\n[[ -t 0 ]] || exit 8\nprintf "TUI_TTY_OK args=%s tag=%s\\n" "$*" "${SEALFORGE_RELEASE_TAG:-}"\n'}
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

test_bootstrap="$PWD/scripts/bootstrap.sh"
if (( EUID != 0 )); then
    # The fixture performs no privileged operation; bypass only the production
    # root guard so the download/verification/TTY contract runs unprivileged.
    test_bootstrap="$test_root/bootstrap.sh"
    sed 's/(( EUID == 0 )) || fail "Run with sudo."/true # contract-test root bypass/' \
        "$PWD/scripts/bootstrap.sh" >"$test_bootstrap"
fi
cmd="env PATH='$test_root/bin:$PATH' SEALFORGE_TEST_RELEASE_DIR='$test_root/release' bash '$test_bootstrap' --dry-run"
output="$(script -q -e -c "$cmd" /dev/null)"
grep -q 'Verified SealForge v9.8.7 release' <<<"$output"
grep -q 'TUI_TTY_OK args=--dry-run tag=v9.8.7' <<<"$output"

if SEALFORGE_RELEASE_REPOSITORY='not-a-repository' bash scripts/bootstrap.sh --dry-run >/dev/null 2>&1; then
    echo 'FAIL: invalid release repository was accepted' >&2
    exit 1
fi

printf 'Latest stable release bootstrap contract: PASS\n'
