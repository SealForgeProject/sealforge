#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
work="$(mktemp -d ${TMPDIR:-/tmp}/sealforge-usb-contracts.XXXXXX)"
trap 'rm -rf "$work"' EXIT
fake_bin="$work/bin"
no_usb="$work/no-usb"
usb_root="$work/usb"
mkdir -p "$fake_bin" "$no_usb" "$usb_root"

cat > "$fake_bin/docker" <<'DOCKER'
#!/usr/bin/env bash
set -Eeuo pipefail
mode="${FAKE_USB_MODE:-hardening}"

if [[ "${1:-}" == info ]]; then
    exit 0
fi

if [[ "${1:-}" == compose ]]; then
    args=" $* "
    case "$args" in
        *" config "*) exit 0 ;;
        *" ps -q sealforge-pcscd "*) printf 'pcscd-id\n'; exit 0 ;;
        *" ps -q sealforge-worker-jsign "*) printf 'worker-id\n'; exit 0 ;;
    esac
    if [[ "$args" == *" exec "*" postgres "* ]]; then
        # Runtime settings live in PostgreSQL; the fixture has no configured
        # PKCS#11 module, so the smoke test falls back to the bundled OpenSC.
        exit 0
    fi
    if [[ "$args" == *" exec "*" sealforge-worker-jsign "* ]]; then
        case "$args" in
            *" id -u "*) printf '1654\n'; exit 0 ;;
            *" uname -m "*) printf '%s\n' "${FAKE_USB_ARCH:-x86_64}"; exit 0 ;;
            *" test -S "*) exit 0 ;;
            *" opensc-tool --list-readers "*)
                if [[ "$mode" == no-reader ]]; then
                    printf 'No smart card readers found\n'
                    exit 1
                fi
                printf 'Reader 0: fixture-reader\n'
                exit 0
                ;;
            *" test -r "*) exit 0 ;;
            *" ldd "*) printf 'libc.so.6 => /lib/libc.so.6 (0x0000)\n'; exit 0 ;;
            *" pkcs11-tool "*)
                if [[ "$mode" == no-token ]]; then
                    printf 'No token present\n'
                    exit 1
                fi
                printf 'Token label: fixture-token\n'
                exit 0
                ;;
        esac
    fi
    if [[ "$args" == *" exec "*" sealforge-pcscd "* ]]; then
        case "$args" in
            *" dpkg-query "*) printf '2.0.0-fixture\n'; exit 0 ;;
            *) exit 0 ;;
        esac
    fi
    printf 'unexpected fake compose call: %s\n' "$*" >&2
    exit 1
fi

if [[ "${1:-}" == inspect ]]; then
    template="${3:-}"
    container="${4:-}"
    case "$template" in
        *State.Status*) printf 'running\n' ;;
        *State.Health*) printf 'healthy\n' ;;
        *HostConfig.Privileged*)
            [[ "$mode" == hardening && "$container" == pcscd-id ]] && printf 'true\n' || printf 'false\n'
            ;;
        *ReadonlyRootfs*) printf 'true\n' ;;
        *NetworkMode*) printf 'none\n' ;;
        *CapDrop*) printf '["ALL"]\n' ;;
        *SecurityOpt*) printf '["no-new-privileges:true"]\n' ;;
        *DeviceCgroupRules*)
            [[ "$container" == pcscd-id ]] && printf '["c 189:* rwm"]\n' || printf '[]\n'
            ;;
        *Devices*)
            [[ "$container" == pcscd-id ]] && printf '[{"PathOnHost":"/dev/bus/usb"}]\n' || printf '[]\n'
            ;;
        *Config.User*) printf '1654:1654\n' ;;
        *) printf 'false\n' ;;
    esac
    exit 0
fi

printf 'unexpected fake docker call: %s\n' "$*" >&2
exit 1
DOCKER
chmod 0755 "$fake_bin/docker"

cat > "$fake_bin/lsusb" <<'LSUSB'
#!/usr/bin/env bash
printf '%s\n' 'fixture lsusb failure' >&2
exit 1
LSUSB
chmod 0755 "$fake_bin/lsusb"

run_expect_rc() {
    local expected="$1"
    shift
    set +e
    PATH="$fake_bin:$PATH" "$@" >"$work/output" 2>&1
    local actual=$?
    set -e
    [[ "$actual" == "$expected" ]] || {
        printf 'Expected rc=%s, got rc=%s\n' "$expected" "$actual" >&2
        cat "$work/output" >&2
        return 1
    }
}

# No USB device tree is an advisory absence, not a hardening violation.
run_expect_rc 2 env SEALFORGE_USB_DEVICE_ROOT="$no_usb" bash "$ROOT/tests/ci/smoke-test-usb-token.sh"
printf 'PASS: smoke no-device returns rc=2 advisory\n'

# A visible USB fixture reaches the runtime contract; privileged pcscd must be
# rejected with rc=1 before reader/token absence is considered.
if [[ "$(id -u)" == 0 ]]; then
    mknod "$usb_root/device0" c 1 3
else
    sudo mknod "$usb_root/device0" c 1 3
    sudo chmod 0666 "$usb_root/device0"
fi
for mode in no-reader no-token; do
    run_expect_rc 2 env FAKE_USB_MODE="$mode" SEALFORGE_USB_DEVICE_ROOT="$usb_root" \
        bash "$ROOT/tests/ci/smoke-test-usb-token.sh"
    printf 'PASS: smoke %s returns rc=2 advisory\n' "$mode"
done
run_expect_rc 1 env FAKE_USB_MODE=hardening SEALFORGE_USB_DEVICE_ROOT="$usb_root" \
    bash "$ROOT/tests/ci/smoke-test-usb-token.sh"
printf 'PASS: smoke hardening violation returns rc=1\n'

x86_module="$(SEALFORGE_TEST_ARCH=x86_64 SEALFORGE_ALLOW_MISSING_OPENSC_MODULE=true \
    bash "$ROOT/deploy/scripts/resolve-opensc-module.sh")"
arm_module="$(SEALFORGE_TEST_ARCH=aarch64 SEALFORGE_ALLOW_MISSING_OPENSC_MODULE=true \
    bash "$ROOT/deploy/scripts/resolve-opensc-module.sh")"
[[ "$x86_module" == /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so ]] \
    || { printf 'wrong amd64 resolver path: %s\n' "$x86_module" >&2; exit 1; }
[[ "$arm_module" == /usr/lib/aarch64-linux-gnu/opensc-pkcs11.so ]] \
    || { printf 'wrong arm64 resolver path: %s\n' "$arm_module" >&2; exit 1; }
printf 'PASS: amd64/arm64 resolver paths are architecture-aware\n'

printf 'USB contract harness passed.\n'
