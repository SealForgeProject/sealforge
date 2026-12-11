#!/usr/bin/env bash
# Shared architecture-aware OpenSC PKCS#11 module resolver.
# Source this file and call resolve_opensc_module, or execute it directly.

resolve_opensc_module() {
    local explicit="${SEALFORGE_OPENSC_MODULE_PATH:-}"
    local arch="${SEALFORGE_TEST_ARCH:-$(uname -m)}"
    local candidates=()

    if [[ -n "$explicit" ]]; then
        printf '%s\n' "$explicit"
        return 0
    fi

    case "$arch" in
        x86_64|amd64)
            candidates=(
                /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
                /usr/local/lib/opensc-pkcs11.so
                /usr/lib64/opensc-pkcs11.so
            )
            ;;
        aarch64|arm64)
            candidates=(
                /usr/lib/aarch64-linux-gnu/opensc-pkcs11.so
                /usr/lib/arm-linux-gnueabihf/opensc-pkcs11.so
                /usr/lib/opensc-pkcs11.so
                /usr/local/lib/opensc-pkcs11.so
            )
            ;;
        *)
            printf 'Unsupported architecture for OpenSC module resolution: %s\n' "$arch" >&2
            return 1
            ;;
    esac

    local candidate
    for candidate in "${candidates[@]}"; do
        if [[ -r "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done

    # The installer and smoke test can resolve a path for a module that lives
    # inside the worker image rather than on the host. They must pass this
    # explicit opt-in, and the smoke test subsequently proves file existence
    # with `docker compose exec ... test -r`.
    if [[ "${SEALFORGE_ALLOW_MISSING_OPENSC_MODULE:-false}" == "true" ]]; then
        printf '%s\n' "${candidates[0]}"
        return 0
    fi

    printf 'OpenSC PKCS#11 module was not found for architecture %s.\n' "$arch" >&2
    return 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    resolve_opensc_module
fi
