#!/usr/bin/env bash
#
# sealforge-bootstrap-secrets.sh — one-shot secret provisioning for SealForge.
#
# Runs as root (compose user override, cap_add CHOWN, FOWNER, DAC_OVERRIDE)
# before the Web and worker containers start. Creates two secret volumes on
# first boot:
#
#   app-secrets                 — Worker__InternalApiSecret, the Web<->worker
#                                 internal API shared secret (base64, 32 bytes).
#                                 Mounted read-only by Web and worker.
#   web-secrets                 — sealforge_protector_key, the SecretProtector
#                                 AES key (32 raw bytes). Mounted read-only by
#                                 Web only; the worker cannot decrypt DB secrets.
#
# Files are created owner-only (0400) and chowned to the app UID (1654).
# Idempotent: existing valid files are kept and their mode/owner repaired, so a
# crash between write and chown is healed on the next start. An existing file
# with invalid content is a hard failure; it is never replaced, because a new
# protector key would make already-protected rows unreadable.
#
set -euo pipefail

SECRETS_DIR="${SECRETS_DIR:-/run/sealforge-secrets}"
WEB_SECRETS_DIR="${WEB_SECRETS_DIR:-/run/sealforge-web-secrets}"
APP_UID="${APP_UID:-1654}"

INTERNAL_SECRET="$SECRETS_DIR/Worker__InternalApiSecret"
LEGACY_PROTECTOR_KEY="$SECRETS_DIR/sealforge_protector_key"
WEB_PROTECTOR_KEY="$WEB_SECRETS_DIR/sealforge_protector_key"
STAGED_INTERNAL=""
STAGED_PROTECTOR=""

cleanup_staged() {
    [ -z "$STAGED_INTERNAL" ] || rm -f -- "$STAGED_INTERNAL"
    [ -z "$STAGED_PROTECTOR" ] || rm -f -- "$STAGED_PROTECTOR"
}
trap cleanup_staged EXIT HUP INT TERM

mkdir -p "$SECRETS_DIR" "$WEB_SECRETS_DIR"

require_regular_file() {
    local path="$1"
    if [ -L "$path" ]; then
        echo "ERROR: $path is a symbolic link; secret files must be regular files." >&2
        exit 1
    fi
    if [ ! -f "$path" ]; then
        echo "ERROR: $path is not a regular file." >&2
        exit 1
    fi
}

require_key_size() {
    local path="$1"
    local size
    size="$(wc -c < "$path")"
    if [ "$size" -ne 32 ]; then
        echo "ERROR: SecretProtector key $path is $size bytes; exactly 32 are required." >&2
        echo "Restore the original key; generating a new one makes protected DB values unreadable." >&2
        exit 1
    fi
}

publish_secret() {
    local staged="$1"
    local target="$2"
    chmod 0400 "$staged"
    chown "$APP_UID:$APP_UID" "$staged"
    sync "$staged"
    mv -f "$staged" "$target"
    sync "$(dirname "$target")"
}

# Web<->worker internal API secret (used as X-Sealforge-Internal header value).
# File name maps to the `Worker:InternalApiSecret` configuration key via
# AddKeyPerFile (Worker__InternalApiSecret -> Worker:InternalApiSecret).
if [ -e "$INTERNAL_SECRET" ] || [ -L "$INTERNAL_SECRET" ]; then
    require_regular_file "$INTERNAL_SECRET"
    if [ ! -s "$INTERNAL_SECRET" ]; then
        echo "ERROR: $INTERNAL_SECRET exists but is empty; restore the original secret." >&2
        exit 1
    fi
    chmod 0400 "$INTERNAL_SECRET"
    chown "$APP_UID:$APP_UID" "$INTERNAL_SECRET"
    sync "$INTERNAL_SECRET"
else
    umask 077
    STAGED_INTERNAL="$(mktemp "$SECRETS_DIR/.Worker__InternalApiSecret.XXXXXX")"
    openssl rand -base64 32 > "$STAGED_INTERNAL"
    publish_secret "$STAGED_INTERNAL" "$INTERNAL_SECRET"
    STAGED_INTERNAL=""
fi

# SecretProtector key: exactly 32 raw random bytes. PEM/base64/hex are rejected
# by the app, so write raw bytes with openssl rand -out. An existing
# installation may still hold the key in the shared volume; move that exact key
# so already-protected rows stay readable, then remove the worker-visible copy.
if [ -L "$WEB_PROTECTOR_KEY" ]; then
    echo "ERROR: $WEB_PROTECTOR_KEY is a symbolic link; secret files must be regular files." >&2
    exit 1
fi
if [ -L "$LEGACY_PROTECTOR_KEY" ]; then
    echo "ERROR: $LEGACY_PROTECTOR_KEY is a symbolic link; secret files must be regular files." >&2
    exit 1
fi
if [ -e "$LEGACY_PROTECTOR_KEY" ]; then
    require_regular_file "$LEGACY_PROTECTOR_KEY"
    require_key_size "$LEGACY_PROTECTOR_KEY"
fi

if [ -e "$WEB_PROTECTOR_KEY" ]; then
    require_regular_file "$WEB_PROTECTOR_KEY"
    require_key_size "$WEB_PROTECTOR_KEY"
    if [ -e "$LEGACY_PROTECTOR_KEY" ] && ! cmp -s "$LEGACY_PROTECTOR_KEY" "$WEB_PROTECTOR_KEY"; then
        echo "ERROR: app-secrets and web-secrets hold different SecretProtector keys." >&2
        echo "Restore the original key into web-secrets; replacing it makes protected DB values unreadable." >&2
        exit 1
    fi
    # Repair an interrupted earlier run before discarding the legacy copy.
    chmod 0400 "$WEB_PROTECTOR_KEY"
    chown "$APP_UID:$APP_UID" "$WEB_PROTECTOR_KEY"
    sync "$WEB_PROTECTOR_KEY"
    sync "$WEB_SECRETS_DIR"
else
    umask 077
    STAGED_PROTECTOR="$(mktemp "$WEB_SECRETS_DIR/.sealforge_protector_key.XXXXXX")"
    if [ -e "$LEGACY_PROTECTOR_KEY" ]; then
        cp "$LEGACY_PROTECTOR_KEY" "$STAGED_PROTECTOR"
    else
        openssl rand -out "$STAGED_PROTECTOR" 32
    fi
    require_key_size "$STAGED_PROTECTOR"
    publish_secret "$STAGED_PROTECTOR" "$WEB_PROTECTOR_KEY"
    STAGED_PROTECTOR=""
fi

# Remove the worker-visible copy only after the Web copy is durable.
if [ -e "$LEGACY_PROTECTOR_KEY" ]; then
    rm -f "$LEGACY_PROTECTOR_KEY"
    sync "$SECRETS_DIR"
fi

echo "SealForge secrets provisioned (uid $APP_UID)"
