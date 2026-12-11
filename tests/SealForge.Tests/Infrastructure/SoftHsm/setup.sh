#!/usr/bin/env bash
#
# setup.sh — SoftHSM test token + self-signed certificate setup
#
# Usage:
#   ./setup.sh [TOKEN_DIR]
#
#   TOKEN_DIR: where to store SoftHSM tokens (default: ./tokens)
#
# Outputs (to stdout):
#   SOFTHSM2_CONF=/path/to/softhsm2.conf
#   TOKEN_LABEL=SealForgeTest
#   TOKEN_PIN=12345678
#   CERT_ID=A1B2
#
# Environment:
#   After running, source the output to set SOFTHSM2_CONF:
#     eval "$(./setup.sh)"
#

set -euo pipefail

TOKEN_DIR="${1:-$(dirname "$(readlink -f "$0")")/tokens}"
TOKEN_LABEL="SealForgeTest"
TOKEN_PIN="12345678"
CERT_ID="A1B2"
CERT_SUBJECT="/CN=SealForge Test Signing/O=SealForge Test/OU=Development"
CONF_FILE="$TOKEN_DIR/softhsm2.conf"

# ---- helpers ----
die() { echo "ERROR: $*" >&2; exit 1; }
check_cmd() { command -v "$1" &>/dev/null || die "$1 not found. Install softhsm2, openssl, and opensc."; }

# ---- preflight ----
check_cmd softhsm2-util
check_cmd pkcs11-tool
check_cmd openssl

# ---- token directory + config ----
mkdir -p "$TOKEN_DIR"

cat > "$CONF_FILE" <<EOF
directories.tokendir = $TOKEN_DIR
objectstore.backend = file
log.level = ERROR
EOF

export SOFTHSM2_CONF="$CONF_FILE"

# ---- initialize token (idempotent: skip if already initialized) ----
if softhsm2-util --show-slots 2>/dev/null | grep -q "Initialized:.*yes"; then
    echo "# Token already initialized, skipping init" >&2
else
    softhsm2-util --init-token --free --label "$TOKEN_LABEL" --so-pin "$TOKEN_PIN" --pin "$TOKEN_PIN" >&2
fi

# ---- check if key + cert already loaded (idempotent) ----
if pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin "$TOKEN_PIN" --list-objects 2>/dev/null | grep -q "label:.*sealforge-test-key"; then
    echo "# Key and cert already loaded, skipping import" >&2
else
    # ---- generate key + cert ----
    KEY_PEM="$TOKEN_DIR/test-key.pem"
    CERT_PEM="$TOKEN_DIR/test-cert.pem"
    KEY_PKCS8="$TOKEN_DIR/test-key-pkcs8.pem"

    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEY_PEM" 2>/dev/null
    openssl req -new -x509 -key "$KEY_PEM" -out "$CERT_PEM" -days 3650 \
        -subj "$CERT_SUBJECT" 2>/dev/null
    openssl pkcs8 -topk8 -nocrypt -in "$KEY_PEM" -out "$KEY_PKCS8" 2>/dev/null

    # ---- import to token ----
    softhsm2-util --import "$KEY_PKCS8" --token "$TOKEN_LABEL" \
        --label "sealforge-test-key" --id "$CERT_ID" --pin "$TOKEN_PIN" >&2

    pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin "$TOKEN_PIN" \
        --write-object "$CERT_PEM" --type cert \
        --label "sealforge-test-cert" --id "$CERT_ID" >&2

    # cleanup key material (token has it now)
    rm -f "$KEY_PEM" "$KEY_PKCS8" "$CERT_PEM"
fi

# ---- verify ----
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin "$TOKEN_PIN" --list-objects >&2

# ---- output env vars for sourcing ----
cat <<EOF
SOFTHSM2_CONF=$CONF_FILE
TOKEN_LABEL=$TOKEN_LABEL
TOKEN_PIN=$TOKEN_PIN
CERT_ID=$CERT_ID
EOF
