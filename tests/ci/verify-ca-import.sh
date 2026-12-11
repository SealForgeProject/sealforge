#!/usr/bin/env bash
set -euo pipefail

# Runtime contract test for the root-only CA init container. It supplies
# executable-mode certificates and verifies that a separate, non-root worker
# container sees readable, non-executable certificate targets plus the rebuilt
# native CA bundle and the two isolated artifact-verification bundles.

IMAGE="${1:-sealforge-worker-jsign:test}"
VOLUME="sealforge-ca-import-test-$$"
CODE_SIGNING_VOLUME="sealforge-code-signing-test-$$"
REJECT_VOLUME="sealforge-ca-reject-test-$$"
REJECT_CODE_SIGNING_VOLUME="sealforge-code-signing-reject-test-$$"
TRUST_DIR="$(mktemp -d)"
TLS_DIR="$TRUST_DIR/tls"
CODE_SIGNING_DIR="$TRUST_DIR/code-signing"

cleanup() {
    docker volume rm "$VOLUME" >/dev/null 2>&1 || true
    docker volume rm "$CODE_SIGNING_VOLUME" >/dev/null 2>&1 || true
    docker volume rm "$REJECT_VOLUME" >/dev/null 2>&1 || true
    docker volume rm "$REJECT_CODE_SIGNING_VOLUME" >/dev/null 2>&1 || true
    rm -rf "$TRUST_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$TLS_DIR" "$CODE_SIGNING_DIR"
chmod 0755 "$TRUST_DIR" "$TLS_DIR" "$CODE_SIGNING_DIR"

make_ca() {
    local name="$1" directory="$2"
    openssl req \
        -x509 \
        -newkey rsa:2048 \
        -nodes \
        -days 1 \
        -subj "/CN=SealForge CA Import Smoke $name" \
        -keyout "$TRUST_DIR/$name.key" \
        -out "$directory/smoke-ca.crt" \
        >/dev/null 2>&1
    chmod 0644 "$directory/smoke-ca.crt"
}

make_ca tls "$TLS_DIR"
make_ca codesigning "$CODE_SIGNING_DIR"

# A certificate followed by a private key is parseable by `openssl x509` but
# must never be copied into any generated store.
cat "$TLS_DIR/smoke-ca.crt" "$TRUST_DIR/tls.key" > "$TLS_DIR/combined.crt"
chmod 0644 "$TLS_DIR/combined.crt"

run_importer() {
    local ca_volume="$1" code_signing_volume="$2"
    shift 2

    docker run --rm \
        --user 0:0 \
        --network none \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --entrypoint /usr/local/bin/sealforge-import-trust.sh \
        --mount "type=volume,src=$ca_volume,dst=/etc/ssl/certs" \
        --mount "type=volume,src=$code_signing_volume,dst=/var/lib/sealforge/code-signing" \
        --mount "type=bind,src=$TLS_DIR,dst=/etc/ssl/certs/sealforge/tls,readonly" \
        --mount "type=bind,src=$CODE_SIGNING_DIR,dst=/etc/ssl/certs/sealforge/code-signing,readonly" \
        "$@" \
        "$IMAGE"
}

docker volume create "$REJECT_VOLUME" >/dev/null
docker volume create "$REJECT_CODE_SIGNING_VOLUME" >/dev/null

set +e
reject_output="$(run_importer "$REJECT_VOLUME" "$REJECT_CODE_SIGNING_VOLUME" 2>&1)"
reject_status=$?
set -e
printf '%s\n' "$reject_output"

if [ "$reject_status" -eq 0 ]; then
    printf '%s\n' "ERROR: CA importer accepted a certificate file containing a private key." >&2
    exit 1
fi
case "$reject_output" in
    *"shared CA store and the code-signing bundle were not changed"*) ;;
    *) printf '%s\n' "ERROR: importer failed for an unexpected reason." >&2; exit 1 ;;
esac

# Rejected input must not partially update either output store. In particular,
# the valid smoke certificate that accompanied the rejected combined file must
# not have been copied before the importer failed.
docker run --rm \
    --user 1654:1654 \
    --read-only \
    --mount "type=volume,src=$REJECT_VOLUME,dst=/etc/ssl/certs,readonly" \
    --mount "type=volume,src=$REJECT_CODE_SIGNING_VOLUME,dst=/var/lib/sealforge/code-signing,readonly" \
    --entrypoint /bin/sh \
    "$IMAGE" \
    -eu -c '
        test ! -e /etc/ssl/certs/sealforge-local/sealforge-smoke-ca.crt
        test ! -e /var/lib/sealforge/code-signing/objsign-ca-bundle.pem
        test ! -e /var/lib/sealforge/code-signing/timestamp-ca-bundle.pem
    '

rm -f "$TLS_DIR/combined.crt"
docker volume create "$VOLUME" >/dev/null
docker volume create "$CODE_SIGNING_VOLUME" >/dev/null

run_importer "$VOLUME" "$CODE_SIGNING_VOLUME"

docker run --rm \
    --user 1654:1654 \
    --network none \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --read-only \
    --entrypoint /bin/sh \
    --mount "type=bind,src=$TRUST_DIR,dst=/test-input,readonly" \
    --mount "type=volume,src=$VOLUME,dst=/etc/ssl/certs,readonly" \
    --mount "type=volume,src=$CODE_SIGNING_VOLUME,dst=/var/lib/sealforge/code-signing,readonly" \
    "$IMAGE" \
    -eu -c '
        cert_link=/etc/ssl/certs/sealforge-smoke-ca.pem
        test -L "$cert_link"
        test -r "$cert_link"
        cert_target=$(readlink -f "$cert_link")
        test "$(stat -c %a "$cert_target")" = 644
        test ! -x "$cert_target"
        openssl verify -no-CApath -no-CAstore -CAfile /etc/ssl/certs/ca-certificates.crt /test-input/tls/smoke-ca.crt
        # TLS-only anchors must not trust artifact signatures.
        if openssl verify -no-CApath -no-CAstore -CAfile /var/lib/sealforge/code-signing/objsign-ca-bundle.pem /test-input/tls/smoke-ca.crt; then
            exit 1
        fi
        # Code-signing-only anchors must not become TLS/LDAP/JDK anchors.
        if openssl verify -no-CApath -no-CAstore -CAfile /etc/ssl/certs/ca-certificates.crt /test-input/code-signing/smoke-ca.crt; then
            exit 1
        fi
        for bundle in objsign-ca-bundle.pem timestamp-ca-bundle.pem; do
            bundle_path=/var/lib/sealforge/code-signing/$bundle
            test -s "$bundle_path"
            test "$(stat -c %a "$bundle_path")" = 644
            test ! -x "$bundle_path"
            openssl verify -no-CApath -no-CAstore -CAfile "$bundle_path" /test-input/code-signing/smoke-ca.crt
        done
        keytool -list -cacerts -storepass changeit \
            -alias debian:sealforge-smoke-ca.pem >/dev/null
        keytool -list -cacerts -storepass changeit \
            -alias debian:ISRG_Root_X1.pem >/dev/null
    '

EMPTY_TLS_DIR="$TRUST_DIR/empty-tls"
EMPTY_CODE_SIGNING_DIR="$TRUST_DIR/empty-code-signing"
mkdir -p "$EMPTY_TLS_DIR" "$EMPTY_CODE_SIGNING_DIR"
docker run --rm \
    --user 0:0 \
    --network none \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --entrypoint /bin/sh \
    --mount "type=volume,src=$VOLUME,dst=/etc/ssl/certs" \
    --mount "type=bind,src=$TRUST_DIR,dst=/test-input,readonly" \
    "$IMAGE" \
    -eu -c '
        keytool -importcert -trustcacerts -noprompt -cacerts -storepass changeit \
            -alias debian:sealforge-orphan.pem -file /test-input/tls/smoke-ca.crt >/dev/null
    '

docker run --rm \
    --user 0:0 \
    --network none \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --entrypoint /usr/local/bin/sealforge-import-trust.sh \
    --mount "type=volume,src=$VOLUME,dst=/etc/ssl/certs" \
    --mount "type=volume,src=$CODE_SIGNING_VOLUME,dst=/var/lib/sealforge/code-signing" \
    --mount "type=bind,src=$EMPTY_TLS_DIR,dst=/etc/ssl/certs/sealforge/tls,readonly" \
    --mount "type=bind,src=$EMPTY_CODE_SIGNING_DIR,dst=/etc/ssl/certs/sealforge/code-signing,readonly" \
    "$IMAGE"

if docker run --rm \
    --user 1654:1654 \
    --read-only \
    --mount "type=volume,src=$VOLUME,dst=/etc/ssl/certs,readonly" \
    --entrypoint /bin/sh \
    "$IMAGE" \
    -eu -c 'keytool -list -cacerts -storepass changeit -alias debian:sealforge-smoke-ca.pem >/dev/null 2>&1'; then
    printf '%s\n' "ERROR: stale SealForge CA remains in the Java keystore." >&2
    exit 1
fi

if docker run --rm \
    --user 1654:1654 \
    --read-only \
    --mount "type=volume,src=$VOLUME,dst=/etc/ssl/certs,readonly" \
    --entrypoint /bin/sh \
    "$IMAGE" \
    -eu -c 'keytool -list -cacerts -storepass changeit -alias debian:sealforge-orphan.pem >/dev/null 2>&1'; then
    printf '%s\n' "ERROR: orphaned SealForge Java alias remains in the keystore." >&2
    exit 1
fi

docker run --rm \
    --user 1654:1654 \
    --read-only \
    --mount "type=volume,src=$CODE_SIGNING_VOLUME,dst=/var/lib/sealforge/code-signing,readonly" \
    --entrypoint /bin/sh \
    "$IMAGE" \
    -eu -c '
        test -s /var/lib/sealforge/code-signing/objsign-ca-bundle.pem
        test -s /var/lib/sealforge/code-signing/timestamp-ca-bundle.pem
    '

printf '%s\n' "Stale and orphaned SealForge Java trust aliases removed; Debian alias preserved."
printf '%s\n' "CA import runtime contract passed for $IMAGE."
