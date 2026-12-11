#!/usr/bin/env bash
set -euo pipefail

# Token-free runtime test for the hardened pcscd sidecar boundary. A physical
# reader is intentionally not required; the test proves socket creation and a
# non-root, capability-free client's ability to reach the PC/SC resource
# manager through a read-only named volume.

IMAGE="${1:-sealforge-worker-jsign:test}"
NAME="sealforge-pcscd-test-$$"
VOLUME="sealforge-pcscd-socket-test-$$"

cleanup() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker volume rm "$VOLUME" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker volume create "$VOLUME" >/dev/null

docker run -d \
    --name "$NAME" \
    --user 0:0 \
    --network none \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --read-only \
    --tmpfs /tmp \
    --mount "type=volume,src=$VOLUME,dst=/run/pcscd" \
    --health-cmd 'test -S /run/pcscd/pcscd.comm' \
    --health-interval 1s \
    --health-timeout 1s \
    --health-retries 15 \
    --entrypoint /usr/sbin/pcscd \
    "$IMAGE" \
    --foreground --disable-polkit \
    >/dev/null

health="starting"
for _attempt in $(seq 1 30); do
    health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}missing{{end}}' "$NAME")"
    [ "$health" = healthy ] && break
    [ "$health" = unhealthy ] && break
    sleep 1
done

if [ "$health" != healthy ]; then
    docker logs "$NAME" >&2 || true
    printf 'ERROR: pcscd health is %s\n' "$health" >&2
    exit 1
fi

[ "$(docker inspect --format '{{.HostConfig.Privileged}}' "$NAME")" = false ]
[ "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$NAME")" = true ]
[ "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$NAME")" = none ]
case "$(docker inspect --format '{{json .HostConfig.CapDrop}}' "$NAME")" in
    *ALL*) ;;
    *) printf '%s\n' "ERROR: pcscd did not drop ALL capabilities." >&2; exit 1 ;;
esac

cap_eff="$(docker exec "$NAME" /bin/sh -c 'while IFS=: read -r key value; do case "$key" in CapEff) set -- $value; printf "%s" "$1";; esac; done < /proc/1/status')"
[ "$cap_eff" = 0000000000000000 ] || {
    printf 'ERROR: pcscd CapEff is %s\n' "$cap_eff" >&2
    exit 1
}

socket_mode="$(docker exec "$NAME" stat -c %a /run/pcscd/pcscd.comm)"
[ "$socket_mode" = 666 ] || {
    printf 'ERROR: pcscd socket mode is %s, expected 666.\n' "$socket_mode" >&2
    exit 1
}

docker exec "$NAME" dpkg-query -W libccid pcscd >/dev/null

client_output="$(docker run --rm \
    --user 1654:1654 \
    --network none \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --read-only \
    --mount "type=volume,src=$VOLUME,dst=/run/pcscd,readonly" \
    --env PCSCLITE_CSOCK_NAME=/run/pcscd/pcscd.comm \
    --entrypoint /bin/sh \
    "$IMAGE" \
    -eu -c 'test "$(id -u)" = 1654; test -S /run/pcscd/pcscd.comm; opensc-tool --list-readers' \
    2>&1)" || {
        printf '%s\n' "$client_output" >&2
        printf '%s\n' "ERROR: non-root worker client could not query pcscd." >&2
        exit 1
    }

printf '%s\n' "$client_output"
printf '%s\n' "pcscd sidecar runtime contract passed for $IMAGE."
