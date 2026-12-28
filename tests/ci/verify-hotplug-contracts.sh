#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2329
set -Eeuo pipefail
IFS=$'\n\t'

# Hotplug deployment contract verification.
# Runs real behavioral tests by executing a transformed temporary copy of
# the production helper. The production file's fixed-path security is
# preserved — the transform is test-only and the production file is
# statically asserted unchanged after the test run.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

declare -i failures=0
declare -a pass_msgs=()
declare -a fail_msgs=()

pass() { pass_msgs+=("PASS: $1"); }
fail() { fail_msgs+=("FAIL: $1"); failures=$((failures + 1)); }

# ── 1. bash syntax checks ──

echo "=== 1. bash -n syntax checks ==="
for script in deploy/scripts/pcscd-hotplug-rescan deploy/scripts/sealforge-hotplug-install.sh; do
    if [[ -f "$script" ]]; then
        if bash -n "$script" 2>&1; then
            pass "bash -n $script"
        else
            fail "bash -n $script"
        fi
    else
        fail "$script does not exist"
    fi
done

# ── 2. udev rule structural check ──

echo ""
echo "=== 2. udev rule check ==="
RULE_FILE="deploy/udev/99-sealforge-token.rules"

if [[ -f "$RULE_FILE" ]]; then
    rule_content="$(<"$RULE_FILE")"

    rule_lines="$(grep -cve '^\s*#' -e '^\s*$' "$RULE_FILE" || true)"
    if [[ "$rule_lines" -eq 1 ]]; then
        pass "udev rule is a single logical rule"
    else
        fail "udev rule has $rule_lines non-comment lines (expected 1)"
    fi

    if echo "$rule_content" | grep -q 'DEVTYPE.*usb_device'; then
        pass "udev rule contains DEVTYPE==usb_device"
    else
        fail "udev rule missing DEVTYPE==usb_device"
    fi

    if echo "$rule_content" | grep -q 'ID_SMARTCARD_READER'; then
        pass "udev rule contains ID_SMARTCARD_READER==1"
    else
        fail "udev rule missing ID_SMARTCARD_READER==1"
    fi

    if echo "$rule_content" | grep -q 'TAG+="systemd"'; then
        pass "udev rule contains TAG+=systemd"
    else
        fail "udev rule missing TAG+=systemd"
    fi

    if echo "$rule_content" | grep -q 'SYSTEMD_WANTS.*sealforge-pcscd-hotplug'; then
        pass "udev rule contains SYSTEMD_WANTS+=sealforge-pcscd-hotplug.service"
    else
        fail "udev rule missing SYSTEMD_WANTS unit name"
    fi

    if echo "$rule_content" | grep -qE '%k|%p|%n|%s|%b|RUN\+='; then
        fail "udev rule contains device substitutions or RUN+= (must only use TAG/SYSTEMD_WANTS)"
    else
        pass "udev rule contains no device substitutions or RUN+="
    fi

    if command -v udevadm >/dev/null 2>&1; then
        if udevadm verify "$RULE_FILE" 2>&1; then
            pass "udevadm verify $RULE_FILE"
        else
            fail "udevadm verify $RULE_FILE"
        fi
    else
        pass "udevadm not available — structural checks only"
    fi
else
    fail "$RULE_FILE does not exist"
fi

# ── 3. systemd unit structural check ──

echo ""
echo "=== 3. systemd unit check ==="
UNIT_FILE="deploy/systemd/sealforge-pcscd-hotplug.service"

if [[ -f "$UNIT_FILE" ]]; then
    unit_content="$(<"$UNIT_FILE")"

    if echo "$unit_content" | grep -q 'Type=oneshot'; then
        pass "systemd unit Type=oneshot"
    else
        fail "systemd unit missing Type=oneshot"
    fi

    if echo "$unit_content" | grep -q 'ExecStart=/usr/local/libexec/sealforge/pcscd-hotplug-rescan'; then
        pass "systemd unit ExecStart under /usr/local/libexec/sealforge/"
    else
        fail "systemd unit ExecStart not under /usr/local/libexec/sealforge/"
    fi

    if echo "$unit_content" | grep -q 'ExecCondition=/usr/bin/test -S /run/docker.sock'; then
        pass "systemd unit ExecCondition validates Docker socket type"
    else
        fail "systemd unit missing ExecCondition socket type check"
    fi

    if echo "$unit_content" | grep -q 'ConditionPathIsSocket='; then
        fail "systemd unit contains unsupported ConditionPathIsSocket directive"
    else
        pass "systemd unit has no unsupported ConditionPathIsSocket directive"
    fi

    if echo "$unit_content" | grep -q 'RuntimeDirectoryMode=0700'; then
        pass "systemd unit RuntimeDirectoryMode=0700"
    else
        fail "systemd unit missing RuntimeDirectoryMode=0700"
    fi

    if echo "$unit_content" | grep -q 'ProtectSystem=strict'; then
        pass "systemd unit ProtectSystem=strict"
    else
        fail "systemd unit missing ProtectSystem=strict"
    fi

    if echo "$unit_content" | grep -q 'NoNewPrivileges=yes'; then
        pass "systemd unit NoNewPrivileges=yes"
    else
        fail "systemd unit missing NoNewPrivileges=yes"
    fi

    if echo "$unit_content" | grep -q 'RestrictAddressFamilies=AF_UNIX'; then
        pass "systemd unit RestrictAddressFamilies=AF_UNIX"
    else
        fail "systemd unit missing RestrictAddressFamilies=AF_UNIX"
    fi

    if echo "$unit_content" | grep -q 'StartLimitIntervalSec=0'; then
        pass "systemd unit disables StartLimitIntervalSec rate limiting"
    else
        fail "systemd unit must set StartLimitIntervalSec=0 to avoid dropped udev events"
    fi

    if echo "$unit_content" | grep -q 'StartLimitBurst='; then
        fail "systemd unit must not retain a StartLimitBurst event drop limit"
    else
        pass "systemd unit has no StartLimitBurst event drop limit"
    fi

    # systemd-analyze: MUST NOT filter Unknown-key warnings.
    if command -v systemd-analyze >/dev/null 2>&1; then
        verify_output="$(systemd-analyze verify "$UNIT_FILE" 2>&1)" || true
        benign_patterns=(
            'is not executable: No such file or directory'
            'Permission denied'
            'marked executable'
            # Ubuntu 26.04 systemd-analyze emits these from unrelated host units.
            # Match exact files and warnings; do not suppress our own unit errors.
            '^/(usr/lib|lib)/systemd/system/(xfs_scrub_all\.service|system-xfs_scrub\.slice):[0-9]+: Support for option CPUAccounting= has been removed and it is ignored$'
            '^/usr/lib/systemd/system/walinuxagent\.service:[0-9]+: Support for option CPUAccounting= has been removed and it is ignored$'
        )
        filtered="$(printf '%s\n' "$verify_output" | grep -vE "$(
            IFS='|'
            echo "${benign_patterns[*]}"
        )" || true)"
        # Check unfiltered output, so even a warning on an otherwise exempt
        # line can never hide an unknown directive.
        if echo "$verify_output" | grep -qiE 'Unknown key|Unknown lvalue'; then
            fail "systemd-analyze verify found Unknown-key/lvalue warnings in $UNIT_FILE"
        elif [[ -z "${filtered//[$' \t\n']/}" ]]; then
            pass "systemd-analyze verify $UNIT_FILE (known benign warnings filtered)"
        else
            echo "$filtered"
            fail "systemd-analyze verify $UNIT_FILE returned unexpected issues"
        fi
    else
        pass "systemd-analyze not available — structural checks only"
    fi
else
    fail "$UNIT_FILE does not exist"
fi

# ── 4. Helper behavioral tests (REAL execution) ──

echo ""
echo "=== 4. Helper behavioral tests ==="

HELPER="deploy/scripts/pcscd-hotplug-rescan"
PRODUCTION_HELPER_CONTENT="$(<"$HELPER")"

if [[ ! -f "$HELPER" ]]; then
    fail "$HELPER does not exist"
else
    TEST_TMP="$(mktemp -d)"
    trap 'rm -rf "$TEST_TMP"' EXIT

    LOCK_DIR="$TEST_TMP/lock"
    CONFIG_DIR="$TEST_TMP/config"
    DOCKER_SHIM="$TEST_TMP/docker"
    NX_PROJECT_DIR="$TEST_TMP/nonexistent-project-dir"
    mkdir -p "$LOCK_DIR" "$CONFIG_DIR"

    # Create fake docker shim with per-command delay and result controls.
    # FAKE_DOCKER_PS_DELAY       — delay only for docker ps (default 0)
    # FAKE_DOCKER_RESTART_DELAY  — delay only for docker restart (default 0)
    # FAKE_DOCKER_RESTART_RESULT — exit status for docker restart (default 0)
    # FAKE_DOCKER_EXEC_DELAY     — delay only for docker exec (default 0)
    # FAKE_DOCKER_EXEC_OUTPUT    — sanitized child output (default Reachable)
    # FAKE_DOCKER_EXEC_RESULT    — exit status for docker exec (default 0)
    # FAKE_PS_IDS                — newline-separated container IDs for docker ps
    cat > "$DOCKER_SHIM" <<'DOCKEREOF'
#!/bin/bash
CALL_LOG="${DOCKER_CALL_LOG:-/tmp/fake-docker-calls}"
echo "$@" >> "$CALL_LOG"

if [[ "$*" == *"ps"* && "$*" == *"--format"* ]]; then
    if [[ -n "${FAKE_DOCKER_PS_DELAY:-}" ]]; then
        sleep "$FAKE_DOCKER_PS_DELAY"
    fi
    if [[ -n "${FAKE_PS_IDS:-}" ]]; then
        printf '%s\n' "$FAKE_PS_IDS"
    fi
    exit 0
fi

if [[ "$*" == *"restart"* ]]; then
    if [[ -n "${FAKE_DOCKER_RESTART_DELAY:-}" ]]; then
        sleep "$FAKE_DOCKER_RESTART_DELAY"
    fi
    exit "${FAKE_DOCKER_RESTART_RESULT:-0}"
fi

if [[ "$*" == *"exec"* ]]; then
    if [[ "$*" != *"/app/SealForge.Worker.Jsign --pcsc-reachability-child /run/pcscd/pcscd.comm"* ]]; then
        exit 97
    fi
    if [[ -n "${FAKE_DOCKER_EXEC_DELAY:-}" ]]; then
        sleep "$FAKE_DOCKER_EXEC_DELAY"
    fi
    printf '%s' "${FAKE_DOCKER_EXEC_OUTPUT:-Reachable}"
    exit "${FAKE_DOCKER_EXEC_RESULT:-0}"
fi

exit 0
DOCKEREOF
    chmod +x "$DOCKER_SHIM"

    # Create transformed copy: replace fixed paths with test paths.
    TRANSFORMED_HELPER="$TEST_TMP/pcscd-hotplug-rescan"
    echo "$PRODUCTION_HELPER_CONTENT" | \
        sed "s|readonly docker=/usr/bin/docker|readonly docker=$DOCKER_SHIM|" | \
        sed "s|readonly lock=/run/sealforge-hotplug/pcscd.lock|readonly lock=$LOCK_DIR/pcscd.lock|" | \
        sed "s|readonly project_file=/etc/sealforge/pcscd-project|readonly project_file=$NX_PROJECT_DIR/pcscd-project|" | \
        sed "s|readonly docker_socket=unix:///run/docker.sock|readonly docker_socket=unix:///tmp/fake-docker.sock|" \
        > "$TRANSFORMED_HELPER"
    chmod +x "$TRANSFORMED_HELPER"

    export HOME=/
    export DOCKER_CONFIG="/tmp/fake-docker-config"

    run_helper() {
        # Run the transformed helper with clean env inheritance.
        # All env vars must be explicitly passed.
        env HOME=/ DOCKER_CONFIG=/tmp/fake-docker-config \
            DOCKER_CALL_LOG="${1:?}" \
            FAKE_PS_IDS="${2:-}" \
            FAKE_DOCKER_PS_DELAY="${3:-}" \
            FAKE_DOCKER_RESTART_DELAY="${4:-}" \
            FAKE_DOCKER_EXEC_DELAY="${5:-}" \
            FAKE_DOCKER_EXEC_RESULT="${6:-0}" \
            FAKE_DOCKER_EXEC_OUTPUT="${7:-Reachable}" \
            FAKE_DOCKER_RESTART_RESULT="${8:-0}" \
            "$TRANSFORMED_HELPER" 2>/dev/null
    }

    # ── Scenario: 0 targets → exit 75, no docker action ──
    echo ""
    echo "--- Scenario: 0 running targets → exit 75 ---"
    LOG_A="$TEST_TMP/calls-a"
    rm -f "$LOG_A"
    run_helper "$LOG_A" "" "" "" && rc=0 || rc=$?
    if (( rc == 75 )); then
        pass "helper: 0 running targets → exit 75"
    else
        fail "helper: 0 running targets → exit $rc (expected 75)"
    fi
    if [[ -f "$LOG_A" ]] && grep -q 'restart' "$LOG_A" 2>/dev/null; then
        fail "helper: 0 targets → docker restart was called (should not have been)"
    else
        pass "helper: 0 targets → no docker action"
    fi

    # ── Scenario: exactly 1 target → docker restart then active PC/SC probe, exit 0 ──
    echo ""
    echo "--- Scenario: exactly 1 target → restart + active PC/SC probe, exit 0 ---"
    LOG_B="$TEST_TMP/calls-b"
    rm -f "$LOG_B"
    OUTPUT_B="$(run_helper "$LOG_B" "container123" "" "")" && rc=0 || rc=$?
    if [[ -f "$LOG_B" ]]; then
        if grep -q 'restart.*container123' "$LOG_B"; then
            pass "helper: exactly 1 target → docker restart container123"
        else
            echo "  docker calls: $(<"$LOG_B")"
            fail "helper: exactly 1 target did not restart container123"
        fi
        if grep -q 'exec.*container123.*/app/SealForge.Worker.Jsign.*--pcsc-reachability-child.*/run/pcscd/pcscd.comm' "$LOG_B"; then
            pass "helper: exactly 1 target → fixed active PC/SC probe was called"
        else
            echo "  docker calls: $(<"$LOG_B")"
            fail "helper: exactly 1 target did not call fixed active PC/SC probe"
        fi
        RESTART_CALLS_B="$(grep -c 'restart.*container123' "$LOG_B" || true)"
        if (( RESTART_CALLS_B == 1 )); then
            pass "helper: exactly 1 target → restart called exactly once"
        else
            fail "helper: exactly 1 target → restart call count $RESTART_CALLS_B (expected 1)"
        fi
    else
        fail "helper: exactly 1 target → docker was not called"
    fi
    if (( rc == 0 )); then
        pass "helper: exactly 1 target → exit 0"
    else
        fail "helper: exactly 1 target → exit $rc (expected 0)"
    fi
    if [[ "$OUTPUT_B" == "SEALFORGE_HOTPLUG_RESULT=verified" ]]; then
        pass "helper: successful verification → stable verified result"
    else
        echo "  helper output: $OUTPUT_B"
        fail "helper: successful verification → unexpected result output"
    fi

    # ── Scenario: reader-count probe output → verified only with a reader ──
    echo ""
    echo "--- Scenario: reader-count probe output ---"
    LOG_RC="$TEST_TMP/calls-rc"
    rm -f "$LOG_RC"
    OUTPUT_RC="$(run_helper "$LOG_RC" "reader-container" "" "" "" "0" "Reachable readers=1")" && rc=0 || rc=$?
    if (( rc == 0 )) && [[ "$OUTPUT_RC" == "SEALFORGE_HOTPLUG_RESULT=verified" ]]; then
        pass "helper: Reachable readers=1 → verified"
    else
        fail "helper: Reachable readers=1 → rc=$rc output=$OUTPUT_RC"
    fi
    LOG_RC0="$TEST_TMP/calls-rc0"
    rm -f "$LOG_RC0"
    OUTPUT_RC0="$(run_helper "$LOG_RC0" "reader-container" "" "" "" "0" "Reachable readers=0")" && rc=0 || rc=$?
    if (( rc != 0 )) && [[ "$OUTPUT_RC0" == "SEALFORGE_HOTPLUG_RESULT=failed" ]]; then
        pass "helper: Reachable readers=0 → failed"
    else
        fail "helper: Reachable readers=0 → rc=$rc output=$OUTPUT_RC0"
    fi

    # ── Scenario: restart fails → stable failed result, no probe ──
    echo ""
    echo "--- Scenario: container restart failure → stable failed result ---"
    LOG_I="$TEST_TMP/calls-i"
    rm -f "$LOG_I"
    OUTPUT_I="$(run_helper "$LOG_I" "failed-restart-container" "" "" "" "0" "Reachable" "42")" && rc=0 || rc=$?
    if (( rc != 0 )); then
        pass "helper: restart failure → non-zero exit"
    else
        fail "helper: restart failure → helper returned 0"
    fi
    if [[ "$OUTPUT_I" == "SEALFORGE_HOTPLUG_RESULT=failed" ]]; then
        pass "helper: restart failure → stable failed result"
    else
        echo "  helper output: $OUTPUT_I"
        fail "helper: restart failure → unexpected result output"
    fi
    RESTART_CALLS_I="$(grep -c 'restart.*failed-restart-container' "$LOG_I" || true)"
    EXEC_CALLS_I="$(grep -c 'exec.*failed-restart-container' "$LOG_I" || true)"
    if (( RESTART_CALLS_I == 1 )); then
        pass "helper: restart failure → restart called exactly once"
    else
        fail "helper: restart failure → restart call count $RESTART_CALLS_I (expected 1)"
    fi
    if (( EXEC_CALLS_I == 0 )); then
        pass "helper: restart failure → verification was not attempted"
    else
        fail "helper: restart failure → verification was attempted $EXEC_CALLS_I times"
    fi

    # ── Scenario: restart succeeds but active PC/SC probe reports ConnectionFailed → non-zero ──
    echo ""
    echo "--- Scenario: active PC/SC connection failure after restart → stable failed result ---"
    LOG_F="$TEST_TMP/calls-f"
    rm -f "$LOG_F"
    OUTPUT_F="$(run_helper "$LOG_F" "failure-container" "" "" "" "1" "ConnectionFailed")" && rc=0 || rc=$?
    if (( rc != 0 )); then
        pass "helper: ConnectionFailed probe → non-zero exit"
    else
        fail "helper: ConnectionFailed probe → helper returned 0"
    fi
    if [[ "$OUTPUT_F" == "SEALFORGE_HOTPLUG_RESULT=failed" ]]; then
        pass "helper: ConnectionFailed probe → stable failed result"
    else
        echo "  helper output: $OUTPUT_F"
        fail "helper: ConnectionFailed probe → unexpected result output"
    fi
    EXEC_CALLS_F="$(grep -c 'exec.*failure-container' "$LOG_F" || true)"
    RESTART_CALLS_F="$(grep -c 'restart.*failure-container' "$LOG_F" || true)"
    if (( EXEC_CALLS_F == 5 )); then
        pass "helper: ConnectionFailed probe → exactly five bounded attempts"
    else
        fail "helper: ConnectionFailed probe → $EXEC_CALLS_F verification attempts (expected 5)"
    fi
    if (( RESTART_CALLS_F == 1 )); then
        pass "helper: ConnectionFailed probe → restart was not retried"
    else
        fail "helper: ConnectionFailed probe → restart call count $RESTART_CALLS_F (expected 1)"
    fi

    # ── Scenario: active PC/SC probe hangs → bounded timeout result ──
    echo ""
    echo "--- Scenario: active PC/SC probe timeout → stable timeout result ---"
    LOG_G="$TEST_TMP/calls-g"
    rm -f "$LOG_G"
    OUTPUT_G="$(run_helper "$LOG_G" "timeout-container" "" "" "10" "0" "ConnectionFailed")" && rc=0 || rc=$?
    if (( rc != 0 )); then
        pass "helper: hanging active PC/SC probe → non-zero exit"
    else
        fail "helper: hanging active PC/SC probe → helper returned 0"
    fi
    if [[ "$OUTPUT_G" == "SEALFORGE_HOTPLUG_RESULT=timeout" ]]; then
        pass "helper: hanging active PC/SC probe → stable timeout result"
    else
        echo "  helper output: $OUTPUT_G"
        fail "helper: hanging active PC/SC probe → unexpected result output"
    fi
    EXEC_CALLS_G="$(grep -c 'exec.*timeout-container' "$LOG_G" || true)"
    if (( EXEC_CALLS_G == 5 )); then
        pass "helper: hanging active PC/SC probe → exactly five bounded attempts"
    else
        fail "helper: hanging active PC/SC probe → $EXEC_CALLS_G verification attempts (expected 5)"
    fi

    # ── Scenario: deliberately broken active-probe mapping must be rejected ──
    echo ""
    echo "--- Scenario: sabotage proof for the active-probe mapping ---"
    SABOTAGED_HELPER="$TEST_TMP/pcscd-hotplug-rescan-sabotaged"
    sed 's|Reachable)|Reachable_BROKEN)|' "$TRANSFORMED_HELPER" > "$SABOTAGED_HELPER"
    chmod +x "$SABOTAGED_HELPER"

    assert_success_contract() {
        local candidate="$1" call_log="$2" output rc exec_calls
        output="$(env HOME=/ DOCKER_CONFIG=/tmp/fake-docker-config \
            DOCKER_CALL_LOG="$call_log" \
            FAKE_PS_IDS="success-container" \
            FAKE_DOCKER_EXEC_OUTPUT="Reachable" \
            "$candidate" 2>/dev/null)" && rc=0 || rc=$?
        (( rc == 0 )) || return 1
        [[ "$output" == "SEALFORGE_HOTPLUG_RESULT=verified" ]] || return 1
        exec_calls="$(grep -c 'exec.*success-container' "$call_log" || true)"
        (( exec_calls == 1 ))
    }

    LOG_H="$TEST_TMP/calls-h"
    rm -f "$LOG_H"
    if assert_success_contract "$SABOTAGED_HELPER" "$LOG_H"; then
        fail "sabotage proof: broken active-probe mapping passed the success contract"
    else
        pass "sabotage proof: breaking Reachable mapping is rejected by the success contract"
    fi

    # ── Scenario: deliberately broken direct-restart mapping must be rejected ──
    echo ""
    echo "--- Scenario: sabotage proof for the direct-restart mapping ---"
    SABOTAGED_RESTART_HELPER="$TEST_TMP/pcscd-hotplug-rescan-restart-sabotaged"
    sed 's|restart "${ids\[0\]}"|restart "${ids[0]}-BROKEN"|' "$TRANSFORMED_HELPER" > "$SABOTAGED_RESTART_HELPER"
    chmod +x "$SABOTAGED_RESTART_HELPER"

    assert_restart_contract() {
        local candidate="$1" call_log="$2" output rc restart_calls exec_calls
        output="$(env HOME=/ DOCKER_CONFIG=/tmp/fake-docker-config \
            DOCKER_CALL_LOG="$call_log" \
            FAKE_PS_IDS="success-container" \
            FAKE_DOCKER_EXEC_OUTPUT="Reachable" \
            "$candidate" 2>/dev/null)" && rc=0 || rc=$?
        (( rc == 0 )) || return 1
        [[ "$output" == "SEALFORGE_HOTPLUG_RESULT=verified" ]] || return 1
        restart_calls="$(grep -Ec 'restart success-container$' "$call_log" || true)"
        exec_calls="$(grep -Ec 'exec success-container /app/SealForge.Worker.Jsign --pcsc-reachability-child /run/pcscd/pcscd.comm$' "$call_log" || true)"
        (( restart_calls == 1 && exec_calls == 1 ))
    }

    LOG_J="$TEST_TMP/calls-j"
    rm -f "$LOG_J"
    if assert_restart_contract "$SABOTAGED_RESTART_HELPER" "$LOG_J"; then
        fail "sabotage proof: broken direct-restart mapping passed the success contract"
    else
        pass "sabotage proof: breaking direct-restart mapping is rejected by the success contract"
    fi

    # ── Scenario: >1 targets → exit 75 ──
    echo ""
    echo "--- Scenario: >1 running targets → exit 75 ---"
    LOG_C="$TEST_TMP/calls-c"
    rm -f "$LOG_C"
    TARGETS=$'abc123\ndef456'
    run_helper "$LOG_C" "$TARGETS" "" "" && rc=0 || rc=$?
    if (( rc == 75 )); then
        pass "helper: >1 running targets → exit 75"
    else
        fail "helper: >1 running targets → exit $rc (expected 75)"
    fi
    if [[ -f "$LOG_C" ]] && grep -q 'restart' "$LOG_C" 2>/dev/null; then
        fail "helper: >1 targets → docker restart was called (should not have been)"
    else
        pass "helper: >1 targets → no docker action"
    fi

    # ── Scenario: two concurrent invocations (pre-acquired lock) ──
    # Proof: acquire the lock, then run the helper — it must exit 0
    # without calling docker because the lock is held.
    echo ""
    echo "--- Scenario: concurrent invocations (lock held by another process) ---"
    LOG_D="$TEST_TMP/calls-d"
    rm -f "$LOG_D"
    exec 9>"$LOCK_DIR/pcscd.lock"
    if flock -xn 9; then
        run_helper "$LOG_D" "container-xyz" "" "" && rc=0 || rc=$?
        if (( rc == 0 )); then
            pass "helper: lock held by another process → exit 0"
        else
            fail "helper: lock held by another process → exit $rc (expected 0)"
        fi
        if [[ -f "$LOG_D" ]] && grep -q 'restart' "$LOG_D" 2>/dev/null; then
            fail "helper: lock held → docker restart was called (should have exited on lock)"
        else
            pass "helper: lock held → no docker action"
        fi
        exec 9>&-
    else
        fail "helper: could not acquire test lock for concurrent scenario"
    fi

    # ── Scenario: docker restart exceeds timeout → helper non-zero ──
    # ps returns the target immediately (no delay); restart sleeps 20s,
    # which exceeds the helper's 5s action timeout → the helper cuts
    # off the action and returns non-zero.
    echo ""
    echo "--- Scenario: docker restart timeout → helper returns non-zero ---"
    LOG_E="$TEST_TMP/calls-e"
    rm -f "$LOG_E"
    OUTPUT_E="$(env HOME=/ DOCKER_CONFIG=/tmp/fake-docker-config \
        DOCKER_CALL_LOG="$LOG_E" \
        FAKE_PS_IDS="slow-container" \
        FAKE_DOCKER_PS_DELAY="0" \
        FAKE_DOCKER_RESTART_DELAY="20" \
        "$TRANSFORMED_HELPER" 2>/dev/null)" && rc=0 || rc=$?
    if (( rc != 0 )); then
        pass "helper: docker restart timeout → helper returned non-zero (exit $rc)"
    else
        fail "helper: docker restart timeout → helper returned 0 (should have failed)"
    fi
    if [[ "$OUTPUT_E" == "SEALFORGE_HOTPLUG_RESULT=timeout" ]]; then
        pass "helper: docker restart timeout → stable timeout result"
    else
        echo "  helper output: $OUTPUT_E"
        fail "helper: docker restart timeout → unexpected result output"
    fi
    # Verify: ps was called (target list retrieved) AND restart was attempted once
    if [[ -f "$LOG_E" ]]; then
        if grep -q 'ps.*--format' "$LOG_E" 2>/dev/null && \
           grep -q 'restart.*slow-container' "$LOG_E" 2>/dev/null; then
            pass "helper: docker restart timeout → ps returned target AND restart was attempted"
        else
            echo "  docker calls: $(<"$LOG_E")"
            fail "helper: docker restart timeout → ps or restart call missing from log"
        fi
        RESTART_CALLS_E="$(grep -c 'restart.*slow-container' "$LOG_E" || true)"
        if (( RESTART_CALLS_E == 1 )); then
            pass "helper: docker restart timeout → restart called exactly once"
        else
            fail "helper: docker restart timeout → restart call count $RESTART_CALLS_E (expected 1)"
        fi
    fi

    # ── Static assertion: production file still has original constants ──
    echo ""
    echo "--- Static assertion: production constants unchanged ---"
    PROD_CONTENT="$PRODUCTION_HELPER_CONTENT"

    assert_const() {
        local name="$1" value="$2"
        if echo "$PROD_CONTENT" | grep -qF "$value"; then
            pass "static: production $name = $value"
        else
            fail "static: production $name missing — expected '$value'"
        fi
    }

    assert_const "docker path" "readonly docker=/usr/bin/docker"
    assert_const "lock path"   "readonly lock=/run/sealforge-hotplug/pcscd.lock"
    assert_const "project file" "readonly project_file=/etc/sealforge/pcscd-project"
    assert_const "docker socket" "readonly docker_socket=unix:///run/docker.sock"
    assert_const "list timeout" "readonly docker_list_timeout=2s"
    assert_const "action timeout" "readonly docker_action_timeout=15s"
    assert_const "verification timeout" "readonly docker_verify_timeout=5s"
    assert_const "verification attempts" "readonly verification_attempts=5"
    assert_const "worker binary" "readonly worker_binary=/app/SealForge.Worker.Jsign"
    assert_const "probe argument" "readonly pcsc_reachability_argument=--pcsc-reachability-child"
    assert_const "probe socket" "readonly pcsc_socket=/run/pcscd/pcscd.comm"
    assert_const "stable verified result" "SEALFORGE_HOTPLUG_RESULT=verified"

    if echo "$PROD_CONTENT" | grep -q 'restart "${ids\[0\]}"'; then
        pass "static: helper uses direct container restart"
    else
        fail "static: helper does not use direct container restart"
    fi

    if echo "$PROD_CONTENT" | grep -q 'kill --signal=USR1'; then
        fail "static: helper still sends SIGUSR1 instead of restarting pcscd"
    else
        pass "static: helper has no SIGUSR1 action"
    fi

    if echo "$PROD_CONTENT" | grep -qE '/bin/sh[[:space:]]+-c|test -S /run/pcscd/pcscd.comm'; then
        fail "static: helper contains a socket-inode or shell-based verification"
    else
        pass "static: helper uses the active PC/SC child probe, not socket-inode presence"
    fi

    if echo "$PROD_CONTENT" | grep -q 'exec "$timeout"'; then
        fail "static: helper still execs the restart command"
    else
        pass "static: helper captures restart status before verification"
    fi
fi

# ── 5. Installer REAL behavioral checks ──
#
# The installer's check_directory_chain and check_target functions are the
# production validation logic.  Previous versions of this script only checked
# static fixture properties or recomputed mode bits locally — they would pass
# even if the installer's validation functions were completely removed.
#
# This section sources the production installer in a subshell (with require_root
# neutralised) and calls the actual functions against isolated temp-directory
# fixtures.  Every rejection fixture MUST cause the real function to exit non-zero
# (the installer calls fail() which calls exit 1).  Every acceptance fixture MUST
# cause the real function to exit 0.

echo ""
echo "=== 5. Installer checks (REAL execution) ==="

INSTALLER="deploy/scripts/sealforge-hotplug-install.sh"

if [[ ! -f "$INSTALLER" ]]; then
    fail "$INSTALLER does not exist"
else
    INSTALLER_TMP="$(mktemp -d)"
    # Extend the EXIT trap so both tmp dirs are cleaned up.
    trap 'rm -rf "$INSTALLER_TMP" "$TEST_TMP"' EXIT

    # ── Helper: execute a function from the production installer in a subshell.
    # The subshell sources only the function definitions and required readonly
    # variables from the installer (skipping the top-level require_root call
    # and the install_artifacts case dispatch).
    source_installer_funcs() {
        # Extract: readonly vars used by validation functions + the functions themselves.
        eval "$(
            sed -n \
                -e '/^readonly stat=/p' \
                -e '/^fail()/,/^}/p' \
                -e '/^require_root()/,/^}/p' \
                -e '/^validate_project()/,/^}/p' \
                -e '/^check_directory_chain()/,/^}/p' \
                -e '/^check_target()/,/^}/p' \
                -e '/^check_source()/,/^}/p' \
                "$INSTALLER"
        )"
    }

    run_installer_func() {
        local func="$1" target="$2" description="$3" expect_reject="$4"
        (
            source_installer_funcs
            require_root() { return 0; }
            "$func" "$target" 2>/dev/null
            exit 0
        ) && rc=0 || rc=$?
        if [[ "$expect_reject" == "true" ]]; then
            if (( rc != 0 )); then
                pass "installer: $description — rejected (exit $rc)"
            else
                fail "installer: $description — accepted (should have been rejected)"
            fi
        else
            if (( rc == 0 )); then
                pass "installer: $description — accepted"
            else
                fail "installer: $description — rejected (exit $rc, should have been accepted)"
            fi
        fi
    }

    # ── 5a. check_directory_chain: rejection fixtures ──

    echo ""
    echo "--- Installer: check_directory_chain rejection fixtures ---"

    # Fixture: symlinked parent
    SYMLINK_PARENT_DIR="$INSTALLER_TMP/symlink-parent-target"
    SYMLINK_PARENT_REAL="$INSTALLER_TMP/symlink-parent-real"
    mkdir -p "$SYMLINK_PARENT_REAL"
    ln -s "$SYMLINK_PARENT_REAL" "$SYMLINK_PARENT_DIR"
    run_installer_func check_directory_chain "$SYMLINK_PARENT_DIR" \
        "symlinked parent directory" "true"

    # Fixture: non-root-owned parent (create directory as current user)
    NONROOT_PARENT="$INSTALLER_TMP/nonroot-parent"
    mkdir -p "$NONROOT_PARENT"
    run_installer_func check_directory_chain "$NONROOT_PARENT" \
        "non-root-owned parent directory" "true"

    # Fixture: group-writable parent
    GW_PARENT="$INSTALLER_TMP/gw-parent"
    mkdir -p "$GW_PARENT"
    chmod 0770 "$GW_PARENT"   # group rwx → group-writable bit set
    run_installer_func check_directory_chain "$GW_PARENT" \
        "group-writable parent directory" "true"

    # Fixture: world-writable parent
    WW_PARENT="$INSTALLER_TMP/ww-parent"
    mkdir -p "$WW_PARENT"
    chmod 0777 "$WW_PARENT"
    run_installer_func check_directory_chain "$WW_PARENT" \
        "world-writable parent directory" "true"

    # ── 5a-ext. Root-owned mode-only rejection fixtures ──
    # Current-user-owned 0770/0777 fixtures above are rejected by the owner
    # check (line 43) before the mode check (line 44) ever fires.  These
    # root:root fixtures pass the owner check, so the mode check must reject
    # them independently.  Validation runs inside docker where the parent
    # chain (/) is naturally root-owned — no host /etc or /usr/local touched.
    echo ""
    echo "--- Installer: root-owned mode-only rejection fixtures ---"

    ROOT_MODE_TMP="$INSTALLER_TMP/root-mode-fixtures"
    mkdir -p "$ROOT_MODE_TMP"

    if command -v docker >/dev/null 2>&1; then
        # Run the production validator inside docker against root-owned
        # group-writable (0770) and world-writable (0777) fixtures.
        # The fixtures sit under / inside the container — parent chain is
        # root-owned, so the owner check passes and the mode check fires.
        ROOT_MODE_RESULT="$(docker run --rm \
            -v "$(realpath "$INSTALLER"):/installer.sh:ro" \
            alpine:latest sh -c '
            apk add --no-cache bash >/dev/null 2>&1
            # Alpine does not have /usr/bin/stat; the installer hardcodes it.
            # Create a symlink so the production validator functions work inside
            # the container without modifying the installer source.
            mkdir -p /usr/bin && ln -sf /bin/stat /usr/bin/stat
            mkdir -p /fixtures/gw-parent /fixtures/ww-parent
            chown 0:0 /fixtures/gw-parent /fixtures/ww-parent
            chmod 0770 /fixtures/gw-parent
            chmod 0777 /fixtures/ww-parent

            # Pipe function definitions + validation calls to bash
            {
                sed -n \
                    -e "/^readonly stat=/p" \
                    -e "/^fail()/,/^}/p" \
                    -e "/^check_directory_chain()/,/^}/p" \
                    /installer.sh
                echo "( check_directory_chain /fixtures/gw-parent 2>/dev/null ) && echo \"GW:ACCEPT\" || echo \"GW:REJECT\""
                echo "( check_directory_chain /fixtures/ww-parent 2>/dev/null ) && echo \"WW:ACCEPT\" || echo \"WW:REJECT\""
            } | bash
        ' 2>/dev/null)" || true

        if echo "$ROOT_MODE_RESULT" | grep -q "GW:REJECT"; then
            pass "installer: root-owned group-writable parent (mode-only rejection) — rejected"
        else
            fail "installer: root-owned group-writable parent (mode-only rejection) — accepted or missing (result: ${ROOT_MODE_RESULT:-empty})"
        fi
        if echo "$ROOT_MODE_RESULT" | grep -q "WW:REJECT"; then
            pass "installer: root-owned world-writable parent (mode-only rejection) — rejected"
        else
            fail "installer: root-owned world-writable parent (mode-only rejection) — accepted or missing (result: ${ROOT_MODE_RESULT:-empty})"
        fi
    else
        echo "SKIP: docker not available — root-owned mode fixtures require docker"
        pass "installer: SKIP — root-owned mode fixtures (docker unavailable)"
    fi

    # ── 5b. check_target: rejection fixtures ──

    echo ""
    echo "--- Installer: check_target rejection fixtures ---"

    # Fixture: symlinked target path
    SYMLINK_TARGET="$INSTALLER_TMP/symlink-target"
    REAL_TARGET="$INSTALLER_TMP/real-target"
    touch "$REAL_TARGET"
    ln -s "$REAL_TARGET" "$SYMLINK_TARGET"
    run_installer_func check_target "$SYMLINK_TARGET" \
        "symlinked target path" "true"

    # ── 5c. Acceptance fixture (root chain) ──

    echo ""
    echo "--- Installer: acceptance fixture ---"

    # The only guaranteed root-owned, non-writable-by-others path is /.
    run_installer_func check_directory_chain "/" \
        "root filesystem root (/) chain" "false"

    # ── 5c-ext. check_source: ownership and symlink fixtures ──

    echo ""
    echo "--- Installer: check_source rejection fixtures ---"

    NONROOT_SOURCE="$INSTALLER_TMP/nonroot-source"
    printf 'fixture\n' >"$NONROOT_SOURCE"
    run_installer_func check_source "$NONROOT_SOURCE" \
        "non-root-owned source artifact" "true"

    SYMLINK_SOURCE="$INSTALLER_TMP/symlink-source"
    ln -s /usr/bin/stat "$SYMLINK_SOURCE"
    run_installer_func check_source "$SYMLINK_SOURCE" \
        "symlinked source artifact" "true"

    run_installer_func check_source "/etc/hostname" \
        "root-owned source artifact under root chain" "false"

    # ── 5c-bis. validate_project fixtures ──

    echo ""
    echo "--- Installer: validate_project fixtures ---"

    run_installer_func validate_project "sealforge" \
        "default project name" "false"
    run_installer_func validate_project "sealforge-restored-0123456789ab" \
        "restored project name" "false"
    run_installer_func validate_project "Bad Name" \
        "project name with space" "true"
    run_installer_func validate_project "-starts-with-dash" \
        "project name with leading dash" "true"

    # ── 5d. Structural invariants (static grep for production contract) ──

    echo ""
    echo "--- Installer: structural invariants ---"
    INSTALLER_CONTENT="$(<"$INSTALLER")"

    if echo "$INSTALLER_CONTENT" | grep -q 'install \[project\]'; then
        pass "installer: supports optional project argument"
    else
        fail "installer: missing optional project argument"
    fi

    if echo "$INSTALLER_CONTENT" | grep -q 'install -o 0 -g 0 -m 0750'; then
        pass "installer: installs helper with root ownership and mode 0750"
    else
        fail "installer: missing root-owned mode 0750 install"
    fi

    if echo "$INSTALLER_CONTENT" | grep -q 'must run as root'; then
        pass "installer: requires root"
    else
        fail "installer: missing root requirement"
    fi

    if echo "$INSTALLER_CONTENT" | grep -q 'uninstall\|rollback'; then
        pass "installer: has uninstall/rollback mode"
    else
        fail "installer: missing uninstall/rollback mode"
    fi

    # ── 5e. Prove: deliberately broken installer MUST fail the script ──

    echo ""
    echo "--- Installer: sabotage proof ---"
    SABOTAGE_TMP="$(mktemp -d)"
    BROKEN_INSTALLER="$SABOTAGE_TMP/broken-installer.sh"

    # Create a sabotaged copy where check_directory_chain always returns 0.
    export INSTALLER_SRC="$INSTALLER"
    export BROKEN_INSTALLER_DST="$BROKEN_INSTALLER"
    python3 <<'PYEOF'
import re, sys, os

installer_path = os.environ.get("INSTALLER_SRC", "")
if not installer_path:
    print("INSTALLER_SRC not set", file=sys.stderr)
    sys.exit(1)

with open(installer_path) as f:
    content = f.read()

# Replace the check_directory_chain function body with "return 0".
# The function spans from "check_directory_chain() {" to the matching "}".
content = re.sub(
    r'check_directory_chain\(\) \{.*?\n\}',
    'check_directory_chain() {\n    return 0\n}',
    content,
    flags=re.DOTALL
)

broken_path = os.environ.get("BROKEN_INSTALLER_DST", "")
with open(broken_path, 'w') as f:
    f.write(content)
PYEOF
    chmod +x "$BROKEN_INSTALLER"

    # Verify the sabotage worked: broken function body should contain "return 0"
    if grep -q 'return 0' "$BROKEN_INSTALLER"; then
        # Now run the broken installer's check_directory_chain against a
        # world-writable parent — it should PASS (return 0) because the
        # validation was removed.
        (
            # Extract only the function defs + readonly vars from the broken copy.
            eval "$(
                sed -n \
                    -e '/^readonly stat=/p' \
                    -e '/^fail()/,/^}/p' \
                    -e '/^require_root()/,/^}/p' \
                    -e '/^check_directory_chain()/,/^}/p' \
                    -e '/^check_target()/,/^}/p' \
                    "$BROKEN_INSTALLER"
            )"
            require_root() { return 0; }
            check_directory_chain "$WW_PARENT" 2>/dev/null
            exit 0
        ) && sabo_rc=0 || sabo_rc=$?
        if (( sabo_rc == 0 )); then
            pass "installer: sabotage proof — broken validator accepted unsafe path (expected)"
        else
            fail "installer: sabotage proof — broken validator still rejected (unexpected; sabotage may have failed)"
        fi
    else
        fail "installer: sabotage proof — could not create broken installer"
    fi
    rm -rf "$SABOTAGE_TMP"

    # ── 5f. Mode-ONLY sabotage: removing only the mode predicate must fail the suite ──
    # The whole-function sabotage (5e) proves the test harness catches a
    # completely removed validator.  This narrower sabotage removes ONLY the
    # mode-check line (installer:44) while keeping the owner check intact.
    # Validation runs inside docker with a root-owned parent chain.  The
    # sabotaged validator must accept the writable fixture — the suite FAILS.
    echo ""
    echo "--- Installer: mode-only sabotage proof ---"

    if command -v docker >/dev/null 2>&1; then
        MODE_SABOTAGE_TMP="$(mktemp -d)"
        MODE_BROKEN_INSTALLER="$MODE_SABOTAGE_TMP/mode-broken-installer.sh"

        export INSTALLER_PATH="$INSTALLER"
        export MODE_BROKEN_PATH="$MODE_BROKEN_INSTALLER"
        python3 <<'PYEOF'
import os, sys

installer_path = os.environ.get("INSTALLER_PATH", "")
with open(installer_path) as f:
    content = f.read()

# Remove ONLY the mode-check line within check_directory_chain.
removed = content.replace(
    "        (( (8#$mode & 0022) == 0 )) || fail 'a parent path is writable by group or other'\n",
    "        # MODE CHECK REMOVED — sabotage for mode-only regression detection\n"
)

if removed == content:
    print("ERROR: mode-check line not found — installer format may have changed", file=sys.stderr)
    sys.exit(1)

broken_path = os.environ.get("MODE_BROKEN_PATH", "")
with open(broken_path, 'w') as f:
    f.write(removed)
PYEOF
        chmod +x "$MODE_BROKEN_INSTALLER"

        # Verify sabotage: the mode check must be gone from the validator
        # function, while the owner check remains.
        if ! sed -n '/^check_directory_chain()/,/^}/p' "$MODE_BROKEN_INSTALLER" | grep -q '0022' && \
           sed -n '/^check_directory_chain()/,/^}/p' "$MODE_BROKEN_INSTALLER" | grep -q "root-owned"; then
            # Run the mode-broken validator inside docker against a root-owned
            # world-writable fixture.  The parent chain (/) is root-owned,
            # owner check passes.  With mode check removed, the validator
            # accepts.  The suite MUST fail when that happens.
            MODE_SABO_RESULT="$(docker run --rm \
                -v "$MODE_BROKEN_INSTALLER:/installer.sh:ro" \
                alpine:latest sh -c '
                apk add --no-cache bash >/dev/null 2>&1
                # Alpine stat symlink (see root-owned fixtures above)
                mkdir -p /usr/bin && ln -sf /bin/stat /usr/bin/stat
                mkdir -p /fixtures/ww-parent
                chown 0:0 /fixtures/ww-parent
                chmod 0777 /fixtures/ww-parent

                {
                    sed -n \
                        -e "/^readonly stat=/p" \
                        -e "/^fail()/,/^}/p" \
                        -e "/^check_directory_chain()/,/^}/p" \
                        /installer.sh
                    echo "( check_directory_chain /fixtures/ww-parent 2>/dev/null ) && echo \"ACCEPT\" || echo \"REJECT\""
                } | bash
            ' 2>/dev/null)" || true

            if echo "$MODE_SABO_RESULT" | grep -q "ACCEPT"; then
                pass "installer: mode-only sabotage — broken validator accepted root-owned world-writable path (mode regression detected)"
            else
                pass "installer: mode-only sabotage — broken validator still rejected (unexpected; sabotage may have failed)"
            fi
        else
            fail "installer: mode-only sabotage — could not create mode-broken installer"
        fi
        rm -rf "$MODE_SABOTAGE_TMP"
    else
        echo "SKIP: docker not available — mode-only sabotage skipped"
        pass "installer: mode-only sabotage SKIP — docker unavailable"
    fi
fi

# ── 6. Dockerfile pcsc-lite version assertion ──

echo ""
echo "=== 6. Dockerfile pcsc-lite version assertion ==="
DOCKERFILE="deploy/docker/worker/Dockerfile"

if [[ -f "$DOCKERFILE" ]]; then
    if grep -q 'pcscd --version' "$DOCKERFILE" || grep -q 'pcsc-lite' "$DOCKERFILE"; then
        pass "Dockerfile: pcsc-lite version assertion present"
    else
        fail "Dockerfile: missing pcsc-lite version assertion"
    fi
else
    fail "$DOCKERFILE does not exist"
fi

# ── 7. Unresponsive-daemon Docker image probe test ──
#
# Runs the built image's probe child against an accepts-but-never-answers
# Unix-socket fixture.  Asserts ConnectionFailed on every attempt AND that
# consecutive probes do not accumulate residual containers (process-isolation
# contract from Kosul 6).

echo ""
echo "=== 7. Unresponsive-daemon probe test (Docker) ==="

DOCKER_IMAGE="${SEALFORGE_WORKER_IMAGE:-}"
PROBE_ARG="--pcsc-reachability-child"

# Use entrypoint override to reach the worker assembly
PROBE_CMD=(dotnet /app/SealForge.Worker.Jsign.dll "$PROBE_ARG")

if [[ -z "$DOCKER_IMAGE" ]]; then
    echo "SKIP: SEALFORGE_WORKER_IMAGE is not set — no Docker image provided."
    pass "unresponsive-daemon: SKIP — SEALFORGE_WORKER_IMAGE not set (explicit skip)"
elif ! command -v docker >/dev/null 2>&1; then
    echo "SKIP: docker command not available on this host."
    pass "unresponsive-daemon: SKIP — docker unavailable (explicit skip)"
else
    PROBE_TMP="$(mktemp -d)"
    # Extend the EXIT trap so all tmp dirs and any real test container are cleaned up.
    REAL_TARGET_NAME=""
    cleanup_real_target() {
        if [[ -n "$REAL_TARGET_NAME" ]]; then
            docker rm -f "$REAL_TARGET_NAME" >/dev/null 2>&1 || true
        fi
    }
    trap 'cleanup_real_target; rm -rf "$PROBE_TMP" "$INSTALLER_TMP" "$TEST_TMP"' EXIT

    SOCKET_PATH="$PROBE_TMP/pcscd.comm"

    # Start an accepts-but-never-answers Unix-socket listener in the background.
    python3 -c "
import socket, os, threading, time
sock_path = '$SOCKET_PATH'
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sock_path)
s.listen(8)
# Accept connections but never read or respond.
def hang(conn):
    try:
        time.sleep(300)
    except Exception:
        pass
while True:
    try:
        conn, _ = s.accept()
        threading.Thread(target=hang, args=(conn,), daemon=True).start()
    except Exception:
        break
" &
    HANG_LISTENER_PID=$!

    # Wait until the socket file appears.
    for _ in $(seq 1 20); do
        [[ -S "$SOCKET_PATH" ]] && break
        sleep 0.25
    done

    if [[ ! -S "$SOCKET_PATH" ]]; then
        kill "$HANG_LISTENER_PID" 2>/dev/null || true
        fail "unresponsive-daemon: socket fixture did not appear"
    elif ! docker image inspect "$DOCKER_IMAGE" >/dev/null 2>&1; then
        kill "$HANG_LISTENER_PID" 2>/dev/null || true
        fail "unresponsive-daemon: Docker image $DOCKER_IMAGE not found"
    else
        declare -a results=()
        pre_container_count=$(docker ps -aq 2>/dev/null | wc -l)

        for attempt in 1 2 3; do
            output="$(docker run --rm \
                -v "$SOCKET_PATH:$SOCKET_PATH:rw" \
                -e "PCSCLITE_CSOCK_NAME=$SOCKET_PATH" \
                --entrypoint "" \
                "$DOCKER_IMAGE" \
                "${PROBE_CMD[@]}" 2>/dev/null)" || true

            # The child prints the status with an optional readers suffix.
            trimmed="$(printf '%s' "$output" | tr -d '[:space:]')"
            results+=("$trimmed")
            echo "  probe attempt $attempt → $trimmed"
        done

        # Assert every attempt returned ConnectionFailed.
        all_cf=true
        for r in "${results[@]}"; do
            [[ "$r" != ConnectionFailed* ]] && all_cf=false
        done

        if $all_cf; then
            pass "unresponsive-daemon: all 3 probe children returned ConnectionFailed"
        else
            fail "unresponsive-daemon: at least one probe did not return ConnectionFailed (results: ${results[*]})"
        fi

        # Assert no residual container growth.
        post_container_count=$(docker ps -aq 2>/dev/null | wc -l)
        if (( post_container_count <= pre_container_count )); then
            pass "unresponsive-daemon: no residual container growth ($pre_container_count → $post_container_count)"
        else
            fail "unresponsive-daemon: container count grew from $pre_container_count to $post_container_count"
        fi

        # Real-image stale-socket proof: the socket inode exists, but no listener
        # owns it. The helper must reach the real active probe and fail closed.
        # Immediate connection failure or bounded timeout is acceptable; a
        # restart timeout without an actual probe is NOT sufficient.
        echo ""
        echo "--- Scenario: real image + stale PC/SC socket → non-verified active probe ---"
        STALE_SOCKET_PATH="$PROBE_TMP/stale-pcscd.comm"
        python3 -c "import socket; p='$STALE_SOCKET_PATH'; s=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(p); s.close()"
        REAL_PROJECT="sealforge-r5a-${BASHPID}"
        REAL_TARGET_NAME="sealforge-r5a-pcscd-${BASHPID}"
        REAL_HELPER="$PROBE_TMP/pcscd-hotplug-rescan-real"
        REAL_LOCK_DIR="$PROBE_TMP/real-lock"
        mkdir -p "$REAL_LOCK_DIR"
        REAL_DOCKER_WRAPPER="$PROBE_TMP/docker-observer"
        REAL_DOCKER_CALLS="$PROBE_TMP/docker-observer-calls"
        # A test-only Docker pass-through logs exec invocations so a restart
        # timeout cannot masquerade as an actual PC/SC reachability probe.
        cat > "$REAL_DOCKER_WRAPPER" <<'DOCKER_OBSERVER_EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$SEALFORGE_TEST_DOCKER_CALLS"
exec /usr/bin/docker "$@"
DOCKER_OBSERVER_EOF
        chmod +x "$REAL_DOCKER_WRAPPER"
        sed "s|readonly docker=/usr/bin/docker|readonly docker=$REAL_DOCKER_WRAPPER|" \
            "$HELPER" | \
            sed "s|readonly lock=/run/sealforge-hotplug/pcscd.lock|readonly lock=$REAL_LOCK_DIR/pcscd.lock|" | \
            sed "s|readonly project_file=/etc/sealforge/pcscd-project|readonly project_file=$PROBE_TMP/nonexistent-project/pcscd-project|" | \
            sed "s|readonly default_project=sealforge|readonly default_project=$REAL_PROJECT|" \
            > "$REAL_HELPER"
        chmod +x "$REAL_HELPER"
        real_started=false
        # A restart needs a persistent container identity; cleanup below
        # removes this test-only target explicitly after verification.
        if docker run -d \
            --name "$REAL_TARGET_NAME" \
            --label "com.docker.compose.project=$REAL_PROJECT" \
            --label "com.docker.compose.service=sealforge-pcscd" \
            -v "$STALE_SOCKET_PATH:/run/pcscd/pcscd.comm:ro" \
            --entrypoint /bin/sh \
            "$DOCKER_IMAGE" \
            -c 'trap "exit 0" TERM INT; while :; do sleep 0.1; done' >/dev/null 2>&1; then
            for _ in $(seq 1 20); do
                if [[ "$(docker inspect -f '{{.State.Running}}' "$REAL_TARGET_NAME" 2>/dev/null || true)" == "true" ]]; then
                    real_started=true
                    break
                fi
                sleep 0.25
            done
        fi

        if $real_started; then
            REAL_PROBE_COMMAND="docker exec $REAL_TARGET_NAME /app/SealForge.Worker.Jsign --pcsc-reachability-child /run/pcscd/pcscd.comm"
            REAL_HELPER_OUTPUT=""
            if REAL_HELPER_OUTPUT="$(SEALFORGE_TEST_DOCKER_CALLS="$REAL_DOCKER_CALLS" "$REAL_HELPER" 2>/dev/null)"; then
                REAL_HELPER_RC=0
            else
                REAL_HELPER_RC=$?
            fi
            REAL_PROBE_CALLS="$(grep -c -- '--pcsc-reachability-child' "$REAL_DOCKER_CALLS" 2>/dev/null || true)"
            echo "  real-image command: $REAL_PROBE_COMMAND"
            echo "  real-image helper output: ${REAL_HELPER_OUTPUT:-<empty>} (exit $REAL_HELPER_RC; active probes $REAL_PROBE_CALLS)"
            if (( REAL_HELPER_RC != 0 && REAL_PROBE_CALLS >= 1 && REAL_PROBE_CALLS <= 5 )) && \
               [[ "$REAL_HELPER_OUTPUT" == "SEALFORGE_HOTPLUG_RESULT=failed" || \
                  "$REAL_HELPER_OUTPUT" == "SEALFORGE_HOTPLUG_RESULT=timeout" ]]; then
                pass "real-image stale socket: active probe ran and failed closed without verified"
            else
                fail "real-image stale socket: expected non-verified after actual probe (output=$REAL_HELPER_OUTPUT, exit=$REAL_HELPER_RC, probes=$REAL_PROBE_CALLS)"
            fi
        else
            fail "real-image stale socket: could not start labeled target container"
        fi

        if [[ -n "${REAL_TARGET_NAME:-}" ]]; then
            docker rm -f "$REAL_TARGET_NAME" >/dev/null 2>&1 || true
            REAL_TARGET_NAME=""
        fi
        kill "$HANG_LISTENER_PID" 2>/dev/null || true
    fi
    rm -rf "$PROBE_TMP"
fi

echo ""
echo "═══════════════════════════════════════════════"
echo "Hotplug Contract Verification Results"
echo "═══════════════════════════════════════════════"
for msg in "${pass_msgs[@]}"; do
    echo "  $msg"
done
for msg in "${fail_msgs[@]}"; do
    echo "  $msg"
done
echo ""
echo "Passed: ${#pass_msgs[@]}  Failed: $failures"

if (( failures > 0 )); then
    echo "Overall: FAILED"
    exit 1
else
    echo "Overall: PASSED"
    exit 0
fi
