#!/usr/bin/env bash
# Contract checks for sealforge-tui.sh: syntax, ENV/Compose coverage and
# non-destructive dry-run flows. Never contacts Docker Hub or changes the host.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

bash -n tui/sealforge-tui.sh
bash tui/sealforge-tui.sh --self-test
python3 -B tests/ci/test-system-backup.py

# The embedded minisign public key must include the comment header; minisign
# rejects a bare base64 line at runtime.
grep -Fq 'untrusted comment: minisign public key' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI minisign public key is missing its header" >&2; exit 1; }

# Preflight: check_port function must be removed (Docker Compose handles port conflicts).
grep -q '^check_port()' tui/sealforge-tui.sh && { echo "FAIL: check_port() still defined" >&2; exit 1; }
grep -q 'check_port' tui/sealforge-tui.sh && { echo "FAIL: check_port still referenced" >&2; exit 1; }

# Health probes: wait_health() and cmd_status() must use the host TLS helper's
# verified endpoint probe instead of an insecure curl.
! grep -q 'curl -k' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI still uses curl -k for health or TLS checks" >&2; exit 1; }
grep -q 'tls_runtime probe --health' tui/sealforge-tui.sh \
    || { echo "FAIL: wait_health/status do not use the verified host TLS probe" >&2; exit 1; }

# Existing deployments must prove the hotplug install chain is root-owned and
# sealed before any recursive chown can grant the installer's privileges.
grep -q 'assert_hotplug_deploy_trust' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not verify hotplug deployment files before chown" >&2; exit 1; }

# Install and upgrade must end with an explicit success or failure result; the
# CSR must be saved to the pending store and reported by path instead of being
# rendered in a full-screen dialog.
grep -Fq 'tui_text "Installation succeeded"' tui/sealforge-tui.sh \
    || { echo "FAIL: install has no explicit success dialog" >&2; exit 1; }
grep -Fq 'tui_msg "Installation failed"' tui/sealforge-tui.sh \
    || { echo "FAIL: install has no explicit failure dialog" >&2; exit 1; }
grep -Fq 'tui_msg "Upgrade succeeded"' tui/sealforge-tui.sh \
    || { echo "FAIL: upgrade has no explicit success dialog" >&2; exit 1; }
grep -Fq 'tui_msg "Upgrade failed"' tui/sealforge-tui.sh \
    || { echo "FAIL: upgrade has no explicit failure dialog" >&2; exit 1; }
grep -Fq 'ACTIVE_OPERATION="Installation"' tui/sealforge-tui.sh \
    || { echo "FAIL: early install errors have no operation-specific dialog title" >&2; exit 1; }
grep -Fq 'TUI_ACTIVE=true' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not enable dialog errors after startup" >&2; exit 1; }
grep -Fq 'csr_path="$DEPLOY_DIR/tls/pending/request.csr"' tui/sealforge-tui.sh \
    || { echo "FAIL: CSR path is not derived from the pending TLS store" >&2; exit 1; }
! grep -q '^\$csr"$' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI still renders the CSR body in a dialog" >&2; exit 1; }
grep -Fq 'tls_runtime csr >/dev/null' tui/sealforge-tui.sh \
    || { echo "FAIL: CSR generation still captures the CSR body for display" >&2; exit 1; }

# System backup/restore must offer to install age through the existing package
# helper instead of failing before any prompt, and report helper outcomes.
grep -Fq 'ensure_age()' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI has no age dependency helper" >&2; exit 1; }
grep -Fq 'pkg_install age' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not install age through the package manager" >&2; exit 1; }
[[ "$(grep -Fc 'ensure_age || return 1' tui/sealforge-tui.sh)" -ge 3 ]] \
    || { echo "FAIL: first install, backup and restore do not check/install age" >&2; exit 1; }
grep -Fq 'tui_msg "System backup failed"' tui/sealforge-tui.sh \
    || { echo "FAIL: failed backup has no explicit result dialog" >&2; exit 1; }
grep -Fq 'tui_msg "System backup complete"' tui/sealforge-tui.sh \
    || { echo "FAIL: completed backup has no explicit result dialog" >&2; exit 1; }
grep -Fq 'tui_msg "System restore failed"' tui/sealforge-tui.sh \
    || { echo "FAIL: failed restore has no explicit result dialog" >&2; exit 1; }
grep -Fq 'tui_msg "System restore complete"' tui/sealforge-tui.sh \
    || { echo "FAIL: completed restore has no explicit result dialog" >&2; exit 1; }
grep -Fq 'tui_msg "Backup verified"' tui/sealforge-tui.sh \
    || { echo "FAIL: successful verification has no explicit result dialog" >&2; exit 1; }
grep -Fq 'tui_msg "Backup verification failed"' tui/sealforge-tui.sh \
    || { echo "FAIL: failed verification has no explicit result dialog" >&2; exit 1; }
grep -Fq 'passphrase_mode=$(tui_menu "Backup passphrase"' tui/sealforge-tui.sh \
    || { echo "FAIL: backup does not offer an auto-generated passphrase" >&2; exit 1; }
grep -Fq -- '--passphrase-fd 3' tui/sealforge-tui.sh \
    || { echo "FAIL: auto-generated passphrase is not passed to the helper" >&2; exit 1; }
grep -Fq 'Auto-generated passphrase:' tui/sealforge-tui.sh \
    || { echo "FAIL: generated passphrase is not shown with the backup path" >&2; exit 1; }
grep -Fq 'tui_password "Backup passphrase"' tui/sealforge-tui.sh \
    || { echo "FAIL: manual backup passphrase is not entered in the TUI" >&2; exit 1; }
grep -Fq 'The passphrases do not match' tui/sealforge-tui.sh \
    || { echo "FAIL: manual backup passphrase is not confirmed" >&2; exit 1; }
grep -Fq 'Dumping the PostgreSQL database' tui/sealforge-backup.py \
    || { echo "FAIL: backup has no visible dump progress" >&2; exit 1; }
grep -Fq 'restoring the database' tui/sealforge-backup.py \
    || { echo "FAIL: restore has no visible database progress" >&2; exit 1; }
grep -Fq 'backups/sealforge-$(date -u +%Y%m%dT%H%M%SZ).tar.age' tui/sealforge-tui.sh \
    || { echo "FAIL: backup default path is not under <deployment>/backups" >&2; exit 1; }
grep -Fq 'backups kept in' tui/sealforge-tui.sh \
    || { echo "FAIL: uninstall does not preserve the backups directory" >&2; exit 1; }
grep -Fq 'HOST_PCSCD_STOPPED' tui/sealforge-backup.py \
    || { echo "FAIL: backup helper does not accept the current TUI state keys" >&2; exit 1; }

# The Docker Hub preflight must not require the optional buildx plugin.
! grep -q 'docker buildx' deploy/scripts/verify-production-images.sh \
    || { echo "FAIL: production preflight still requires docker buildx" >&2; exit 1; }

# TLS is mandatory and certificate input is optional; the removed install mode
# must not come back through Compose or the installer.
if grep -q 'SEALFORGE_TLS_MODE' docker-compose.yml docker-compose.prod.yml \
    tui/sealforge-tui.sh .env.example; then
    echo "FAIL: the removed TLS mode setting is still present" >&2
    exit 1
fi
if grep -q 'SEALFORGE_TLS_CERT_FILE\|SEALFORGE_TLS_KEY_FILE' \
    docker-compose.yml tui/sealforge-tui.sh .env.example; then
    echo "FAIL: removed first-start import variables are still present" >&2
    exit 1
fi
grep -q 'cmd_tls_menu' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI has no TLS certificate menu" >&2; exit 1; }
grep -q 'install-response' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI has no signed-certificate install step" >&2; exit 1; }
[[ -f deploy/scripts/sealforge-tls.py ]] \
    || { echo "FAIL: missing host TLS helper deploy/scripts/sealforge-tls.py" >&2; exit 1; }
grep -q 'deploy/scripts/sealforge-tls.py' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not use the host TLS helper" >&2; exit 1; }
! grep -q 'deploy/nginx/sealforge-tls.sh' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI still references the removed container TLS helper" >&2; exit 1; }
! grep -q '/run/tls-input' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI still mounts PEM files into a container" >&2; exit 1; }
grep -q 'TLS_IMPORT_CA' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI has no optional CA input for supplied certificates" >&2; exit 1; }
grep -q 'tls_init_if_needed' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not initialize the TLS store before install" >&2; exit 1; }
grep -q 'tls_prepare_check' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not check the saved TLS store before saving settings" >&2; exit 1; }
grep -q 'tls_prepare_effective' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not prepare the TLS config before up" >&2; exit 1; }
grep -q 'compose pull nginx' tui/sealforge-tui.sh \
    || { echo "FAIL: local installs do not prepare the stock nginx image" >&2; exit 1; }
grep -q -- "--exclude='./tls'" tui/sealforge-tui.sh \
    || { echo "FAIL: copy/sync does not exclude the host TLS store" >&2; exit 1; }
! grep -q 'restart "Restart nginx + web without changing the certificate"' tui/sealforge-tui.sh \
    || { echo "FAIL: TLS menu still offers a Web/nginx restart" >&2; exit 1; }

# Object-model menu skeleton: top level lists managed objects, every submenu
# offers back, and the pre-install restore tag is restore.
grep -Fq 'deployment "Deployment — upgrade or sync, resume, uninstall"' tui/sealforge-tui.sh \
    || { echo "FAIL: main menu has no Deployment object" >&2; exit 1; }
grep -Fq 'settings "Environment settings — edit .env inputs and redeploy"' tui/sealforge-tui.sh \
    || { echo "FAIL: main menu has no Environment settings object" >&2; exit 1; }
grep -Fq 'tls "TLS certificate — status, import, CSR, rollback"' tui/sealforge-tui.sh \
    || { echo "FAIL: main menu has no TLS certificate object" >&2; exit 1; }
grep -Fq 'services "Services — health, logs, start / stop / restart"' tui/sealforge-tui.sh \
    || { echo "FAIL: main menu has no Services object" >&2; exit 1; }
grep -Fq 'usb "USB token / hotplug — overlay, host chain, diagnostics"' tui/sealforge-tui.sh \
    || { echo "FAIL: main menu has no USB token object" >&2; exit 1; }
grep -Fq 'backups "Backups — create, verify, restore"' tui/sealforge-tui.sh \
    || { echo "FAIL: main menu has no Backups object" >&2; exit 1; }
grep -Fq 'restore "Install from system backup"' tui/sealforge-tui.sh \
    || { echo "FAIL: pre-install restore tag is not restore" >&2; exit 1; }
grep -Fq 'choices+=("WORKER_MEMORY"' tui/sealforge-tui.sh \
    || { echo "FAIL: settings pseudo-tag WORKER_MEMORY is missing" >&2; exit 1; }
grep -Fq 'choices+=("USB"' tui/sealforge-tui.sh \
    || { echo "FAIL: settings pseudo-tag USB is missing" >&2; exit 1; }
grep -Fq 'choices+=("PROJECT_NAME"' tui/sealforge-tui.sh \
    || { echo "FAIL: settings pseudo-tag PROJECT_NAME is missing" >&2; exit 1; }
if grep -Eq '^[[:space:]]*(system_backup|restore_install) "' tui/sealforge-tui.sh; then
    echo "FAIL: old main-menu tags are still present" >&2
    exit 1
fi

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

# Minimal signed-metadata stubs for the early Docker Hub install flow.
# The upgrade section later replaces the curl stub with a fuller one.
mkdir -p "$workdir/stub"
cat >"$workdir/stub/minisign" <<'MINISIGNSTUB'
#!/usr/bin/env bash
set -Eeuo pipefail
exit 0
MINISIGNSTUB
cat >"$workdir/stub/curl" <<'CURLSTUB'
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
    */release-metadata.json)
        cat >"$out" <<JSON
{"schema":1,"tag":"v1.2.3","commit":"0123456789abcdef0123456789abcdef01234567","platforms":["linux/amd64","linux/arm64"],"web":{"repository":"docker.io/sealforge/web","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"worker":{"repository":"docker.io/sealforge/worker-jsign","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}
JSON
        ;;
    */release-metadata.json.minisig)
        printf 'fixture signature\n' >"$out"
        ;;
    *) exit 22 ;;
esac
CURLSTUB
chmod +x "$workdir/stub/curl" "$workdir/stub/minisign"

run_flow() {
    local name="$1"; shift
    local log="$workdir/$name.log"
    if ! "$@" >"$log" 2>&1; then
        echo "TUI flow failed: $name" >&2
        cat "$log" >&2
        return 1
    fi
}

# The TLS menu is usable when the stack is not running and reports from the
# host store without needing an nginx image.
mkdir -p "$workdir/tls-status"
printf 'PROJECT_NAME=sealforge-tls-contract\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\n' \
    >"$workdir/tls-status/.sealforge-tui-state"
printf 'tls\nstatus\nquit\n' \
    | run_flow tls-status bash tui/sealforge-tui.sh --dry-run --dir "$workdir/tls-status"
grep -Fq 'State: not initialized' "$workdir/tls-status.log" \
    || { echo "FAIL: TLS status did not use the host store helper" >&2; exit 1; }

# Dry-run rollback: confirms the guard blocks any tls data creation.
mkdir -p "$workdir/tls-rollback-dryrun"
printf 'PROJECT_NAME=sealforge-tls-rb\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\n' \
    >"$workdir/tls-rollback-dryrun/.sealforge-tui-state"
(
    export PATH="$workdir/stub:$PATH"
    printf 'tls\nrollback\ny\nquit\n' \
        | run_flow tls-rollback-dryrun bash tui/sealforge-tui.sh --dry-run --dir "$workdir/tls-rollback-dryrun"
)
grep -Fq '[DRY-RUN]' "$workdir/tls-rollback-dryrun.log" \
    || { echo "FAIL: dry-run rollback did not emit [DRY-RUN]" >&2; exit 1; }
grep -Fq 'tls_runtime rollback' "$workdir/tls-rollback-dryrun.log" \
    || { echo "FAIL: dry-run rollback did not reference tls_runtime rollback" >&2; exit 1; }
[[ ! -d "$workdir/tls-rollback-dryrun/tls" ]] \
    || { echo "FAIL: dry-run rollback created tls data" >&2; exit 1; }

# Local build flow: HTTPS is always on; no certificate is supplied, so the
# first start generates exactly one self-signed certificate.
printf 'install\n\n\ngenerate\nn\n\ny\nn\nn\ny\nquit\n' \
    | run_flow local-flow bash tui/sealforge-tui.sh --source local --dry-run --dir "$workdir/local-flow"
[[ ! -e "$workdir/local-flow" ]] \
    || { echo "dry run created files: $workdir/local-flow" >&2; exit 1; }

grep -Fq 'setup-admin' "$workdir/local-flow.log"
grep -Fq 'MFA IS NOT ENROLLED YET' src/SealForge.Web/Auth/FirstAdminCommand.cs \
    || { echo "First-admin command lost its MFA bootstrap warning" >&2; exit 1; }
grep -Fq 'MFA is not enrolled yet' tui/sealforge-tui.sh \
    || { echo "TUI lost its MFA bootstrap warning" >&2; exit 1; }
! grep -q 'INITIAL SETUP CODE\|setupcode' tui/sealforge-tui.sh \
    || { echo "TUI still exposes the removed setup-code flow" >&2; exit 1; }

# Supplied certificate flow: a valid pair is validated before any deployment
# action and staged for the first start. A rejected pair aborts the install
# instead of being treated as "skip".
fixtures="$workdir/tls-fixtures"
mkdir -p "$fixtures"
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=tls.test" \
    -addext "subjectAltName=DNS:tls.test" -keyout "$fixtures/key.pem" \
    -out "$fixtures/cert.pem" >/dev/null 2>&1
chmod 644 "$fixtures/cert.pem"
chmod 600 "$fixtures/key.pem"
printf 'install\ntls.test\n\nprovide\n%s\n%s\n\n\ny\nn\nn\ny\nquit\n' \
    "$fixtures/cert.pem" "$fixtures/key.pem" \
    | run_flow tls-provide bash tui/sealforge-tui.sh --source local --dry-run --dir "$workdir/tls-provide"
grep -Fq 'TLS certificate validated; it is imported before the first start' "$workdir/tls-provide.log" \
    || { echo "FAIL: a supplied certificate was not validated" >&2; exit 1; }
grep -Fq 'TLS candidate valid.' "$workdir/tls-provide.log" \
    || { echo "FAIL: the host helper did not validate the candidate" >&2; exit 1; }
grep -Fq 'Would initialize the managed TLS store' "$workdir/tls-provide.log" \
    || { echo "FAIL: a supplied certificate was not staged for the managed store" >&2; exit 1; }
[[ ! -e "$workdir/tls-provide" ]] \
    || { echo "dry run created files: $workdir/tls-provide" >&2; exit 1; }

openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=other.test" \
    -addext "subjectAltName=DNS:other.test" -keyout "$fixtures/other-key.pem" \
    -out "$fixtures/other-cert.pem" >/dev/null 2>&1
chmod 644 "$fixtures/other-cert.pem"
chmod 600 "$fixtures/other-key.pem"
printf 'install\ntls.test\n\nprovide\n%s\n%s\n\nquit\n' \
    "$fixtures/other-cert.pem" "$fixtures/other-key.pem" \
    | run_flow tls-reject bash tui/sealforge-tui.sh --source local --dry-run --dir "$workdir/tls-reject"
grep -Fq 'TLS certificate rejected' "$workdir/tls-reject.log" \
    || { echo "FAIL: a certificate with the wrong SAN was not rejected" >&2; exit 1; }
grep -Fq 'does not match the public host' "$workdir/tls-reject.log" \
    || { echo "FAIL: the host helper did not report the SAN mismatch" >&2; exit 1; }
[[ ! -e "$workdir/tls-reject" ]] \
    || { echo "rejected TLS input still wrote deployment files" >&2; exit 1; }

# Docker Hub flow: the TUI verifies signed release metadata and applies the
# tag and digests automatically; the preflight decides whether the published
# manifest covers the host platform.
(
    export SEALFORGE_RELEASE_TAG=v1.2.3
    export PATH="$workdir/stub:$PATH"
    printf 'install\n\n\ngenerate\nn\n\ny\nn\nn\ny\nquit\n' \
        | run_flow hub-flow bash tui/sealforge-tui.sh --dry-run --dir "$workdir/hub-flow"
)
if ! grep -Fq 'Signed release metadata verified: v1.2.3' "$workdir/hub-flow.log"; then
    echo "FAIL: Docker Hub install did not use signed release metadata" >&2
    cat "$workdir/hub-flow.log" >&2
    exit 1
fi
[[ ! -e "$workdir/hub-flow" ]] \
    || { echo "dry run created files: $workdir/hub-flow" >&2; exit 1; }

# Installation recovery and replacement use the same restore helper.
printf 'restore\n/fixture/system.tar.age\nquit\n' \
    | run_flow restore-install bash tui/sealforge-tui.sh --dry-run --dir "$workdir/restore-install"
grep -Fq "restore to $workdir/restore-install" "$workdir/restore-install.log"
[[ ! -e "$workdir/restore-install" ]]

mkdir -p "$workdir/backup-source"
printf 'PROJECT_NAME=sealforge-backup-fixture\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\n' \
    >"$workdir/backup-source/.sealforge-tui-state"
printf 'backups\ncreate\n/fixture/new.tar.age\nauto\ny\ny\nbackups\nverify\n/fixture/new.tar.age\nbackups\nrestore\n/fixture/new.tar.age\n%s\nquit\n' \
    "$workdir/backup-target" \
    | run_flow backup-existing bash tui/sealforge-tui.sh --dry-run --dir "$workdir/backup-source"
grep -Fq 'sealforge-backup.py create /fixture/new.tar.age --directory' "$workdir/backup-existing.log"
grep -Fq 'sealforge-backup.py verify /fixture/new.tar.age' "$workdir/backup-existing.log"
grep -Fq 'Auto-generated passphrase:' "$workdir/backup-existing.log"
grep -Fq "restore to $workdir/backup-target" "$workdir/backup-existing.log"
[[ ! -e "$workdir/backup-target" ]]

# Uninstall dry run must not touch a pre-existing deployment directory.
deploy="$workdir/uninstall-flow"
mkdir -p "$deploy"
printf 'PROJECT_NAME=sealforge-tui-contract-test\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\n' \
    >"$deploy/.sealforge-tui-state"
printf 'deployment\nuninstall\ny\nall\nDESTROY\ny\nDELETE\nquit\n' \
    | run_flow uninstall-flow bash tui/sealforge-tui.sh --dry-run --dir "$deploy"
[[ -f "$deploy/.sealforge-tui-state" ]] \
    || { echo "dry-run uninstall removed the deployment directory" >&2; exit 1; }

# --- Install state machine and recovery gating (dry-run) ------------------
incomplete="$workdir/incomplete-deployed"
mkdir -p "$incomplete"
printf 'PROJECT_NAME=sealforge-incomplete\nSOURCE=hub\nUSB=false\nHOTPLUG_INSTALLED=false\nINSTALL_STAGE=deployed\n' \
    >"$incomplete/.sealforge-tui-state"
printf 'deployment\nback\nquit\n' \
    | run_flow incomplete-menu bash tui/sealforge-tui.sh --dry-run --dir "$incomplete"
grep -Fq 'Resume installation — create the first administrator' "$workdir/incomplete-menu.log" \
    || { echo "FAIL: incomplete install has no admin resume action" >&2; exit 1; }
if grep -Fq 'Upgrade from Docker Hub' "$workdir/incomplete-menu.log"; then
    echo "FAIL: incomplete install still offers upgrade" >&2; exit 1
fi
printf 'backups\nback\nquit\n' \
    | run_flow incomplete-backups bash tui/sealforge-tui.sh --dry-run --dir "$incomplete"
if grep -Fq 'Create encrypted backup' "$workdir/incomplete-backups.log"; then
    echo "FAIL: incomplete install still offers backup create" >&2; exit 1
fi
printf 'deployment\nresume\nquit\n' \
    | run_flow resume-admin bash tui/sealforge-tui.sh --dry-run --dir "$incomplete"
grep -Fq 'setup-admin' "$workdir/resume-admin.log" \
    || { echo "FAIL: resume installation did not run setup-admin" >&2; exit 1; }
grep -Fq 'Installation succeeded' "$workdir/resume-admin.log" \
    || { echo "FAIL: resume installation did not complete the summary" >&2; exit 1; }

incomplete_config="$workdir/incomplete-config"
mkdir -p "$incomplete_config"
: >"$incomplete_config/.env"
printf 'PROJECT_NAME=sealforge-incomplete-config\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\nINSTALL_STAGE=config\n' \
    >"$incomplete_config/.sealforge-tui-state"
printf 'deployment\nresume\nquit\n' \
    | run_flow resume-config bash tui/sealforge-tui.sh --dry-run --dir "$incomplete_config"
grep -Fq 'Validating the merged Compose model' "$workdir/resume-config.log" \
    || { echo "FAIL: config-stage resume did not redeploy the stack" >&2; exit 1; }
grep -Fq 'setup-admin' "$workdir/resume-config.log" \
    || { echo "FAIL: config-stage resume did not continue to setup-admin" >&2; exit 1; }

settings_pending="$workdir/settings-pending"
mkdir -p "$settings_pending"
printf 'PROJECT_NAME=sealforge-settings-pending\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\nSETTINGS_PENDING=true\n' \
    >"$settings_pending/.sealforge-tui-state"
: >"$settings_pending/.env"
: >"$settings_pending/.env.previous"
: >"$settings_pending/.sealforge-tui-state.previous"
printf 'settings\nback\nquit\n' \
    | run_flow settings-pending bash tui/sealforge-tui.sh --dry-run --dir "$settings_pending"
grep -Fq 'Resume settings apply' "$workdir/settings-pending.log" \
    || { echo "FAIL: pending settings apply has no resume action" >&2; exit 1; }
grep -Fq 'Roll back settings' "$workdir/settings-pending.log" \
    || { echo "FAIL: pending settings apply has no rollback action" >&2; exit 1; }
if grep -Fq 'Review and apply' "$workdir/settings-pending.log"; then
    echo "FAIL: pending settings apply still allows editing" >&2; exit 1
fi
printf 'settings\nrollback\nquit\n' \
    | run_flow settings-rollback bash tui/sealforge-tui.sh --dry-run --dir "$settings_pending"
grep -Fq 'Would restore the previous .env and state snapshot' "$workdir/settings-rollback.log" \
    || { echo "FAIL: settings rollback did not use the snapshot" >&2; exit 1; }
[[ -f "$settings_pending/.env.previous" && -f "$settings_pending/.sealforge-tui-state.previous" ]] \
    || { echo "FAIL: dry-run settings rollback removed the snapshots" >&2; exit 1; }

upgrade_pending="$workdir/upgrade-pending"
mkdir -p "$upgrade_pending"
printf 'PROJECT_NAME=sealforge-upgrade-pending\nSOURCE=hub\nUSB=false\nHOTPLUG_INSTALLED=false\nUPGRADE_PENDING=true\n' \
    >"$upgrade_pending/.sealforge-tui-state"
printf 'deployment\nback\nquit\n' \
    | run_flow upgrade-pending bash tui/sealforge-tui.sh --dry-run --dir "$upgrade_pending"
grep -Fq 'Resume upgrade' "$workdir/upgrade-pending.log" \
    || { echo "FAIL: pending upgrade has no resume action" >&2; exit 1; }
grep -Fq 'Roll back upgrade' "$workdir/upgrade-pending.log" \
    || { echo "FAIL: pending upgrade has no rollback action" >&2; exit 1; }
if grep -Fq 'Upgrade from Docker Hub' "$workdir/upgrade-pending.log"; then
    echo "FAIL: pending upgrade still offers a new upgrade" >&2; exit 1
fi
printf 'deployment\nupgrade\nquit\n' \
    | run_flow upgrade-pending-guard bash tui/sealforge-tui.sh --dry-run --dir "$upgrade_pending"
grep -Fq 'Upgrade pending' "$workdir/upgrade-pending-guard.log" \
    || { echo "FAIL: upgrade did not check the pending marker first" >&2; exit 1; }

sync_pending="$workdir/sync-pending"
mkdir -p "$sync_pending"
printf 'PROJECT_NAME=sealforge-sync-pending\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\nSYNC_PENDING=true\n' \
    >"$sync_pending/.sealforge-tui-state"
printf 'deployment\nback\nquit\n' \
    | run_flow sync-pending bash tui/sealforge-tui.sh --dry-run --dir "$sync_pending"
grep -Fq 'Resume deployment — rebuild and redeploy' "$workdir/sync-pending.log" \
    || { echo "FAIL: pending sync has no resume action" >&2; exit 1; }
printf 'deployment\nresume\nquit\n' \
    | run_flow sync-resume bash tui/sealforge-tui.sh --dry-run --dir "$sync_pending"
grep -Fq 'Deployment resumed' "$workdir/sync-resume.log" \
    || { echo "FAIL: pending sync resume did not redeploy" >&2; exit 1; }

backup_pending="$workdir/backup-pending"
mkdir -p "$backup_pending"
printf 'PROJECT_NAME=sealforge-backup-pending\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\nBACKUP_PENDING=true\nBACKUP_TARGET=%s/backup.tar.age\n' \
    "$workdir" >"$backup_pending/.sealforge-tui-state"
printf 'backups\nback\nquit\n' \
    | run_flow backup-pending bash tui/sealforge-tui.sh --dry-run --dir "$backup_pending"
grep -Fq 'Clean up the interrupted backup' "$workdir/backup-pending.log" \
    || { echo "FAIL: pending backup has no cleanup action" >&2; exit 1; }
if grep -Fq 'Create encrypted backup' "$workdir/backup-pending.log"; then
    echo "FAIL: pending backup still offers create" >&2; exit 1
fi
printf 'backups\nrecover\nquit\n' \
    | run_flow backup-cleanup bash tui/sealforge-tui.sh --dry-run --dir "$backup_pending"
grep -Fq 'Restart the stopped services and remove temporary files' "$workdir/backup-cleanup.log" \
    || { echo "FAIL: pending backup recovery did not offer cleanup" >&2; exit 1; }
printf 'backups\nrecover\ny\nquit\n' \
    | run_flow backup-cleanup-confirm bash tui/sealforge-tui.sh --dry-run --dir "$backup_pending"
grep -Fq 'Services were restarted and temporary backup files were removed' "$workdir/backup-cleanup-confirm.log" \
    || { echo "FAIL: pending backup cleanup did not report success" >&2; exit 1; }

restore_pending="$workdir/restore-pending"
mkdir -p "$restore_pending"
printf 'PROJECT_NAME=sealforge-restore-pending\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\nRESTORE_PENDING=true\nRESTORE_TARGET=%s/restored\nRESTORE_PROJECT=sealforge-restored-0123456789ab\n' \
    "$workdir" >"$restore_pending/.sealforge-tui-state"
printf 'backups\nback\nquit\n' \
    | run_flow restore-pending bash tui/sealforge-tui.sh --dry-run --dir "$restore_pending"
grep -Fq 'Recover interrupted restore' "$workdir/restore-pending.log" \
    || { echo "FAIL: pending restore has no recovery action" >&2; exit 1; }

restore_parent="$workdir/restore-pre"
mkdir -p "$restore_parent"
printf 'TARGET=%s/deploy\nPROJECT=sealforge-restored-ba9876543210\nPREVIOUS=\n' \
    "$restore_parent" >"$restore_parent/.sealforge-restore-pending"
printf 'recover\ncleanup\ny\nquit\n' \
    | run_flow restore-pre-recovery bash tui/sealforge-tui.sh --dry-run --dir "$restore_parent/deploy"
grep -Fq 'Recover interrupted restore' "$workdir/restore-pre-recovery.log" \
    || { echo "FAIL: pre-install restore marker did not add a recovery entry" >&2; exit 1; }
grep -Fq 'Would clean up restore leftovers' "$workdir/restore-pre-recovery.log" \
    || { echo "FAIL: restore recovery cleanup did not plan the cleanup" >&2; exit 1; }
[[ -f "$restore_parent/.sealforge-restore-pending" ]] \
    || { echo "FAIL: dry-run restore recovery removed the marker" >&2; exit 1; }

uninstall_pending="$workdir/uninstall-pending"
mkdir -p "$uninstall_pending"
printf 'PROJECT_NAME=sealforge-uninstall-pending\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\nUNINSTALL_PENDING=db\n' \
    >"$uninstall_pending/.sealforge-tui-state"
printf 'deployment\nback\nquit\n' \
    | run_flow uninstall-pending bash tui/sealforge-tui.sh --dry-run --dir "$uninstall_pending"
grep -Fq 'Resume uninstall (data mode: db)' "$workdir/uninstall-pending.log" \
    || { echo "FAIL: pending uninstall has no resume action" >&2; exit 1; }
printf 'deployment\nresume\ny\nn\nquit\n' \
    | run_flow uninstall-resume bash tui/sealforge-tui.sh --dry-run --dir "$uninstall_pending"
grep -Fq 'Uninstall complete. Data mode: db' "$workdir/uninstall-resume.log" \
    || { echo "FAIL: pending uninstall did not resume with the same mode" >&2; exit 1; }

locked_services="$workdir/locked-services"
mkdir -p "$locked_services"
printf 'PROJECT_NAME=sealforge-locked\nSOURCE=local\nUSB=false\nHOTPLUG_INSTALLED=false\nBACKUP_PENDING=true\nBACKUP_TARGET=%s/locked.tar.age\n' \
    "$workdir" >"$locked_services/.sealforge-tui-state"
printf 'services\nback\nquit\n' \
    | run_flow locked-services bash tui/sealforge-tui.sh --dry-run --dir "$locked_services"
if grep -Fq 'Start all services' "$workdir/locked-services.log"; then
    echo "FAIL: pending recovery still allows service changes" >&2; exit 1
fi

# --- Upgrade flow tests ---------------------------------------------------
# The pinned-tag upgrade queries GitHub Releases for the latest tag.
# We stub curl via a wrapper on PATH so the test never contacts the network.

# Create a fake curl that returns a JSON release.
mkdir -p "$workdir/stub"
cat >"$workdir/stub/curl" <<'CURLSTUB'
#!/usr/bin/env bash
# Stub curl for GitHub Releases API and signed release metadata.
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
emit() {
    if [[ -n "$out" ]]; then
        cat >"$out"
    else
        cat
    fi
}
case "$url" in
    *releases?per_page=100)
        if [[ -n "${GITHUB_RELEASE_TAG:-}" ]]; then
            emit <<JSON
[
  {"tag_name":"v1.0.0-draft","draft":true,"prerelease":false,"published_at":"2026-01-02T00:00:00Z"},
  {"tag_name":"v1.0.0-rc.1","draft":false,"prerelease":true,"published_at":"2026-01-01T00:00:00Z"},
  {"tag_name":"${GITHUB_RELEASE_TAG}","draft":false,"prerelease":false,"published_at":"2025-12-31T00:00:00Z"}
]
JSON
        else
            printf ''
        fi
        ;;
    */release-metadata.json)
        tag="${GITHUB_RELEASE_TAG:-v1.2.3}"
        emit <<JSON
{"schema":1,"tag":"${tag}","commit":"0123456789abcdef0123456789abcdef01234567","platforms":["linux/amd64","linux/arm64"],"web":{"repository":"docker.io/sealforge/web","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"worker":{"repository":"docker.io/sealforge/worker-jsign","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}
JSON
        ;;
    */release-metadata.json.minisig)
        printf 'fixture signature\n' | emit
        ;;
    *)
        echo "Unexpected download URL: $url" >&2
        exit 22
        ;;
esac
CURLSTUB
chmod +x "$workdir/stub/curl"
cat >"$workdir/stub/minisign" <<'MINISIGNSTUB'
#!/usr/bin/env bash
set -Eeuo pipefail
exit 0
MINISIGNSTUB
chmod +x "$workdir/stub/minisign"

# Helper: create a stubbed deployment directory for upgrade tests.
make_upgrade_deploy() {
    local dir="$1" current_version="$2"
    mkdir -p "$dir"
    local d1="$(printf 'd%.0s' {1..64})"
    local d2="$(printf 'e%.0s' {1..64})"
    cat >"$dir/.env" <<ENVEOF
POSTGRES_USER=postgres
POSTGRES_PASSWORD=aaaaaaaaaaaaaaaaaaaaaaaa
WORKER_DB_PASSWORD=bbbbbbbbbbbbbbbbbbbbbbbb
APP_UID=1654
WORKER_MEM_LIMIT=256m
PKCS11_DIR=./pkcs11
TRUST_DIR=./trust
SEALFORGE_PUBLIC_URL=https://localhost
SEALFORGE_MAX_UPLOAD_SIZE=1024
SEALFORGE_IMAGE_VERSION=${current_version}
SEALFORGE_WEB_IMAGE_DIGEST=${d1}
SEALFORGE_WORKER_IMAGE_DIGEST=${d2}
SEALFORGE_HTTPS_PORT=443
ENVEOF
    chmod 600 "$dir/.env"
    cat >"$dir/.sealforge-tui-state" <<STATEEOF
PROJECT_NAME=sealforge
SOURCE=hub
USB=false
HOTPLUG_INSTALLED=false
STATEEOF
    chmod 600 "$dir/.sealforge-tui-state"
    cat >"$dir/docker-compose.yml" <<'COMPOSEEOF'
version: "3.8"
COMPOSEEOF
}

# Upgrade test 1: cancel at confirmation (no major version bump).
# Current version v1.2.3, GitHub returns v1.2.4 — minor bump, no major warning.
# Inputs: upgrade → digest ×2 (valid hex) → cancel(n) → quit
upgrade_deploy1="$workdir/upgrade-cancel-confirm"
make_upgrade_deploy "$upgrade_deploy1" "v1.2.3"
(
    export GITHUB_RELEASE_TAG=v1.2.4
    export PATH="$workdir/stub:$PATH"
    export TUI=text
    printf 'deployment\nupgrade\nn\nquit\n' \
        | run_flow upgrade-cancel-confirm bash tui/sealforge-tui.sh --dry-run --dir "$upgrade_deploy1"
)
# .env must be unchanged after cancel.
grep -q "^SEALFORGE_IMAGE_VERSION=v1.2.3$" "$upgrade_deploy1/.env" \
    || { echo "FAIL: .env was modified after cancel" >&2; exit 1; }

# Upgrade test 2: cancel at major-version warning.
# Current version v1.2.3, GitHub returns v2.0.0 — major bump triggers warning.
upgrade_deploy2="$workdir/upgrade-cancel-major"
make_upgrade_deploy "$upgrade_deploy2" "v1.2.3"
(
    export GITHUB_RELEASE_TAG=v2.0.0
    export PATH="$workdir/stub:$PATH"
    export TUI=text
    printf 'deployment\nupgrade\nn\nquit\n' \
        | run_flow upgrade-cancel-major bash tui/sealforge-tui.sh --dry-run --dir "$upgrade_deploy2"
)
# .env must be unchanged after cancel.
grep -q "^SEALFORGE_IMAGE_VERSION=v1.2.3$" "$upgrade_deploy2/.env" \
    || { echo "FAIL: .env was modified after major-version cancel" >&2; exit 1; }

# Upgrade test 3: unknown current version (empty SEALFORGE_IMAGE_VERSION).
# GitHub returns v2.0.0, empty current → prompts unknown-version confirmation.
upgrade_deploy3="$workdir/upgrade-unknown-version"
make_upgrade_deploy "$upgrade_deploy3" ""
(
    export GITHUB_RELEASE_TAG=v2.0.0
    export PATH="$workdir/stub:$PATH"
    export TUI=text
    printf 'deployment\nupgrade\ny\nn\nquit\n' \
        | run_flow upgrade-unknown-version bash tui/sealforge-tui.sh --dry-run --dir "$upgrade_deploy3"
)
# .env must be unchanged after cancel.
grep -q "^SEALFORGE_IMAGE_VERSION=$" "$upgrade_deploy3/.env" \
    || { echo "FAIL: .env was modified after unknown-version cancel" >&2; exit 1; }

# Upgrade test 4: already up to date (installed tag == GitHub tag).
upgrade_deploy4="$workdir/upgrade-up-to-date"
make_upgrade_deploy "$upgrade_deploy4" "v1.5.0"
(
    export GITHUB_RELEASE_TAG=v1.5.0
    export PATH="$workdir/stub:$PATH"
    export TUI=text
    printf 'deployment\nupgrade\nquit\n' \
        | run_flow upgrade-up-to-date bash tui/sealforge-tui.sh --dry-run --dir "$upgrade_deploy4"
)
# .env must be unchanged.
grep -q "^SEALFORGE_IMAGE_VERSION=v1.5.0$" "$upgrade_deploy4/.env" \
    || { echo "FAIL: .env was modified after up-to-date check" >&2; exit 1; }

# Upgrade test 5: full dry-run upgrade (accept everything).
# Current v1.2.3, target v1.3.0 — minor bump, no major warning. Accept confirm.
upgrade_deploy5="$workdir/upgrade-dry-run-ok"
make_upgrade_deploy "$upgrade_deploy5" "v1.2.3"
(
    export GITHUB_RELEASE_TAG=v1.3.0
    export PATH="$workdir/stub:$PATH"
    export TUI=text
    printf 'deployment\nupgrade\ny\nquit\n' \
        | run_flow upgrade-dry-run-ok bash tui/sealforge-tui.sh --dry-run --dir "$upgrade_deploy5"
)
grep -Fq 'Signed release metadata verified: v1.3.0' "$workdir/upgrade-dry-run-ok.log" \
    || { echo "FAIL: upgrade did not use signed release metadata" >&2; exit 1; }
! grep -Fq 'protected release register' "$workdir/upgrade-dry-run-ok.log" \
    || { echo "FAIL: upgrade still asks for a protected-register digest" >&2; exit 1; }
# In dry-run mode, write_env_file returns early — .env stays unchanged.
# Verify the flow completed without error (exit code checked by run_flow).

# Upgrade test 6: non-hub source rejects upgrade.
upgrade_deploy6="$workdir/upgrade-non-hub"
make_upgrade_deploy "$upgrade_deploy6" "v1.2.3"
# Overwrite state to SOURCE=local.
cat >"$upgrade_deploy6/.sealforge-tui-state" <<'STATEEOF'
PROJECT_NAME=sealforge
SOURCE=local
USB=false
HOTPLUG_INSTALLED=false
STATEEOF
chmod 600 "$upgrade_deploy6/.sealforge-tui-state"
(
    export GITHUB_RELEASE_TAG=v1.3.0
    export PATH="$workdir/stub:$PATH"
    export TUI=text
    printf 'deployment\nupgrade\nquit\n' \
        | run_flow upgrade-non-hub bash tui/sealforge-tui.sh --dry-run --dir "$upgrade_deploy6"
)
# .env must be unchanged.
grep -q "^SEALFORGE_IMAGE_VERSION=v1.2.3$" "$upgrade_deploy6/.env" \
    || { echo "FAIL: .env was modified for non-hub upgrade" >&2; exit 1; }

# Upgrade test 7: curl fails (no GitHub response) — abort with error.
upgrade_deploy7="$workdir/upgrade-no-github"
make_upgrade_deploy "$upgrade_deploy7" "v1.2.3"
(
    export GITHUB_RELEASE_TAG=""
    export PATH="$workdir/stub:$PATH"
    export TUI=text
    # Upgrade aborts at the GitHub API step, then the menu loop exits.
    printf 'deployment\nupgrade\nquit\n' \
        | run_flow upgrade-no-github bash tui/sealforge-tui.sh --dry-run --dir "$upgrade_deploy7"
)
# .env must be unchanged after abort.
grep -q "^SEALFORGE_IMAGE_VERSION=v1.2.3$" "$upgrade_deploy7/.env" \
    || { echo "FAIL: .env was modified after no-github abort" >&2; exit 1; }
grep -Fq 'SealForge — Upgrade failed' "$workdir/upgrade-no-github.log" \
    || { echo "FAIL: failed upgrade did not end with an explicit failure dialog" >&2; exit 1; }

# Host pcscd state is recorded per unit before the TUI stops it, and restore
# only starts/enables a unit that was active/enabled before. Commands and state
# keys are checked statically; the dry-run flows prove the confirmation and
# restore paths.
grep -q 'HOST_PCSCD_STOPPED' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not persist whether it stopped host pcscd" >&2; exit 1; }
grep -q 'HOST_PCSCD_SOCKET_WAS_ACTIVE' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not record the socket active state" >&2; exit 1; }
grep -q 'HOST_PCSCD_SOCKET_ENABLED_STATE' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not record the socket enabled state" >&2; exit 1; }
grep -q 'HOST_PCSCD_SERVICE_WAS_ACTIVE' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not record the service active state" >&2; exit 1; }
grep -q 'HOST_PCSCD_SERVICE_ENABLED_STATE' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not record the service enabled state" >&2; exit 1; }
grep -q 'host_pcscd_enabled_state_is_disableable' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not distinguish disableable from static/indirect units" >&2; exit 1; }
grep -Fq 'systemctl stop "$unit"' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not stop host pcscd units" >&2; exit 1; }
grep -Fq 'systemctl disable "$unit"' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not disable host pcscd units" >&2; exit 1; }
grep -q 'tui_yesno "Stop host pcscd"' tui/sealforge-tui.sh \
    || { echo "FAIL: host pcscd stop has no explicit confirmation" >&2; exit 1; }
grep -q 'tui_yesno "Restore host pcscd"' tui/sealforge-tui.sh \
    || { echo "FAIL: host pcscd restore has no explicit confirmation" >&2; exit 1; }
grep -q 'maybe_restore_host_pcscd' tui/sealforge-tui.sh \
    || { echo "FAIL: overlay disable/uninstall does not offer host pcscd restore" >&2; exit 1; }
grep -Fq 'was_active="$HOST_PCSCD_SOCKET_WAS_ACTIVE"' tui/sealforge-tui.sh \
    || { echo "FAIL: restore does not use the socket active state" >&2; exit 1; }
grep -Fq 'was_active="$HOST_PCSCD_SERVICE_WAS_ACTIVE"' tui/sealforge-tui.sh \
    || { echo "FAIL: restore does not use the service active state" >&2; exit 1; }
grep -Fq 'enabled_state="$HOST_PCSCD_SOCKET_ENABLED_STATE"' tui/sealforge-tui.sh \
    || { echo "FAIL: restore does not use the socket enabled state" >&2; exit 1; }
grep -Fq 'enabled_state="$HOST_PCSCD_SERVICE_ENABLED_STATE"' tui/sealforge-tui.sh \
    || { echo "FAIL: restore does not use the service enabled state" >&2; exit 1; }
grep -Fq '"Reachable readers="*' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not accept the reader-count reachability output" >&2; exit 1; }
grep -Fq 'readers" =~ ^[0-9]+$' tui/sealforge-tui.sh \
    || { echo "FAIL: TUI does not validate the reported reader count" >&2; exit 1; }

mkdir -p "$workdir/pcscd-stub"
cat >"$workdir/pcscd-stub/systemctl" <<'SYSTEMCTLSTUB'
#!/usr/bin/env bash
case "$1" in
    list-unit-files) printf '%s\n' "${2:-pcscd.service}" ;;
    is-active) printf 'active\n' ;;
    is-enabled) printf 'enabled\n' ;;
    *) exit 0 ;;
esac
SYSTEMCTLSTUB
chmod +x "$workdir/pcscd-stub/systemctl"

pcscd_stop_dir="$workdir/pcscd-stop"
mkdir -p "$pcscd_stop_dir"
cat >"$pcscd_stop_dir/.sealforge-tui-state" <<'STATEEOF'
PROJECT_NAME=sealforge-pcscd-stop
SOURCE=local
USB=true
HOTPLUG_INSTALLED=false
HOST_PCSCD_STOPPED=false
HOST_PCSCD_SOCKET_WAS_ACTIVE=false
HOST_PCSCD_SOCKET_ENABLED_STATE=unknown
HOST_PCSCD_SERVICE_WAS_ACTIVE=false
HOST_PCSCD_SERVICE_ENABLED_STATE=unknown
STATEEOF
(
    export PATH="$workdir/pcscd-stub:$PATH"
    export TUI=text
    printf 'usb\nstop-host\ny\nback\nquit\n' \
        | run_flow pcscd-stop bash tui/sealforge-tui.sh --dry-run --dir "$pcscd_stop_dir"
)
grep -Fq 'Stop the host pcscd units?' "$workdir/pcscd-stop.log" \
    || { echo "FAIL: host pcscd stop did not ask for explicit confirmation" >&2; exit 1; }
grep -Fq '[DRY-RUN] systemctl stop pcscd.socket' "$workdir/pcscd-stop.log" \
    || { echo "FAIL: host pcscd stop did not stop the socket" >&2; exit 1; }
grep -Fq '[DRY-RUN] systemctl disable pcscd.service' "$workdir/pcscd-stop.log" \
    || { echo "FAIL: host pcscd stop did not disable the service" >&2; exit 1; }

pcscd_restore_dir="$workdir/pcscd-restore"
mkdir -p "$pcscd_restore_dir"
cat >"$pcscd_restore_dir/.sealforge-tui-state" <<'STATEEOF'
PROJECT_NAME=sealforge-pcscd-restore
SOURCE=local
USB=true
HOTPLUG_INSTALLED=false
HOST_PCSCD_STOPPED=true
HOST_PCSCD_SOCKET_WAS_ACTIVE=true
HOST_PCSCD_SOCKET_ENABLED_STATE=enabled
HOST_PCSCD_SERVICE_WAS_ACTIVE=false
HOST_PCSCD_SERVICE_ENABLED_STATE=indirect
STATEEOF
(
    export PATH="$workdir/pcscd-stub:$PATH"
    export TUI=text
    printf 'usb\nrestore-host\ny\nback\nquit\n' \
        | run_flow pcscd-restore bash tui/sealforge-tui.sh --dry-run --dir "$pcscd_restore_dir"
)
grep -Fq 'This TUI stopped the host pcscd units' "$workdir/pcscd-restore.log" \
    || { echo "FAIL: USB status does not show the recorded host pcscd stop" >&2; exit 1; }
grep -Fq 'pcscd.socket  active-before: true, enabled-state-before: enabled' "$workdir/pcscd-restore.log" \
    || { echo "FAIL: USB status does not show the recorded socket state" >&2; exit 1; }
grep -Fq 'pcscd.service active-before: false, enabled-state-before: indirect' "$workdir/pcscd-restore.log" \
    || { echo "FAIL: USB status does not show the recorded service state" >&2; exit 1; }
grep -Fq '[DRY-RUN] systemctl enable pcscd.socket' "$workdir/pcscd-restore.log" \
    || { echo "FAIL: host pcscd restore did not re-enable the socket" >&2; exit 1; }
grep -Fq '[DRY-RUN] systemctl start pcscd.socket' "$workdir/pcscd-restore.log" \
    || { echo "FAIL: host pcscd restore did not start the socket" >&2; exit 1; }
if grep -Fq '[DRY-RUN] systemctl start pcscd.service' "$workdir/pcscd-restore.log"; then
    echo "FAIL: host pcscd restore started a service that was not active before" >&2
    exit 1
fi
if grep -Fq '[DRY-RUN] systemctl enable pcscd.service' "$workdir/pcscd-restore.log"; then
    echo "FAIL: host pcscd restore enabled a service that was not enabled before" >&2
    exit 1
fi

echo "TUI contracts: PASS"
