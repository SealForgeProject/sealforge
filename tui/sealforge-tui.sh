#!/usr/bin/env bash
set -Eeuo pipefail
IFS=$'\n\t'

# SealForge terminal installer / manager.
#
# This is the operator-facing TUI for a single-host Docker Compose deployment.
# It manages the deployment .env, the Compose overlay selection, image source,
# status, logs and teardown. bootstrap.sh downloads and verifies the latest
# signed release before launching this manager.
#
# Usage:
#   sudo bash tui/sealforge-tui.sh
#   sudo bash tui/sealforge-tui.sh --dir /opt/sealforge
#   bash tui/sealforge-tui.sh --dry-run --dir ./sealforge-stack
#   bash tui/sealforge-tui.sh --self-test

readonly SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
readonly SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_PATH")/.." && pwd -P)"
readonly DEFAULT_DEPLOY_DIR="/opt/sealforge"
readonly STATE_FILE_NAME=".sealforge-tui-state"
readonly ENV_FILE_NAME=".env"
readonly BACKUP_HELPER="$SCRIPT_DIR/tui/sealforge-backup.py"
readonly RELEASE_REPOSITORY="${SEALFORGE_RELEASE_REPOSITORY:-SealForgeProject/sealforge}"
readonly RELEASE_METADATA_ASSET="release-metadata.json"
readonly RELEASE_METADATA_SIGNATURE="release-metadata.json.minisig"
readonly RELEASE_PUBLIC_KEY="untrusted comment: minisign public key B2784CE7F302E31E
RWQe4wLz50x4sjslxVyNqOpxlF1EzVkh8NUnbXO5f9yu46h0FtDu6d0M"
readonly RELEASE_TAG="${SEALFORGE_RELEASE_TAG:-}"
[[ "$RELEASE_REPOSITORY" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] \
    || { printf 'SealForge TUI: ERROR: SEALFORGE_RELEASE_REPOSITORY must be owner/repository.\n' >&2; exit 2; }

DEPLOY_DIR="${SEALFORGE_TUI_DIR:-$DEFAULT_DEPLOY_DIR}"
DIR_EXPLICIT=false
[[ -n "${SEALFORGE_TUI_DIR:-}" ]] && DIR_EXPLICIT=true
DRY_RUN=false
SELF_TEST=false
TUI="plain"
TUI_ACTIVE=false
ACTIVE_OPERATION=""
DISTRO_ID="unknown"
DISTRO_LIKE=""
DISTRO_NAME="unknown"
ARCH="$(uname -m)"
PROJECT_NAME="sealforge"
# Hub is the only default. Local source builds are opt-in with --source local.
SOURCE="hub"
USB=false
HOTPLUG_INSTALLED=false
HOST_PCSCD_STOPPED=false
HOST_PCSCD_SOCKET_WAS_ACTIVE=false
HOST_PCSCD_SOCKET_ENABLED_STATE=unknown
HOST_PCSCD_SERVICE_WAS_ACTIVE=false
HOST_PCSCD_SERVICE_ENABLED_STATE=unknown
DB_SECRET_CHANGED=false
TLS_IMPORT_CERT=""
TLS_IMPORT_KEY=""
TLS_IMPORT_CA=""
TLS_PREPARE_CSR=false

ENV_FILE=""
STATE_FILE=""
SOURCE_REAL=""
DEPLOY_REAL=""

ORIGINAL_ARGS=("$@")

declare -A VALUES=()

readonly ENV_KEYS=(
    POSTGRES_USER
    POSTGRES_PASSWORD
    WORKER_DB_PASSWORD
    APP_UID
    WORKER_MEM_LIMIT
    PKCS11_DIR
    TRUST_DIR
    SEALFORGE_PUBLIC_URL
    SEALFORGE_MAX_UPLOAD_SIZE
    SEALFORGE_UPDATE_CHECK
    SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE
    SEALFORGE_IMAGE_VERSION
    SEALFORGE_WEB_IMAGE_DIGEST
    SEALFORGE_WORKER_IMAGE_DIGEST
    SEALFORGE_HTTPS_PORT
)

# --- output ------------------------------------------------------------

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    C_RED=$'\033[31m'; C_YELLOW=$'\033[33m'; C_CYAN=$'\033[36m'
    C_GREEN=$'\033[32m'; C_DIM=$'\033[2m'; C_RESET=$'\033[0m'
else
    C_RED=""; C_YELLOW=""; C_CYAN=""; C_GREEN=""; C_DIM=""; C_RESET=""
fi

err() { printf '%sERROR:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
warn() { printf '%sWARN:%s  %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
info() { printf '%sINFO:%s  %s\n' "$C_CYAN" "$C_RESET" "$*"; }
ok() { printf '%sOK:%s    %s\n' "$C_GREEN" "$C_RESET" "$*"; }
dim() { printf '%s%s%s\n' "$C_DIM" "$*" "$C_RESET"; }
die() {
    local message="$*"
    if [[ "$TUI_ACTIVE" == "true" && "$DRY_RUN" != "true" ]]; then
        local title="SealForge TUI — error"
        [[ -z "$ACTIVE_OPERATION" ]] || title="$ACTIVE_OPERATION failed"
        tui_msg "$title" "$message" || true
    fi
    err "$message"
    exit 1
}

usage() {
    cat <<EOF
SealForge TUI installer and manager.

Usage:
  sudo bash tui/sealforge-tui.sh [options]

Options:
  --dir PATH    Deployment directory (default: $DEFAULT_DEPLOY_DIR)
  --source MODE Image source: hub (default) or local (advanced build)
  --dry-run     Print planned actions without changing the host
  --self-test   Validate the script and its Compose/ENV coverage, then exit
  --version     Print the TUI release version and exit
  --help, -h    Show this help

The TUI manages:
  - install and reconfigure
  - every deployment .env input consumed by docker-compose*.yml
  - the managed TLS certificate store (PEM import, CSR, status)
  - the production (Docker Hub) and USB Compose overlays
  - service status, health, logs and start, stop and restart
  - USB token / hotplug status, install, repair and removal
  - encrypted backups and restore (requires age)
  - uninstall with keep-data, database-only or full data removal

It runs over an interactive terminal or SSH. When whiptail or dialog is
available it uses a full-screen TUI; otherwise it falls back to plain prompts.
EOF
}

# --- TUI ---------------------------------------------------------------

plain_read_line() {
    # Read a line without echoing arrow-key escape sequences. Used when the
    # full-screen helper is unavailable, so prompts stay usable on a plain TTY.
    local value="" key sequence
    while true; do
        IFS= read -rsn1 key || return 1
        case "$key" in
            $'\x1b')
                IFS= read -rsn2 -t 0.1 sequence || true
                continue ;;
            "")
                printf '\n' >&2
                break ;;
            $'\x7f'|$'\b')
                if [[ -n "$value" ]]; then
                    value="${value%?}"
                    printf '\b \b' >&2
                fi ;;
            *)
                value+="$key"
                printf '%s' "$key" >&2 ;;
        esac
    done
    printf '%s' "$value"
}

# Estimate how many rows a message needs at the standard 78-column dialog
# width. Keeps short confirmations compact instead of showing a scrollbar.
tui_message_lines() {
    local text="$1" max="$2" min="$3"
    local lines=0 line
    while IFS= read -r line; do
        lines=$((lines + ((${#line} + 71) / 72)))
    done <<<"$text"
    ((lines < min)) && lines="$min"
    ((lines > max)) && lines="$max"
    printf '%d' "$lines"
}

tui_msg() {
    local title="$1"; shift
    local text="$*"
    local lines height
    local -a scroll_args=()
    lines="$(tui_message_lines "$text" 18 1)"
    height=$((lines + 4))
    ((height < 8)) && height=8
    ((lines >= 18)) && scroll_args+=(--scrolltext)
    case "$TUI" in
        whiptail) whiptail --title "SealForge — $title" "${scroll_args[@]}" --msgbox "$text" "$height" 78 ;;
        dialog) dialog --title "SealForge — $title" "${scroll_args[@]}" --msgbox "$text" "$height" 78 ;;
        *) printf '\n== SealForge — %s ==\n%s\n\n' "$title" "$text" >&2 ;;
    esac
}

tui_yesno() {
    local title="$1"; shift
    local text="$*"
    local lines height
    lines="$(tui_message_lines "$text" 14 1)"
    height=$((lines + 6))
    ((height < 10)) && height=10
    case "$TUI" in
        whiptail) whiptail --title "SealForge — $title" --yesno "$text" "$height" 76 ;;
        dialog) dialog --title "SealForge — $title" --yesno "$text" "$height" 76 ;;
        *) local answer=""
           printf '\n== SealForge — %s ==\n%s\n[y/N]: ' "$title" "$text" >&2
           answer="$(plain_read_line)" || return 1
           [[ "$answer" =~ ^[Yy] ]] ;;
    esac
}

tui_input() {
    local title="$1" prompt="$2" default="${3:-}"
    local value=""
    case "$TUI" in
        whiptail) value=$(whiptail --title "SealForge — $title" --inputbox "$prompt" 12 78 "$default" 3>&1 1>&2 2>&3) || return 1 ;;
        dialog) value=$(dialog --title "SealForge — $title" --inputbox "$prompt" 12 78 "$default" 3>&1 1>&2 2>&3) || return 1 ;;
        *) printf '\n== SealForge — %s ==\n%s\n[%s]: ' "$title" "$prompt" "$default" >&2
           value="$(plain_read_line)" || return 1
           [[ -n "$value" ]] || value="$default" ;;
    esac
    printf '%s' "$value"
}

tui_password() {
    local title="$1" prompt="$2"
    local value=""
    case "$TUI" in
        whiptail) value=$(whiptail --title "SealForge — $title" --passwordbox "$prompt" 12 78 3>&1 1>&2 2>&3) || return 1 ;;
        dialog) value=$(dialog --title "SealForge — $title" --passwordbox "$prompt" 12 78 3>&1 1>&2 2>&3) || return 1 ;;
        *) printf '\n== SealForge — %s ==\n%s\n(value hidden): ' "$title" "$prompt" >&2
           read -rs value || return 1
           printf '\n' >&2 ;;
    esac
    printf '%s' "$value"
}

tui_menu() {
    local title="$1" prompt="$2"; shift 2
    local choice=""
    case "$TUI" in
        whiptail) choice=$(whiptail --title "SealForge — $title" --menu "$prompt" 24 84 16 "$@" 3>&1 1>&2 2>&3) || return 1 ;;
        dialog) choice=$(dialog --title "SealForge — $title" --menu "$prompt" 24 84 16 "$@" 3>&1 1>&2 2>&3) || return 1 ;;
        *) if [[ -t 0 && "${TERM:-dumb}" != "dumb" ]]; then
               tui_plain_menu "$title" "$prompt" "$@" || return 1
               return 0
           fi
           printf '\n== SealForge — %s ==\n%s\n' "$title" "$prompt" >&2
           local tag desc
           while (($# >= 2)); do
               tag="$1"; desc="$2"; shift 2
               printf '  %-22s %s\n' "$tag" "$desc" >&2
           done
           printf 'Choice: ' >&2
           read -r choice || return 1 ;;
    esac
    printf '%s' "$choice"
}

tui_plain_menu() {
    local title="$1" prompt="$2"; shift 2
    local -a tags=() descriptions=()
    while (($# >= 2)); do
        tags+=("$1"); descriptions+=("$2"); shift 2
    done
    ((${#tags[@]} > 0)) || return 1

    local selected=0 key sequence rest i marker
    while true; do
        # Plain mode is used when whiptail/dialog is unavailable. Keep the
        # arrow-key contract instead of echoing raw escape sequences.
        printf '\033[H\033[2J' >&2
        printf '\n== SealForge — %s ==\n%s\n' "$title" "$prompt" >&2
        for i in "${!tags[@]}"; do
            marker="  "
            ((i == selected)) && marker="> "
            printf '%s%-22s %s\n' "$marker" "${tags[$i]}" "${descriptions[$i]}" >&2
        done
        printf '\nUse Up/Down and Enter, or type a choice and press Enter.\n' >&2
        printf 'Choice: ' >&2

        IFS= read -rsn1 key || { printf '\n' >&2; return 1; }
        case "$key" in
            $'\x1b')
                IFS= read -rsn2 -t 0.2 sequence || sequence=""
                case "$sequence" in
                    "[A"|"OA")
                        selected=$((selected - 1))
                        ((selected < 0)) && selected=$((${#tags[@]} - 1)) ;;
                    "[B"|"OB")
                        selected=$((selected + 1))
                        ((selected >= ${#tags[@]})) && selected=0 ;;
                esac ;;
            "")
                printf '%s\n' "${tags[$selected]}" >&2
                printf '%s' "${tags[$selected]}"
                return 0 ;;
            *)
                printf '%s' "$key" >&2
                IFS= read -r rest || { printf '\n' >&2; return 1; }
                printf '%s' "$key$rest"
                return 0 ;;
        esac
    done
}

tui_text() {
    local title="$1" text="$2"
    local tmp
    tmp="$(mktemp)" || die "mktemp failed"
    printf '%s\n' "$text" >"$tmp"
    case "$TUI" in
        whiptail) whiptail --title "SealForge — $title" --scrolltext --textbox "$tmp" 24 100 ;;
        dialog) dialog --title "SealForge — $title" --textbox "$tmp" 24 100 ;;
        *) printf '\n== SealForge — %s ==\n%s\n' "$title" "$text" >&2 ;;
    esac
    rm -f "$tmp"
}

# --- platform ----------------------------------------------------------

detect_platform() {
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        DISTRO_ID="${ID:-unknown}"
        DISTRO_LIKE="${ID_LIKE:-}"
        DISTRO_NAME="${PRETTY_NAME:-${NAME:-$DISTRO_ID}}"
    fi
}

pkg_install() {
    local -a packages=("$@")
    ((${#packages[@]})) || return 0
    case "$DISTRO_ID:$DISTRO_LIKE" in
        debian:*|ubuntu:*|linuxmint:*|pop:*)
            apt-get update
            DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}" ;;
        fedora:*|rhel:*|centos:*|rocky:*|almalinux:*)
            dnf install -y "${packages[@]}" ;;
        arch:*|manjaro:*|endeavouros:*)
            pacman -Sy --noconfirm "${packages[@]}" ;;
        opensuse*:*|sles:*|suse:*)
            zypper --non-interactive install "${packages[@]}" ;;
        alpine:*)
            apk add --no-cache "${packages[@]}" ;;
        *)
            return 1 ;;
    esac
}

install_tui_helper() {
    case "$DISTRO_ID" in
        debian|ubuntu|linuxmint|pop) pkg_install whiptail ;;
        fedora|rhel|centos|rocky|almalinux|opensuse*|sles|suse) pkg_install newt ;;
        arch|manjaro|endeavouros) pkg_install libnewt ;;
        alpine) pkg_install dialog ;;
        *) return 1 ;;
    esac
}

detect_tui() {
    if [[ -n "${SEALFORGE_TUI_ENGINE:-}" ]]; then
        TUI="$SEALFORGE_TUI_ENGINE"
        return
    fi
    if [[ "${TERM:-dumb}" == "dumb" || ! -t 0 || ! -t 1 ]]; then
        TUI="plain"
        return
    fi
    if command -v whiptail >/dev/null 2>&1; then
        TUI="whiptail"
    elif command -v dialog >/dev/null 2>&1; then
        TUI="dialog"
    else
        TUI="plain"
        if [[ "$DRY_RUN" == "true" ]]; then
            return
        fi
        printf '\nA full-screen TUI needs whiptail or dialog. Install the helper now? [y/N]: '
        local answer=""
        answer="$(plain_read_line)" || true
        if [[ "$answer" =~ ^[Yy]$ ]] && install_tui_helper; then
            if command -v whiptail >/dev/null 2>&1; then TUI="whiptail"
            elif command -v dialog >/dev/null 2>&1; then TUI="dialog"
            fi
        fi
    fi
}

version_ge() {
    local have="${1#v}" want="${2#v}"
    local -a have_parts want_parts
    local i have_part want_part
    IFS=. read -r -a have_parts <<<"$have"
    IFS=. read -r -a want_parts <<<"$want"
    for i in 0 1 2; do
        have_part="${have_parts[$i]:-0}"
        want_part="${want_parts[$i]:-0}"
        have_part="${have_part%%[!0-9]*}"
        want_part="${want_part%%[!0-9]*}"
        have_part="${have_part:-0}"
        want_part="${want_part:-0}"
        ((10#$have_part > 10#$want_part)) && return 0
        ((10#$have_part < 10#$want_part)) && return 1
    done
    return 0
}

compose_version() {
    local version=""
    version="$(docker_local compose version --short 2>/dev/null || true)"
    version="${version#v}"
    printf '%s' "$version"
}

ensure_age() {
    if command -v age >/dev/null 2>&1; then
        return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] age is not installed; a real backup or restore would install it from the host package manager."
        return 0
    fi
    if ! tui_yesno "age missing" "Encrypted system backup and restore require age.

Install age from the $DISTRO_NAME package manager now?"; then
        tui_msg "System backup unavailable" "age is required for encrypted backups and restores. Install age from the host package manager, then retry."
        return 1
    fi
    pkg_install age || true
    if ! command -v age >/dev/null 2>&1; then
        tui_msg "age installation failed" "Could not install age from the host package manager. Install age manually, then retry."
        return 1
    fi
    return 0
}

ensure_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        warn "Docker Engine is not installed."
        if [[ "$DRY_RUN" == "true" ]]; then
            warn "Dry run: skipping package installation."
            return 0
        fi
        if ! tui_yesno "Docker missing" "Install Docker Engine from the distribution repositories now?

This uses $DISTRO_NAME's package manager. If the package is unavailable or
older than Compose 2.24.4, install Docker Engine from the official Docker
repository and run this installer again."; then
            die "Docker Engine is required."
        fi
        case "$DISTRO_ID" in
            ubuntu|debian|linuxmint|pop)
                pkg_install docker.io docker-compose-v2 || pkg_install docker.io docker-compose-plugin || true ;;
            fedora|rhel|centos|rocky|almalinux)
                pkg_install docker docker-compose-plugin || true ;;
            arch|manjaro|endeavouros)
                pkg_install docker docker-compose || true ;;
            opensuse*|sles|suse)
                pkg_install docker docker-compose || true ;;
            alpine)
                pkg_install docker docker-cli-compose || true ;;
        esac
        command -v docker >/dev/null 2>&1 || die "Docker Engine installation failed. Install it from https://docs.docker.com/engine/install/ and retry."
    fi

    if ! docker_local info >/dev/null 2>&1; then
        if [[ "$DRY_RUN" == "true" ]]; then
            warn "Dry run: Docker Engine is not running; skipping service start."
            return 0
        fi
        if command -v systemctl >/dev/null 2>&1; then
            systemctl enable --now docker >/dev/null 2>&1 || true
        elif command -v rc-service >/dev/null 2>&1; then
            rc-update add docker default >/dev/null 2>&1 || true
            rc-service docker start >/dev/null 2>&1 || true
        fi
    fi
    docker_local info >/dev/null 2>&1 || die "Docker Engine is not running or is not accessible to root."

    local version
    version="$(compose_version)"
    [[ -n "$version" ]] || die "docker compose is not available. Install the Compose plugin and retry."
    version_ge "$version" "2.24.4" \
        || die "Docker Compose 2.24.4 or newer is required (found v$version). Upgrade Docker Engine/Compose and retry."
}

check_arch() {
    case "$ARCH" in
        x86_64|aarch64|arm64) ;;
        *) die "Unsupported architecture: $ARCH. SealForge supports x86_64 and arm64." ;;
    esac
}


check_project_collision() {
    [[ "$DRY_RUN" != "true" && ! -f "$STATE_FILE" ]] || return 0
    local volumes
    volumes="$(project_volumes)"
    [[ -n "$volumes" ]] || return 0
    tui_yesno "Existing project data" "Compose project '$PROJECT_NAME' already has volumes:

$volumes

Continuing reuses that existing data. Choose No to change the project name
under Advanced settings, or to remove the old deployment first." || return 1
}

preflight() {
    info "Checking host prerequisites ..."
    [[ "$(uname -s)" == "Linux" ]] || die "SealForge requires Linux."
    check_arch
    detect_platform
    ensure_docker
    [[ -f "$SCRIPT_DIR/docker-compose.yml" ]] \
        || die "docker-compose.yml is missing next to this script.
Run the TUI from a SealForge checkout or an extracted release bundle."
    local missing=()
    local command_name
    for command_name in curl openssl tar grep sed awk sort mktemp python3; do
        command -v "$command_name" >/dev/null 2>&1 || missing+=("$command_name")
    done
    ((${#missing[@]} == 0)) || die "Missing required command(s): ${missing[*]}"
    ok "Host: $DISTRO_NAME ($ARCH)"
    ok "Docker: $(docker_local version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"
    ok "Compose: v$(compose_version)"
}

# --- state and settings ------------------------------------------------

load_state() {
    [[ -f "$STATE_FILE" ]] || return 1
    if [[ "$DRY_RUN" != "true" ]] && ((EUID == 0)); then
        local state_owner state_mode
        state_owner="$(stat -c '%u' "$STATE_FILE" 2>/dev/null || true)"
        state_mode="$(stat -c '%a' "$STATE_FILE" 2>/dev/null || true)"
        [[ "$state_owner" == "0" ]] \
            || die "Refusing to load a state file not owned by root: $STATE_FILE"
        [[ "$state_mode" =~ ^[0-7]+$ ]] && (((8#$state_mode & 0077) == 0)) \
            || die "Refusing to load a state file accessible by group or other: $STATE_FILE"
    fi
    local line key value
    while IFS= read -r line; do
        [[ "$line" =~ ^([A-Z_]+)=(.*)$ ]] || continue
        key="${BASH_REMATCH[1]}"
        value="${BASH_REMATCH[2]}"
        case "$key" in
            PROJECT_NAME)
                if [[ "$value" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]]; then
                    PROJECT_NAME="$value"
                fi ;;
            SOURCE)
                if [[ "$value" == "local" || "$value" == "hub" ]]; then
                    SOURCE="$value"
                fi ;;
            USB)
                if [[ "$value" == "true" ]]; then USB=true; else USB=false; fi ;;
            HOTPLUG_INSTALLED)
                if [[ "$value" == "true" ]]; then HOTPLUG_INSTALLED=true; else HOTPLUG_INSTALLED=false; fi ;;
            HOST_PCSCD_STOPPED)
                if [[ "$value" == "true" ]]; then HOST_PCSCD_STOPPED=true; else HOST_PCSCD_STOPPED=false; fi ;;
            HOST_PCSCD_SOCKET_WAS_ACTIVE)
                if [[ "$value" == "true" ]]; then HOST_PCSCD_SOCKET_WAS_ACTIVE=true; else HOST_PCSCD_SOCKET_WAS_ACTIVE=false; fi ;;
            HOST_PCSCD_SOCKET_ENABLED_STATE)
                HOST_PCSCD_SOCKET_ENABLED_STATE="$value" ;;
            HOST_PCSCD_SERVICE_WAS_ACTIVE)
                if [[ "$value" == "true" ]]; then HOST_PCSCD_SERVICE_WAS_ACTIVE=true; else HOST_PCSCD_SERVICE_WAS_ACTIVE=false; fi ;;
            HOST_PCSCD_SERVICE_ENABLED_STATE)
                HOST_PCSCD_SERVICE_ENABLED_STATE="$value" ;;
        esac
    done <"$STATE_FILE"
    return 0
}

save_state() {
    if [[ "$DRY_RUN" == "true" ]]; then
        return 0
    fi
    umask 077
    local tmp
    tmp="$(mktemp "$STATE_FILE.tmp.XXXXXX")" || die "Could not create a temporary state file."
    {
        printf 'PROJECT_NAME=%s\n' "$PROJECT_NAME"
        printf 'SOURCE=%s\n' "$SOURCE"
        printf 'USB=%s\n' "$USB"
        printf 'HOTPLUG_INSTALLED=%s\n' "$HOTPLUG_INSTALLED"
        printf 'HOST_PCSCD_STOPPED=%s\n' "$HOST_PCSCD_STOPPED"
        printf 'HOST_PCSCD_SOCKET_WAS_ACTIVE=%s\n' "$HOST_PCSCD_SOCKET_WAS_ACTIVE"
        printf 'HOST_PCSCD_SOCKET_ENABLED_STATE=%s\n' "$HOST_PCSCD_SOCKET_ENABLED_STATE"
        printf 'HOST_PCSCD_SERVICE_WAS_ACTIVE=%s\n' "$HOST_PCSCD_SERVICE_WAS_ACTIVE"
        printf 'HOST_PCSCD_SERVICE_ENABLED_STATE=%s\n' "$HOST_PCSCD_SERVICE_ENABLED_STATE"
    } >"$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$STATE_FILE"
}

is_env_key() {
    local candidate="$1" key
    for key in "${ENV_KEYS[@]}"; do
        [[ "$key" == "$candidate" ]] && return 0
    done
    return 1
}

load_env_file() {
    [[ -f "$ENV_FILE" ]] || return 0
    local line key value
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^([A-Z_][A-Z0-9_]*)=(.*)$ ]] || continue
        key="${BASH_REMATCH[1]}"
        value="${BASH_REMATCH[2]}"
        is_env_key "$key" || continue
        if [[ "$value" == \'*\' && ${#value} -ge 2 ]]; then
            value="${value:1:${#value}-2}"
        elif [[ "$value" == \"*\" && ${#value} -ge 2 ]]; then
            value="${value:1:${#value}-2}"
        fi
        VALUES["$key"]="$value"
    done <"$ENV_FILE"
}

random_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 24
    else
        od -An -N24 -tx1 /dev/urandom | tr -d ' \n'
    fi
}

default_value() {
    case "$1" in
        POSTGRES_USER) printf 'postgres' ;;
        POSTGRES_PASSWORD|WORKER_DB_PASSWORD) random_secret ;;
        APP_UID) printf '1654' ;;
        WORKER_MEM_LIMIT) printf '2g' ;;
        PKCS11_DIR) printf './pkcs11' ;;
        TRUST_DIR) printf './trust' ;;
        SEALFORGE_PUBLIC_URL)
            printf 'https://%s' "$(hostname -f 2>/dev/null || hostname 2>/dev/null || printf 'sealforge.local')" ;;
        SEALFORGE_MAX_UPLOAD_SIZE) printf '1024' ;;
        SEALFORGE_UPDATE_CHECK) printf 'on' ;;
        SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE) printf 'on' ;;
        SEALFORGE_IMAGE_VERSION) printf '' ;;
        SEALFORGE_WEB_IMAGE_DIGEST|SEALFORGE_WORKER_IMAGE_DIGEST) printf '' ;;
        SEALFORGE_HTTPS_PORT) printf '443' ;;
        *) printf '' ;;
    esac
}

# Convert a Docker memory value (b/k/m/g suffix; plain bytes otherwise) to MiB.
memory_limit_mib() {
    local value="$1" number unit
    [[ "$value" =~ ^([0-9]+)([bkmg]?)$ ]] || return 1
    number="${BASH_REMATCH[1]}"
    unit="${BASH_REMATCH[2]:-b}"
    case "$unit" in
        b) printf '%d' "$((number / (1024 * 1024)))" ;;
        k) printf '%d' "$((number / 1024))" ;;
        m) printf '%d' "$number" ;;
        g) printf '%d' "$((number * 1024))" ;;
        *) return 1 ;;
    esac
}

required_worker_mem_limit_mib() {
    local upload="${VALUES[SEALFORGE_MAX_UPLOAD_SIZE]:-1024}"
    [[ "$upload" =~ ^[0-9]+$ ]] || upload=1024
    printf '%d' "$((upload + 1024))"
}

# The signing service gets the upload limit plus one GiB of headroom. Existing
# larger values are preserved; the TUI never lowers a manually raised limit.
ensure_worker_memory_limit() {
    local required current current_mib
    required="$(required_worker_mem_limit_mib)"
    current="${VALUES[WORKER_MEM_LIMIT]:-}"

    if [[ -z "$current" ]]; then
        VALUES[WORKER_MEM_LIMIT]="${required}m"
        return 0
    fi
    if ! current_mib="$(memory_limit_mib "$current")"; then
        warn "WORKER_MEM_LIMIT '$current' is invalid; using ${required}m."
        VALUES[WORKER_MEM_LIMIT]="${required}m"
        return 0
    fi
    if ((current_mib < required)); then
        VALUES[WORKER_MEM_LIMIT]="${required}m"
        info "Raised signing service memory limit to ${required}m for a ${VALUES[SEALFORGE_MAX_UPLOAD_SIZE]:-1024} MiB upload limit."
    fi
}

warn_if_host_memory_is_low() {
    local upload="${VALUES[SEALFORGE_MAX_UPLOAD_SIZE]:-1024}"
    local required_mb=4096
    if ((upload > 1024)); then
        required_mb=$((4096 + upload - 1024))
    fi
    local total_mb
    total_mb="$(awk '/^MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null)" || return 0
    [[ "$total_mb" =~ ^[0-9]+$ ]] || return 0
    if ((total_mb < required_mb)); then
        warn "Host RAM ${total_mb} MiB is below the recommended minimum ${required_mb} MiB for a ${upload} MiB upload limit."
    fi
}

init_values() {
    local key
    VALUES=()
    if [[ -f "$ENV_FILE" ]]; then
        load_env_file
    fi
    for key in "${ENV_KEYS[@]}"; do
        if [[ -z "${VALUES[$key]:-}" ]]; then
            VALUES["$key"]="$(default_value "$key")"
        fi
    done
    ensure_worker_memory_limit
}

setting_label() {
    case "$1" in
        POSTGRES_USER) printf 'PostgreSQL user' ;;
        POSTGRES_PASSWORD) printf 'PostgreSQL password' ;;
        WORKER_DB_PASSWORD) printf 'Worker DB role password' ;;
        APP_UID) printf 'Worker UID' ;;
        WORKER_MEM_LIMIT) printf 'Signing service memory limit' ;;
        PKCS11_DIR) printf 'PKCS#11 module directory' ;;
        TRUST_DIR) printf 'CA trust directory' ;;
        SEALFORGE_PUBLIC_URL) printf 'Public URL' ;;
        SEALFORGE_MAX_UPLOAD_SIZE) printf 'Max upload size (MiB)' ;;
        SEALFORGE_UPDATE_CHECK) printf 'Release update check' ;;
        SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE) printf 'Job idempotency advertisement' ;;
        SEALFORGE_IMAGE_VERSION) printf 'Docker Hub release tag' ;;
        SEALFORGE_WEB_IMAGE_DIGEST) printf 'Web image digest' ;;
        SEALFORGE_WORKER_IMAGE_DIGEST) printf 'Worker image digest' ;;
        SEALFORGE_HTTPS_PORT) printf 'HTTPS port' ;;
        *) printf '%s' "$1" ;;
    esac
}

setting_help() {
    case "$1" in
        POSTGRES_USER) printf 'PostgreSQL superuser name.' ;;
        POSTGRES_PASSWORD) printf 'PostgreSQL superuser password. Stored only in mode-600 .env.' ;;
        WORKER_DB_PASSWORD) printf 'Least-privilege worker role password; must match on Web and worker.' ;;
        APP_UID) printf 'Worker container UID for volume permissions. Default 1654; changing it after first start may need volume permission repair.' ;;
        WORKER_MEM_LIMIT) printf 'Signing service memory limit. Default 2g for a 1 GiB upload limit; increase with the upload limit. No swap.' ;;
        PKCS11_DIR) printf 'Host directory mounted read-only at /usr/lib/pkcs11.' ;;
        TRUST_DIR) printf 'Host trust root. TLS/LDAP/Java anchors go in trust/tls/; artifact-verification anchors go in trust/code-signing/.' ;;
        SEALFORGE_PUBLIC_URL) printf 'HTTPS URL used for SAN validation and generated links.' ;;
        SEALFORGE_MAX_UPLOAD_SIZE) printf 'Upload limit in MiB (1-4096).' ;;
        SEALFORGE_UPDATE_CHECK) printf 'Advisory GitHub release check: on or off.' ;;
        SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE) printf 'Advertise job idempotency on the API permissions endpoint: on or off. Use off while any older Web instance can receive job submissions.' ;;
        SEALFORGE_IMAGE_VERSION) printf 'Signed release tag from the protected register.' ;;
        SEALFORGE_WEB_IMAGE_DIGEST) printf 'Web image index digest (64 lowercase hex).' ;;
        SEALFORGE_WORKER_IMAGE_DIGEST) printf 'Worker image index digest (64 lowercase hex).' ;;
        SEALFORGE_HTTPS_PORT) printf 'Host port for HTTPS traffic. Default 443; must be 1-65535.' ;;
        *) printf '%s' "$1" ;;
    esac
}

is_secret_key() {
    [[ "$1" == "POSTGRES_PASSWORD" || "$1" == "WORKER_DB_PASSWORD" ]]
}

display_value() {
    local key="$1" value="${VALUES[$1]:-}"
    if is_secret_key "$key"; then
        [[ -n "$value" ]] && printf '********' || printf '(empty)'
    elif [[ "$key" == *"_DIGEST" && -n "$value" ]]; then
        printf '%s…' "${value:0:12}"
    elif [[ -z "$value" ]]; then
        printf '(empty)'
    else
        printf '%s' "$value"
    fi
}

validate_setting() {
    local key="$1" value="$2"
    [[ "$value" != *$'\n'* && "$value" != *$'\r'* && "$value" != *$'\t'* ]] \
        || { err "Control characters are not allowed."; return 1; }
    case "$key" in
        POSTGRES_USER)
            [[ "$value" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || { err "Use letters, digits and underscore; start with a letter or underscore."; return 1; } ;;
        POSTGRES_PASSWORD|WORKER_DB_PASSWORD)
            [[ -n "$value" ]] || { err "Password cannot be empty."; return 1; }
            ((${#value} >= 12)) || warn "Password is shorter than 12 characters." ;;
        APP_UID)
            [[ "$value" =~ ^[1-9][0-9]*$ ]] || { err "UID must be a positive integer."; return 1; } ;;
        WORKER_MEM_LIMIT)
            [[ "$value" =~ ^[0-9]+[bkmg]?$ ]] || { err "Use a Docker memory value such as 1g or 2g."; return 1; } ;;
        PKCS11_DIR|TRUST_DIR)
            [[ -n "$value" ]] || { err "Path cannot be empty."; return 1; } ;;
        SEALFORGE_PUBLIC_URL)
            [[ "$value" =~ ^https://[^/[:space:]]+(/[^[:space:]]*)?$ ]] || { err "Use an https:// URL without spaces."; return 1; } ;;
        SEALFORGE_MAX_UPLOAD_SIZE)
            [[ "$value" =~ ^[0-9]+$ ]] && (( value >= 1 && value <= 4096 )) || { err "Use an integer from 1 to 4096."; return 1; } ;;
        SEALFORGE_UPDATE_CHECK|SEALFORGE_JOB_IDEMPOTENCY_ADVERTISE)
            [[ "$value" == "on" || "$value" == "off" ]] || { err "Use on or off."; return 1; } ;;
        SEALFORGE_IMAGE_VERSION)
            [[ -n "$value" ]] || { err "Release tag is required for Docker Hub mode."; return 1; }
            if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/deploy/scripts/version-grammar.sh" ]]; then
                # shellcheck disable=SC1091
                . "$SCRIPT_DIR/deploy/scripts/version-grammar.sh"
                is_strict_semver "$value" || { err "Use a strict SemVer tag such as v1.2.3."; return 1; }
            else
                err "deploy/scripts/version-grammar.sh not found at $SCRIPT_DIR/deploy/scripts/version-grammar.sh"
                return 1
            fi ;;
        SEALFORGE_WEB_IMAGE_DIGEST|SEALFORGE_WORKER_IMAGE_DIGEST)
            [[ "$value" =~ ^[0-9a-f]{64}$ ]] || { err "Use the 64-character lowercase SHA-256 index digest."; return 1; } ;;
        SEALFORGE_HTTPS_PORT)
            [[ "$value" =~ ^[0-9]+$ ]] || { err "Port must be a decimal number."; return 1; }
            (( ${#value} > 6 )) && { err "Port value is too long."; return 1; }
            local port_num
            port_num=$(( 10#$value ))
            (( port_num >= 1 && port_num <= 65535 )) || { err "Port must be between 1 and 65535."; return 1; } ;;
    esac
    return 0
}

edit_setting() {
    local key="$1"
    local current="${VALUES[$key]:-}"
    local value=""
    if is_secret_key "$key"; then
        value=$(tui_password "$(setting_label "$key")" "$(setting_help "$key")

Leave empty to keep the current value.") || return 1
        [[ -n "$value" ]] || return 0
        if [[ "$key" == "POSTGRES_PASSWORD" || "$key" == "WORKER_DB_PASSWORD" ]]; then
            DB_SECRET_CHANGED=true
        fi
    else
        local shown="$current"
        [[ "$key" == *"_DIGEST" ]] && shown=""
        value=$(tui_input "$(setting_label "$key")" "$(setting_help "$key")" "$shown") || return 1
    fi
    validate_setting "$key" "$value" || return 1
    VALUES["$key"]="$value"
    if [[ "$key" == "POSTGRES_USER" && "$value" != "$current" ]]; then
        DB_SECRET_CHANGED=true
    fi
    return 0
}

review_text() {
    local key line
    local text="Deployment: $DEPLOY_DIR
Project:    $PROJECT_NAME
Source:     $SOURCE
USB:        $USB

Environment:
"
    for key in "${ENV_KEYS[@]}"; do
        printf -v line '  %-32s %s\n' "$key" "$(display_value "$key")"
        text+="$line"
    done
    text+="
Secrets are written only to $ENV_FILE (mode 600). They are never printed."
    printf '%s' "$text"
}

settings_menu() {
    DB_SECRET_CHANGED=false
    local choices=()
    local key choice
    while :; do
        choices=()
        for key in "${ENV_KEYS[@]}"; do
            case "$key" in
                WORKER_MEM_LIMIT|SEALFORGE_IMAGE_VERSION|SEALFORGE_WEB_IMAGE_DIGEST|SEALFORGE_WORKER_IMAGE_DIGEST)
                    # Release identity is derived from signed release metadata.
                    continue ;;
            esac
            choices+=("$key" "$(setting_label "$key"): $(display_value "$key")")
        done
        choices+=("WORKER_MEMORY" "Signing service memory limit (auto): ${VALUES[WORKER_MEM_LIMIT]}")
        if [[ ! -f "$STATE_FILE" ]]; then
            choices+=("PROJECT_NAME" "Compose project name: $PROJECT_NAME")
        fi
        choices+=("USB" "USB token overlay: $USB")
        choices+=("review" "Review and apply")
        choices+=("back" "Back to main menu")

        choice=$(tui_menu "Environment settings" "All deployment inputs. Select a field to edit." "${choices[@]}") || return 1
        case "$choice" in
            review) return 0 ;;
            back) return 1 ;;
            WORKER_MEMORY)
                tui_msg "Signing service memory limit" "This value is managed from the upload limit.

Upload limit: ${VALUES[SEALFORGE_MAX_UPLOAD_SIZE]:-1024} MiB
Memory limit: ${VALUES[WORKER_MEM_LIMIT]}

The TUI sets the signing service limit to the upload limit plus 1 GiB and
never lowers a larger existing value. Raise SEALFORGE_MAX_UPLOAD_SIZE to
increase it automatically." ;;
            PROJECT_NAME)
                local project
                project=$(tui_input "Compose project" "Project name (lowercase)." "$PROJECT_NAME") || continue
                [[ "$project" =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]] || { tui_msg "Invalid project" "Use lowercase letters, digits, underscore or hyphen."; continue; }
                PROJECT_NAME="$project" ;;
            USB)
                if [[ "$USB" == "true" ]]; then USB=false; else USB=true; fi ;;
            *)
                edit_setting "$choice" || true
                [[ "$choice" == "SEALFORGE_MAX_UPLOAD_SIZE" ]] && ensure_worker_memory_limit ;;
        esac
    done
}

load_release_metadata() {
    local tag="$1"
    local work_dir metadata signature public_key parsed
    local meta_tag web_digest worker_digest

    if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
        err "Invalid release tag: $tag"
        return 1
    fi
    if ! command -v minisign >/dev/null 2>&1; then
        err "Signed release metadata requires minisign. Run the release bootstrap or install minisign."
        return 1
    fi

    work_dir="$(mktemp -d "${TMPDIR:-/tmp}/sealforge-release-metadata.XXXXXX")" || return 1
    metadata="$work_dir/$RELEASE_METADATA_ASSET"
    signature="$work_dir/$RELEASE_METADATA_SIGNATURE"
    public_key="$work_dir/release.pub"
    printf '%s\n' "$RELEASE_PUBLIC_KEY" >"$public_key"

    if ! curl -fsSL --retry 3 --max-time 30 \
        "https://github.com/${RELEASE_REPOSITORY}/releases/download/${tag}/${RELEASE_METADATA_ASSET}" \
        -o "$metadata"; then
        rm -rf -- "$work_dir"
        err "Signed release metadata is unavailable for $tag."
        return 1
    fi
    if ! curl -fsSL --retry 3 --max-time 30 \
        "https://github.com/${RELEASE_REPOSITORY}/releases/download/${tag}/${RELEASE_METADATA_SIGNATURE}" \
        -o "$signature"; then
        rm -rf -- "$work_dir"
        err "Signed release metadata signature is unavailable for $tag."
        return 1
    fi
    if ! minisign -V -q -x "$signature" -p "$public_key" -m "$metadata"; then
        rm -rf -- "$work_dir"
        err "Signed release metadata verification failed for $tag."
        return 1
    fi

    parsed="$(python3 - "$metadata" "$tag" <<'PY'
import json
import re
import sys

path, expected_tag = sys.argv[1:]
with open(path, encoding="utf-8") as source:
    data = json.load(source)
if data.get("schema") != 1:
    raise SystemExit("unsupported release metadata schema")
if data.get("tag") != expected_tag:
    raise SystemExit("release metadata tag mismatch")
if not re.fullmatch(r"[0-9a-f]{40}", data.get("commit", "")):
    raise SystemExit("release metadata commit is invalid")
platforms = data.get("platforms")
if not isinstance(platforms, list) or not {"linux/amd64", "linux/arm64"}.issubset(set(platforms)):
    raise SystemExit("release metadata platforms are incomplete")
values = []
for key, repository in (("web", "docker.io/sealforge/web"),
                        ("worker", "docker.io/sealforge/worker-jsign")):
    image = data.get(key)
    if not isinstance(image, dict) or image.get("repository") != repository:
        raise SystemExit(f"release metadata {key} repository mismatch")
    match = re.fullmatch(r"sha256:([0-9a-f]{64})", image.get("digest", ""))
    if not match:
        raise SystemExit(f"release metadata {key} digest is invalid")
    values.append(match.group(1))
print(expected_tag + "\t" + values[0] + "\t" + values[1])
PY
    )" || {
        rm -rf -- "$work_dir"
        err "Signed release metadata validation failed for $tag."
        return 1
    }
    IFS=$'\t' read -r meta_tag web_digest worker_digest <<<"$parsed"
    rm -rf -- "$work_dir"
    if [[ -z "$meta_tag" || -z "$web_digest" || -z "$worker_digest" ]]; then
        err "Signed release metadata is incomplete for $tag."
        return 1
    fi
    VALUES[SEALFORGE_IMAGE_VERSION]="$meta_tag"
    VALUES[SEALFORGE_WEB_IMAGE_DIGEST]="$web_digest"
    VALUES[SEALFORGE_WORKER_IMAGE_DIGEST]="$worker_digest"
    ok "Signed release metadata verified: $meta_tag"
    dim "  web:    sha256:${web_digest:0:16}…"
    dim "  worker: sha256:${worker_digest:0:16}…"
    return 0
}

prompt_hub_inputs() {
    if [[ -z "$RELEASE_TAG" ]]; then
        err "Docker Hub mode requires the signed release metadata from the release bootstrap."
        tui_msg "Release metadata required" "Docker Hub mode only accepts the tag and image digests from
signed release-metadata.json.

Run the signed release bootstrap (bootstrap.sh) instead of a source checkout,
then retry. Manual tag or digest entry is not supported."
        return 1
    fi

    load_release_metadata "$RELEASE_TAG" || return 1
    tui_msg "Docker Hub release metadata" "The signed release metadata for ${VALUES[SEALFORGE_IMAGE_VERSION]} was verified.

Image tag and digests were applied automatically from the signed metadata."
}

validate_public_host() {
    local host="${1%.}"
    [[ -n "$host" && ${#host} -le 253 ]] || return 1
    [[ "$host" != *..* ]] || return 1
    local -a labels=()
    IFS=. read -r -a labels <<<"$host"
    ((${#labels[@]} > 0)) || return 1
    local label
    for label in "${labels[@]}"; do
        [[ ${#label} -ge 1 && ${#label} -le 63 ]] || return 1
        [[ "$label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]] || return 1
    done
}

first_run_wizard() {
    if [[ "$SOURCE" == "hub" ]]; then
        prompt_hub_inputs || return 1
    fi

    local current_url="${VALUES[SEALFORGE_PUBLIC_URL]}"
    local public_host="" public_port="443"
    if [[ "$current_url" =~ ^https://([^/:]+)(:([0-9]+))?/?$ ]]; then
        public_host="${BASH_REMATCH[1]}"
        public_port="${BASH_REMATCH[3]:-443}"
    fi
    [[ -n "$public_host" ]] || public_host="$(hostname -f 2>/dev/null || hostname 2>/dev/null || printf 'sealforge.local')"

    public_host=$(tui_input "Public hostname" "FQDN clients will use. Do not include https://, a path, or a port." "$public_host") || return 1
    public_host="${public_host%.}"
    if ! validate_public_host "$public_host"; then
        tui_msg "Invalid hostname" "Use a hostname or IPv4 address without a scheme, path, port or spaces."
        return 1
    fi

    public_port=$(tui_input "HTTPS port" "Host port for HTTPS. Use 443 unless a reverse proxy or custom port requires otherwise." "$public_port") || return 1
    validate_setting SEALFORGE_HTTPS_PORT "$public_port" || return 1
    public_port=$((10#$public_port))

    VALUES[SEALFORGE_PUBLIC_URL]="https://$public_host"
    if [[ "$public_port" != "443" ]]; then
        VALUES[SEALFORGE_PUBLIC_URL]+=":$public_port"
    fi
    VALUES[SEALFORGE_HTTPS_PORT]="$public_port"

    TLS_IMPORT_CERT=""
    TLS_IMPORT_KEY=""
    TLS_IMPORT_CA=""
    TLS_PREPARE_CSR=false
    local tls_choice
    tls_choice=$(tui_menu "TLS certificate" "HTTPS is mandatory. SealForge keeps one managed certificate in a persistent store." \
        provide "Supply a PEM certificate chain and private key now" \
        generate "Generate a self-signed certificate now (replace later from the TLS menu)") || return 1
    if [[ "$tls_choice" == "provide" ]]; then
        TLS_IMPORT_CERT=$(tui_input "TLS certificate" "Absolute path to the PEM certificate chain (leaf first)." "") || return 1
        TLS_IMPORT_KEY=$(tui_input "TLS private key" "Absolute path to the matching PEM private key." "") || return 1
        [[ -n "$TLS_IMPORT_CERT" && -n "$TLS_IMPORT_KEY" ]] || {
            tui_msg "TLS certificate" "Both the certificate chain and the private key are required. A failed import does not fall back to a generated certificate."
            return 1
        }
        TLS_IMPORT_CA=$(tui_input "Issuing CA (optional)" "Absolute path to the issuing CA root for a private chain. Leave empty when the chain is publicly trusted." "") || return 1
        tls_validate_supplied || return 1
    elif tui_yesno "CA-signed certificate" "The stack will start with a self-signed certificate.

Also generate a pending private key and CSR for a CA-signed certificate? You can send the CSR to your CA and install the response from the TLS menu after installation."; then
        TLS_PREPARE_CSR=true
    fi

    local db_user
    db_user=$(tui_input "PostgreSQL user" "Superuser name." "${VALUES[POSTGRES_USER]}") || return 1
    validate_setting POSTGRES_USER "$db_user" || return 1
    VALUES[POSTGRES_USER]="$db_user"

    if ! tui_yesno "Database passwords" "Keep the generated/current strong passwords for PostgreSQL and the worker role?

Choose No to enter them yourself."; then
        local password
        password=$(tui_password "PostgreSQL password" "Enter the PostgreSQL password.") || return 1
        validate_setting POSTGRES_PASSWORD "$password" || return 1
        VALUES[POSTGRES_PASSWORD]="$password"
        password=$(tui_password "Worker DB password" "Enter the worker role password.") || return 1
        validate_setting WORKER_DB_PASSWORD "$password" || return 1
        VALUES[WORKER_DB_PASSWORD]="$password"
    fi

    if tui_yesno "USB token" "Enable the physical USB token overlay (pcscd sidecar)?"; then
        USB=true
    else
        USB=false
    fi

    if tui_yesno "Advanced settings" "Review all deployment environment variables before installing?"; then
        settings_menu || return 1
    fi

    tls_validate_final_settings || return 1

    tui_text "Review" "$(review_text)"
    tui_yesno "Confirm deployment" "Proceed with install using these settings?" || return 1
    return 0
}

# --- deployment files --------------------------------------------------

copy_tree() {
    local source="$1" target="$2"
    mkdir -p "$target"
    tar -C "$source" \
        --exclude='./.git' \
        --exclude='./.env' \
        --exclude='./certs' \
        --exclude='./pkcs11' \
        --exclude='./trust' \
        --exclude='./tls' \
        --exclude='*/bin' \
        --exclude='*/obj' \
        -cf - . | tar -C "$target" -xf - \
        || die "Could not copy deployment files from $source to $target."
}

fix_deploy_ownership() {
    if [[ "$DRY_RUN" == "true" ]]; then
        return 0
    fi
    chown -R root:root "$DEPLOY_DIR"
    chmod -R go-w "$DEPLOY_DIR"
    chmod 0750 "$DEPLOY_DIR"
    chmod 0755 "$DEPLOY_DIR/certs" "$DEPLOY_DIR/pkcs11" \
        "$DEPLOY_DIR/trust" "$DEPLOY_DIR/trust/tls" "$DEPLOY_DIR/trust/code-signing" 2>/dev/null || true
    if [[ -f "$ENV_FILE" ]]; then chmod 600 "$ENV_FILE"; fi
}

assert_separate_dirs() {
    SOURCE_REAL="$(realpath -e "$SCRIPT_DIR" 2>/dev/null || true)"
    DEPLOY_REAL="$(realpath -m "$DEPLOY_DIR" 2>/dev/null || true)"
    [[ -n "$SOURCE_REAL" ]] || die "Cannot resolve the source checkout: $SCRIPT_DIR"
    [[ -n "$DEPLOY_REAL" && "$DEPLOY_REAL" != "/" ]] || die "Invalid deployment directory: $DEPLOY_DIR"
    [[ "$DEPLOY_REAL" != "$SOURCE_REAL" ]] \
        || die "The deployment directory must differ from the source checkout. Choose --dir /opt/sealforge."
    [[ "$DEPLOY_REAL" != "$SOURCE_REAL"/* ]] \
        || die "The deployment directory must be outside the source checkout: $DEPLOY_DIR"
    [[ "$SOURCE_REAL" != "$DEPLOY_REAL"/* ]] \
        || die "The deployment directory must not contain the source checkout: $DEPLOY_DIR"
}

assert_deploy_file_trust() {
    [[ "$DRY_RUN" != "true" ]] || return 0
    local path="$1" current owner group mode
    [[ -n "$path" && ( "$path" == "$DEPLOY_DIR" || "$path" == "$DEPLOY_DIR"/* ) ]] \
        || die "Refusing a file outside the deployment directory: $path"
    current="$path"
    while :; do
        [[ ! -L "$current" ]] || die "Refusing a symlinked deployment path: $current"
        [[ -e "$current" ]] || die "Deployment file is missing: $current"
        owner="$(stat -c '%u' "$current" 2>/dev/null || true)"
        group="$(stat -c '%g' "$current" 2>/dev/null || true)"
        mode="$(stat -c '%a' "$current" 2>/dev/null || true)"
        [[ "$owner" == "0" && "$group" == "0" ]] \
            || die "Refusing a deployment path not owned by root: $current"
        [[ "$mode" =~ ^[0-7]+$ ]] && (((8#$mode & 0022) == 0)) \
            || die "Refusing a deployment path writable by group or other: $current"
        [[ "$current" == "/" ]] && break
        current="$(dirname "$current")"
    done
}

assert_hotplug_deploy_trust() {
    local file path parent
    local files=(
        deploy/scripts/sealforge-hotplug-install.sh
        deploy/scripts/pcscd-hotplug-rescan
        deploy/udev/99-sealforge-token.rules
        deploy/systemd/sealforge-pcscd-hotplug.service
    )
    for file in "${files[@]}"; do
        path="$DEPLOY_DIR/$file"
        if [[ -e "$path" || -L "$path" ]]; then
            assert_deploy_file_trust "$path"
            continue
        fi

        # The file may be absent, but an existing writable parent must never
        # receive root ownership and then be populated before install.
        parent="$(dirname "$path")"
        while [[ "$parent" != "$DEPLOY_DIR" ]]; do
            if [[ -e "$parent" || -L "$parent" ]]; then
                assert_deploy_file_trust "$parent"
                break
            fi
            parent="$(dirname "$parent")"
        done
    done
}

assert_deploy_trust() {
    [[ "$DRY_RUN" != "true" ]] || return 0
    ((EUID == 0)) || return 0
    [[ -d "$DEPLOY_DIR" ]] || return 0
    assert_deploy_file_trust "$DEPLOY_DIR"
    local path owner group mode
    for path in "$DEPLOY_DIR/docker-compose.yml" \
        "$DEPLOY_DIR/docker-compose.prod.yml" "$DEPLOY_DIR/docker-compose.usb.yml" \
        "$DEPLOY_DIR/.env" "$DEPLOY_DIR/$STATE_FILE_NAME"; do
        [[ -e "$path" ]] || continue
        owner="$(stat -c '%u' "$path" 2>/dev/null || true)"
        group="$(stat -c '%g' "$path" 2>/dev/null || true)"
        mode="$(stat -c '%a' "$path" 2>/dev/null || true)"
        [[ "$owner" == "0" && "$group" == "0" ]] \
            || die "Refusing to use a deployment path not owned by root: $path
Run: chown -R root:root $DEPLOY_DIR"
        [[ "$mode" =~ ^[0-7]+$ ]] && (((8#$mode & 0022) == 0)) \
            || die "Refusing to use a deployment path writable by group or other: $path
Run: chmod -R go-w $DEPLOY_DIR"
    done
}

prepare_deploy_dir() {
    info "Preparing deployment directory: $DEPLOY_DIR"
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would prepare $DEPLOY_DIR from $SCRIPT_DIR"
        return 0
    fi

    if [[ -f "$DEPLOY_DIR/docker-compose.yml" ]]; then
        # Never chown a pre-existing deployment before proving that every
        # executable path and its parents are already root-owned and sealed.
        assert_deploy_trust
        assert_hotplug_deploy_trust
        ok "Existing deployment files found; keeping them."
    else
        assert_separate_dirs
        if [[ -d "$DEPLOY_DIR" ]]; then
            local entry base unexpected=()
            shopt -s nullglob dotglob
            for entry in "$DEPLOY_DIR"/*; do
                base="${entry##*/}"
                case "$base" in
                    backups|certs|pkcs11|trust|tls|.env|.env.example) ;;
                    *) unexpected+=("$base") ;;
                esac
            done
            shopt -u nullglob dotglob
            ((${#unexpected[@]} == 0)) \
                || die "Deployment directory contains unexpected entries: ${unexpected[*]}
Choose an empty directory with --dir or clean it manually: $DEPLOY_DIR"
        fi
        copy_tree "$SCRIPT_DIR" "$DEPLOY_DIR"
        ok "Deployment files copied."
    fi
    mkdir -p "$DEPLOY_DIR/certs" "$DEPLOY_DIR/pkcs11" \
        "$DEPLOY_DIR/trust/tls" "$DEPLOY_DIR/trust/code-signing"
    # A new copy is verified against its trusted source package before this
    # point; an existing deployment was verified above before ownership repair.
    fix_deploy_ownership
}

sync_deploy_files() {
    [[ -f "$SCRIPT_DIR/docker-compose.yml" ]] \
        || die "Source checkout is missing docker-compose.yml; cannot sync deployment files."
    assert_deploy_trust
    assert_hotplug_deploy_trust
    if [[ "$(realpath -e "$SCRIPT_DIR" 2>/dev/null || true)" == "$(realpath -m "$DEPLOY_DIR" 2>/dev/null || true)" ]]; then
        info "Already running from the deployment directory; nothing to sync."
        return 0
    fi
    assert_separate_dirs
    tui_yesno "Sync deployment files" "Copy the current Compose files, Dockerfiles and source from:

$SCRIPT_DIR

to:

$DEPLOY_DIR

.env, certs/, pkcs11/, tls/ and trust/ are never touched. Existing files
are overwritten; removed files are not deleted." || return 0
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would sync deployment files into $DEPLOY_DIR"
        return 0
    fi
    copy_tree "$SCRIPT_DIR" "$DEPLOY_DIR"
    mkdir -p "$DEPLOY_DIR/trust/tls" "$DEPLOY_DIR/trust/code-signing"
    fix_deploy_ownership
    ok "Deployment files synchronized."
}

format_env_value() {
    local value="$1"
    [[ "$value" != *"'"* ]] || { err "Single quotes are not supported in values."; return 1; }
    if [[ -z "$value" ]]; then
        printf ''
    elif [[ "$value" =~ ^[A-Za-z0-9_./:@%+=,-]*$ ]]; then
        printf '%s' "$value"
    else
        printf "'%s'" "$value"
    fi
}

write_env_file() {
    ensure_worker_memory_limit
    warn_if_host_memory_is_low
    info "Writing environment file: $ENV_FILE"
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would write environment values to $ENV_FILE (mode 600)."
        return 0
    fi
    local old_umask
    old_umask="$(umask)"
    umask 077
    local tmp
    tmp="$(mktemp "$ENV_FILE.tmp.XXXXXX")" || die "Could not create a temporary environment file."
    local key value
    {
        printf '# Managed by sealforge-tui.sh. Keep this file mode 600.\n'
        printf '# INTERNAL_API_SECRET and the SecretProtector key are auto-provisioned.\n\n'
        for key in "${ENV_KEYS[@]}"; do
            value="${VALUES[$key]:-}"
            if [[ -z "$value" && ( "$key" == SEALFORGE_*_DIGEST || "$key" == SEALFORGE_IMAGE_VERSION ) ]]; then
                continue
            fi
            printf '%s=%s\n' "$key" "$(format_env_value "$value")"
        done
    } >"$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    umask "$old_umask"
}

docker_local() {
    env -u DOCKER_HOST -u DOCKER_CONTEXT -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH \
        docker --host unix:///var/run/docker.sock "$@"
}

compose_args() {
    local -a files=(-f "$DEPLOY_DIR/docker-compose.yml")
    if [[ "$SOURCE" == "hub" ]]; then
        files+=(-f "$DEPLOY_DIR/docker-compose.prod.yml")
    fi
    if [[ "$USB" == "true" ]]; then
        files+=(-f "$DEPLOY_DIR/docker-compose.usb.yml")
    fi
    printf '%s\n' "${files[@]}"
}

compose() {
    local -a args=()
    local line key
    while IFS= read -r line; do
        args+=("$line")
    done < <(compose_args)
    docker_local compose --project-directory "$DEPLOY_DIR" -p "$PROJECT_NAME" "${args[@]}" "$@"
}

run() {
    if [[ "$DRY_RUN" == "true" ]]; then
        printf '%s[DRY-RUN]%s' "$C_DIM" "$C_RESET"
        printf ' %q' "$@"
        printf '\n'
        return 0
    fi
    "$@"
}

verify_hub_images() {
    local script="$DEPLOY_DIR/deploy/scripts/verify-production-images.sh"
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would run the production image preflight with the selected tag and digests."
        return 0
    fi
    [[ -f "$script" ]] || die "Production image preflight script not found: $script"
    info "Verifying the Docker Hub tag/digest contract ..."
    if ! (
        export SEALFORGE_IMAGE_VERSION="${VALUES[SEALFORGE_IMAGE_VERSION]}"
        export SEALFORGE_WEB_IMAGE_DIGEST="${VALUES[SEALFORGE_WEB_IMAGE_DIGEST]}"
        export SEALFORGE_WORKER_IMAGE_DIGEST="${VALUES[SEALFORGE_WORKER_IMAGE_DIGEST]}"
        cd "$DEPLOY_DIR"
        bash "$script"
    ); then
        warn "Docker Hub image preflight failed. Check the release tag/digests, docker login and the host platform, or use the local build source."
        return 1
    fi
}

# --- TLS certificate store ---------------------------------------------
# The host helper owns the persistent tls/ store. The TUI supplies effective
# settings and input paths; it never imports through a container.

tls_helper_path() {
    printf '%s' "$SCRIPT_DIR/deploy/scripts/sealforge-tls.py"
}

tls_helper() {
    local helper
    helper="$(tls_helper_path)"
    [[ -f "$helper" ]] || { err "TLS helper is missing: $helper"; return 1; }
    python3 -I "$helper" "$@"
}

tls_settings_args() {
    # One source of truth for the effective settings passed to the helper.
    printf '%s\n' \
        --public-url "${VALUES[SEALFORGE_PUBLIC_URL]:-}" \
        --https-port "${VALUES[SEALFORGE_HTTPS_PORT]:-443}" \
        --upload-mib "${VALUES[SEALFORGE_MAX_UPLOAD_SIZE]:-1024}" \
        --project-name "$PROJECT_NAME" \
        --source "$SOURCE"
    if [[ "$USB" == "true" ]]; then
        printf '%s\n' --usb
    fi
}

tls_runtime() {
    local -a args=(--dir "$DEPLOY_DIR")
    local line
    while IFS= read -r line; do
        args+=("$line")
    done < <(tls_settings_args)
    tls_helper "${args[@]}" "$@"
}

tls_validate_settings() {
    local cert="${1:-}" key="${2:-}" ca="${3:-}"
    local -a args=()
    local line
    while IFS= read -r line; do
        args+=("$line")
    done < <(tls_settings_args)
    args+=(validate)
    if [[ -n "$cert" ]]; then
        args+=(--cert "$cert" --key "$key")
        [[ -n "$ca" ]] && args+=(--ca "$ca")
    fi
    tls_helper "${args[@]}"
}

tls_validate_supplied() {
    [[ -n "${TLS_IMPORT_CERT:-}" ]] || return 0
    [[ -f "$TLS_IMPORT_CERT" && -r "$TLS_IMPORT_CERT" ]] \
        || { err "TLS certificate is not readable: $TLS_IMPORT_CERT"; return 1; }
    [[ -f "$TLS_IMPORT_KEY" && -r "$TLS_IMPORT_KEY" ]] \
        || { err "TLS private key is not readable: $TLS_IMPORT_KEY"; return 1; }
    if [[ -n "${TLS_IMPORT_CA:-}" ]]; then
        [[ -f "$TLS_IMPORT_CA" && -r "$TLS_IMPORT_CA" ]] \
            || { err "TLS CA is not readable: $TLS_IMPORT_CA"; return 1; }
    fi
    if ! tls_validate_settings "$TLS_IMPORT_CERT" "$TLS_IMPORT_KEY" "${TLS_IMPORT_CA:-}"; then
        tui_msg "TLS certificate rejected" "SealForge did not accept the supplied certificate and key.

The terminal log shows the exact validation failure. Fix the files and rerun the install; a failed import is never treated as 'skip'."
        return 1
    fi
    ok "TLS certificate validated; it is imported before the first start."
}

# The helper rechecks the stored paths; this fails early before .env is written.
tls_check_path_overlap() {
    local store key value path
    store="$(realpath -m "$DEPLOY_DIR/tls" 2>/dev/null || true)"
    [[ -n "$store" ]] || return 0
    for key in PKCS11_DIR TRUST_DIR; do
        value="${VALUES[$key]:-}"
        [[ -n "$value" ]] || continue
        if [[ "$value" == /* ]]; then
            path="$(realpath -m "$value" 2>/dev/null || true)"
        else
            path="$(realpath -m "$DEPLOY_DIR/$value" 2>/dev/null || true)"
        fi
        [[ -n "$path" ]] || continue
        case "$store" in
            "$path"|"$path"/*)
                tui_msg "TLS path overlap" "$key resolves to $path, which overlaps the managed TLS store at $store. Choose a directory outside tls/."
                return 1 ;;
        esac
        case "$path" in
            "$store"|"$store"/*)
                tui_msg "TLS path overlap" "$key resolves to $path, which overlaps the managed TLS store at $store. Choose a directory outside tls/."
                return 1 ;;
        esac
    done
    return 0
}

# Recheck the final effective settings after Advanced settings changed them.
tls_validate_final_settings() {
    tls_check_path_overlap || return 1
    if ! tls_validate_settings "${TLS_IMPORT_CERT:-}" "${TLS_IMPORT_KEY:-}" "${TLS_IMPORT_CA:-}"; then
        tui_msg "TLS settings rejected" "The final public URL, HTTPS port or certificate input did not pass TLS validation.

Fix the settings and retry; nothing was written."
        return 1
    fi
    return 0
}

tls_active_exists() {
    [[ -f "$DEPLOY_DIR/tls/active/fullchain.pem" ]]
}

# Fresh installs initialize once, before the .env is written and before up.
# A retry keeps the same generated self-signed pair instead of replacing it.
tls_init_if_needed() {
    if tls_active_exists; then
        if [[ -n "${TLS_IMPORT_CERT:-}" ]]; then
            err "The TLS store at $DEPLOY_DIR/tls is already initialized. Replace the certificate from the TLS menu instead of re-running the first install."
            return 1
        fi
        return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        if [[ -n "${TLS_IMPORT_CERT:-}" ]]; then
            dim "[DRY-RUN] Would initialize the managed TLS store from $TLS_IMPORT_CERT and $TLS_IMPORT_KEY."
        else
            dim "[DRY-RUN] Would initialize the managed TLS store with one self-signed certificate."
        fi
        return 0
    fi
    local -a args=()
    if [[ -n "${TLS_IMPORT_CERT:-}" ]]; then
        args+=(--cert "$TLS_IMPORT_CERT" --key "$TLS_IMPORT_KEY")
        [[ -n "${TLS_IMPORT_CA:-}" ]] && args+=(--ca "$TLS_IMPORT_CA")
    fi
    if ! tls_runtime init "${args[@]}"; then
        err "TLS store initialization failed. The deployment was not marked installed and was not started."
        return 1
    fi
    return 0
}

# Guided first-install path: the stack starts with the self-signed certificate,
# while the pending key/CSR is generated for a later CA-signed replacement.
show_pending_csr() {
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would generate a pending key and CSR in the host TLS store."
        return 0
    fi
    local csr_path="$DEPLOY_DIR/tls/pending/request.csr"
    if ! tls_runtime csr >/dev/null; then
        TLS_PREPARE_CSR=false
        warn "Pending CSR generation failed. After installation, retry from TLS certificate → Generate a CSR for a new private key."
        return 0
    fi
    tui_text "Certificate signing request" "The stack will start with the self-signed certificate.

The certificate signing request (CSR) was saved to:
  $csr_path

Send this file to your CA. After installation, open TLS certificate → Install a signed certificate and provide the returned chain.

The pending private key stays in $DEPLOY_DIR/tls/pending."
}

# Non-fresh changes validate the prospective settings before the .env is saved.
tls_prepare_check() {    tls_check_path_overlap || return 1
    if ! tls_runtime prepare --check; then
        tui_msg "TLS settings rejected" "The saved TLS store does not match the prospective public URL, HTTPS port or deployment overlays.

Fix the settings and retry; nothing was written."
        return 1
    fi
    return 0
}

# Recheck the saved paths and render the initial or upgrade configuration.
tls_prepare_effective() {
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would validate the effective TLS settings before start."
        return 0
    fi
    tls_runtime prepare
}

wait_health() {
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would verify the TLS endpoint and application health with the host helper."
        return 0
    fi
    info "Waiting for the verified TLS health endpoint ..."
    if tls_runtime probe --health; then
        return 0
    fi
    warn "TLS endpoint or application health verification failed."
    return 1
}

deploy_stack() {
    if [[ "$SOURCE" == "hub" ]]; then
        local hub_key
        for hub_key in SEALFORGE_IMAGE_VERSION SEALFORGE_WEB_IMAGE_DIGEST \
            SEALFORGE_WORKER_IMAGE_DIGEST; do
            validate_setting "$hub_key" "${VALUES[$hub_key]:-}" || {
                tui_msg "Docker Hub inputs" "Docker Hub mode requires a verified, signed release metadata set.

Run the signed release bootstrap (bootstrap.sh) to supply the release tag and
image digests; they cannot be entered manually."
                return 1
            }
        done
    fi
    info "Validating the merged Compose model ..."
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would run docker compose config --quiet."
    elif ! compose config --quiet; then
        warn "Compose validation failed. Fix the settings and retry."
        return 1
    fi

    if [[ "$SOURCE" == "hub" ]]; then
        verify_hub_images || return 1
        if ! run compose pull; then
            warn "Image pull failed. Check Docker Hub access and credentials."
            return 1
        fi
    else
        if ! run compose build --pull; then
            warn "Image build failed. Fix the build error and retry."
            return 1
        fi
        if ! run compose pull nginx; then
            warn "Nginx image pull failed. Check registry access and retry."
            return 1
        fi
    fi

    local nginx_id_before="" nginx_id_after="" conf_hash_before="" conf_hash_after=""
    if [[ "$DRY_RUN" != "true" ]]; then
        nginx_id_before="$(compose ps -q nginx 2>/dev/null || true)"
        local conf="$DEPLOY_DIR/tls/active/instance.conf"
        if [[ -f "$conf" ]]; then
            conf_hash_before="$(sha256sum "$conf" | awk '{print $1}')"
        fi
    fi

    if ! tls_prepare_effective; then
        warn "TLS configuration preparation failed. The stack was not started."
        return 1
    fi

    info "Starting the stack ..."
    if [[ "$DRY_RUN" == "true" ]]; then
        ok "Dry run complete. No host changes were made."
        return 0
    fi
    if ! run compose up -d --remove-orphans; then
        warn "Compose startup failed. Inspect the service logs from Services → Show logs."
        return 1
    fi

    nginx_id_after="$(compose ps -q nginx 2>/dev/null || true)"
    if [[ -n "$nginx_id_before" && "$nginx_id_before" == "$nginx_id_after" ]]; then
        if [[ -f "$conf" ]]; then
            conf_hash_after="$(sha256sum "$conf" | awk '{print $1}')"
        fi
        if [[ -n "$conf_hash_before" && "$conf_hash_before" != "$conf_hash_after" ]]; then
            info "Recreating nginx to load the updated proxy configuration ..."
            if ! compose up -d --no-deps --force-recreate --no-build --pull never nginx; then
                warn "nginx recreation failed after the TLS configuration changed."
                return 1
            fi
        fi
    fi

    if wait_health; then
        ok "SealForge is healthy."
    else
        warn "Health check did not pass. Recent service status:"
        compose ps || true
        warn "Inspect logs from Services → Show logs. The deployment was kept for troubleshooting."
        return 1
    fi
}

install_hotplug() {
    local script="$DEPLOY_DIR/deploy/scripts/sealforge-hotplug-install.sh"
    if [[ "$USB" != "true" ]]; then
        if [[ "$HOTPLUG_INSTALLED" == "true" && -f "$script" ]]; then
            if tui_yesno "USB hotplug" "The USB overlay is disabled but the hotplug chain installed by this TUI is still present. Remove it?"; then
                assert_deploy_file_trust "$script"
                run bash "$script" uninstall || warn "Hotplug removal failed."
                HOTPLUG_INSTALLED=false
            fi
        fi
        maybe_restore_host_pcscd
        return 0
    fi
    if ! command -v systemctl >/dev/null 2>&1; then
        warn "USB hotplug helper needs systemd/udev; skipping its installation."
        return 0
    fi
    [[ -f "$script" ]] || { tui_msg "Hotplug" "Hotplug installer not found: $script"; return 0; }
    assert_deploy_file_trust "$script"
    info "Installing the USB hotplug chain ..."
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would run $script install $PROJECT_NAME"
        return 0
    fi
    if bash "$script" install "$PROJECT_NAME"; then
        HOTPLUG_INSTALLED=true
        return 0
    fi
    warn "USB hotplug installation failed. The stack is running; fix the helper and redeploy from Environment settings."
    return 0
}

first_run_summary() {
    local text="Installation succeeded.

URL:          ${VALUES[SEALFORGE_PUBLIC_URL]}
Project:      $PROJECT_NAME
Directory:    $DEPLOY_DIR
Source:       $SOURCE
USB overlay:  $USB

First sign-in:
  1. If no administrator was created, choose Deployment → Set up first administrator.
  2. Open ${VALUES[SEALFORGE_PUBLIC_URL]} on a trusted network.
  3. Sign in to enroll MFA and save the recovery codes, then sign in again.
  4. Enroll the token under Admin → Tokens and grant a Signing Permission.
  5. Open TLS certificate in this menu to confirm the active certificate.
     A freshly generated self-signed certificate is not trusted by clients
     until you import a CA-issued certificate and trust its CA root.

Use Backups to keep an encrypted copy of this installation."
    if [[ "$TLS_PREPARE_CSR" == "true" && "$DRY_RUN" != "true" ]]; then
        text+="

A pending CSR is ready:
  $DEPLOY_DIR/tls/pending/request.csr
Send it to your CA, then install the response from TLS certificate →
Install a signed certificate."
    fi
    tui_text "Installation succeeded" "$text"
}

# --- commands ----------------------------------------------------------

cmd_install() {
    local fresh_install=false
    preflight
    assert_deploy_trust

    if [[ -f "$STATE_FILE" ]]; then
        if ! tui_yesno "Existing deployment" "A TUI deployment already exists at $DEPLOY_DIR.

Reconfigure and redeploy it with the current settings?"; then
            return 0
        fi
        init_values
        settings_menu || return 0
        tls_prepare_check || return 0
        prepare_deploy_dir
        if [[ "$DB_SECRET_CHANGED" == "true" ]]; then
            tui_msg "Database credentials changed" "Changing the PostgreSQL user or passwords in .env does not change an existing PostgreSQL role or database.

Apply the change to PostgreSQL separately, or keep the original credentials.
The worker role password is reconciled by the Web service on startup."
        fi
    else
        fresh_install=true
        ensure_age || return 1
        init_values
        first_run_wizard || return 0
        check_project_collision || return 0
        prepare_deploy_dir
        if ! tls_init_if_needed; then
            tui_msg "Installation failed" "The managed TLS store could not be initialized.

Fix the certificate input or TLS store and retry."
            return 1
        fi
        if [[ "$TLS_PREPARE_CSR" == "true" ]]; then
            show_pending_csr
        fi
    fi

    write_env_file
    save_state
    if deploy_stack; then
        install_hotplug
        save_state
        if [[ "$fresh_install" == "true" ]]; then
            cmd_setup_admin
        fi
        first_run_summary
        return 0
    fi
    tui_msg "Installation failed" "Installation did not complete. The stack was not started or did not pass health checks.

Review the messages above and the service logs, fix the reported problem, then retry."
    return 1
}

cmd_settings() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    assert_deploy_trust
    preflight
    init_values
    settings_menu || return 0
    if [[ "$DB_SECRET_CHANGED" == "true" ]]; then
        tui_msg "Database credentials changed" "Changing the PostgreSQL user or passwords in .env does not change an existing PostgreSQL role or database.

Apply the change to PostgreSQL separately, or keep the original credentials."
    fi
    tui_text "Review" "$(review_text)"
    tui_yesno "Apply settings" "Write the settings and redeploy now?" || return 0
    tls_prepare_check || return 0
    write_env_file
    save_state
    if deploy_stack; then
        install_hotplug
        save_state
    fi
}

cmd_deployment_menu() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    assert_deploy_trust
    local release_label="${SEALFORGE_RELEASE_TAG:-development}"
    local -a actions=(
        reconfigure "Reconfigure deployment"
    )
    if [[ "$SOURCE" == "hub" ]]; then
        actions+=(upgrade "Upgrade from Docker Hub (pinned tag)")
    elif [[ "$SOURCE" == "local" ]]; then
        actions+=(sync "Sync deployment files from source")
    fi
    actions+=(
        setupadmin "Set up first administrator"
        uninstall "Uninstall / remove data"
        back "Back to main menu"
    )
    local choice
    choice=$(tui_menu "Deployment" "Release:   $release_label\nSource:    $SOURCE\nDirectory: $DEPLOY_DIR" "${actions[@]}") || return 0
    case "$choice" in
        reconfigure) cmd_install ;;
        upgrade) cmd_upgrade ;;
        sync) sync_deploy_files ;;
        setupadmin) cmd_setup_admin ;;
        uninstall) cmd_uninstall ;;
        back) return 0 ;;
    esac
}

cmd_status() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    init_values
    local text="Project: $PROJECT_NAME
Directory: $DEPLOY_DIR
Source: $SOURCE
USB: $USB

"
    text+="$(compose ps 2>&1 || true)"
    text+=$'\n'
    text+="$(tls_runtime status 2>&1 || true)"
    if tls_runtime probe --health >/dev/null 2>&1; then
        text+=$'\n\nHealth: OK (verified TLS endpoint)'
    else
        text+=$'\n\nHealth: NOT REPORTED'
    fi
    tui_text "Status" "$text"
}

cmd_logs() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    local choice
    choice=$(tui_menu "Logs" "Select a service to tail (last 120 lines)." \
        all "All services" \
        sealforge-web "Web / API" \
        sealforge-worker-jsign "Signing worker" \
        nginx "Nginx" \
        postgres "PostgreSQL" \
        sealforge-pcscd "pcscd sidecar") || return 0
    local output
    if [[ "$choice" == "all" ]]; then
        output="$(compose logs --tail 120 2>&1 || true)"
    else
        output="$(compose logs --tail 120 "$choice" 2>&1 || true)"
    fi
    tui_text "Logs — $choice" "$output"
}

# --- service control ---------------------------------------------------

service_control_has_containers() {
    [[ -n "$(compose ps -q --all 2>/dev/null | head -n 1)" ]]
}

service_control_is_running() {
    [[ -n "$(compose ps -q 2>/dev/null | head -n 1)" ]]
}

service_control_action() {
    local action="$1"
    case "$action" in
        start)
            info "Starting all services ..."
            if ! tls_prepare_effective; then
                warn "TLS configuration preparation failed. The stack was not started."
                return 1
            fi
            if ! run compose up -d --remove-orphans; then
                warn "Compose startup failed. Inspect the service logs from Services → Show logs."
                return 1
            fi
            if wait_health; then
                ok "All services are running and healthy."
            else
                warn "Health check did not pass. The stack was kept for troubleshooting."
                compose ps || true
                return 1
            fi
            ;;
        stop)
            if ! service_control_is_running; then
                info "No running services were found."
                return 0
            fi
            tui_yesno "Stop all services" "This stops Web, nginx, the signing worker, PostgreSQL and the pcscd sidecar.

Containers, volumes and images are kept. Active sessions and signing jobs
are interrupted, and the in-memory worker PIN is lost. Use Start to bring
the stack back." || return 0
            if ! run compose stop; then
                warn "Compose stop reported an error."
                return 1
            fi
            ok "All services stopped."
            compose ps || true
            ;;
        restart)
            if ! service_control_has_containers; then
                warn "No containers were found. Use Start to deploy the stack."
                return 0
            fi
            tui_yesno "Restart all services" "This restarts Web, nginx, the signing worker, PostgreSQL and the pcscd sidecar.

Active sessions and signing jobs are interrupted, and the in-memory worker
PIN is lost. Containers, volumes and images are kept." || return 0
            if ! run compose restart; then
                warn "Compose restart reported an error."
                return 1
            fi
            if wait_health; then
                ok "All services restarted and healthy."
            else
                warn "Health check did not pass after restart. Inspect the logs from Services → Show logs."
                compose ps || true
                return 1
            fi
            ;;
    esac
}

cmd_services_menu() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    init_values
    assert_deploy_trust
    local choice
    choice=$(tui_menu "Services" "Project: $PROJECT_NAME
Directory: $DEPLOY_DIR

$(compose ps 2>&1 || true)" \
        status "Status and health" \
        logs "Show logs" \
        start "Start all services" \
        stop "Stop all services" \
        restart "Restart all services" \
        back "Back to main menu") || return 0
    case "$choice" in
        status) cmd_status ;;
        logs) cmd_logs ;;
        start|stop|restart) service_control_action "$choice" ;;
        back) return 0 ;;
    esac
}

# --- USB token / hotplug -----------------------------------------------

readonly HOTPLUG_HELPER=/usr/local/libexec/sealforge/pcscd-hotplug-rescan
readonly HOTPLUG_RULE=/etc/udev/rules.d/99-sealforge-token.rules
readonly HOTPLUG_UNIT=/etc/systemd/system/sealforge-pcscd-hotplug.service
readonly HOTPLUG_PROJECT_FILE=/etc/sealforge/pcscd-project

hotplug_chain_present() {
    [[ -f "$HOTPLUG_HELPER" && -f "$HOTPLUG_RULE" && -f "$HOTPLUG_UNIT" ]]
}

hotplug_service_state() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl is-active sealforge-pcscd-hotplug.service 2>/dev/null || true
    else
        printf 'systemd unavailable'
    fi
}

hotplug_service_result() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl show --property=Result --value sealforge-pcscd-hotplug.service 2>/dev/null || true
    fi
}

hotplug_configured_project() {
    if [[ -f "$HOTPLUG_PROJECT_FILE" ]]; then
        sed -n '1p' "$HOTPLUG_PROJECT_FILE" 2>/dev/null || true
    else
        printf 'sealforge'
    fi
}

host_pcscd_unit_present() {
    [[ -n "$(systemctl list-unit-files "$1" --no-legend 2>/dev/null || true)" ]]
}

host_pcscd_unit_state() {
    local active enabled
    active="$(systemctl is-active "$1" 2>/dev/null || true)"
    enabled="$(systemctl is-enabled "$1" 2>/dev/null || true)"
    printf '%s (%s)' "${active:-unknown}" "${enabled:-unknown}"
}

host_pcscd_active_any() {
    local unit
    for unit in pcscd.socket pcscd.service; do
        systemctl is-active --quiet "$unit" 2>/dev/null && return 0
    done
    return 1
}

host_pcscd_enabled_state_is_disableable() {
    [[ "$1" == "enabled" || "$1" == "enabled-runtime" ]]
}

restore_host_pcscd_impl() {
    local unit was_active enabled_state failed=0 started=false
    for unit in pcscd.socket pcscd.service; do
        host_pcscd_unit_present "$unit" || continue
        case "$unit" in
            pcscd.socket)
                was_active="$HOST_PCSCD_SOCKET_WAS_ACTIVE"
                enabled_state="$HOST_PCSCD_SOCKET_ENABLED_STATE" ;;
            pcscd.service)
                was_active="$HOST_PCSCD_SERVICE_WAS_ACTIVE"
                enabled_state="$HOST_PCSCD_SERVICE_ENABLED_STATE" ;;
        esac
        if host_pcscd_enabled_state_is_disableable "$enabled_state"; then
            run systemctl enable "$unit" || failed=1
        fi
        if [[ "$was_active" == "true" ]]; then
            run systemctl start "$unit" || failed=1
            started=true
        fi
    done
    if ((failed)); then
        tui_msg "Host pcscd" "Host pcscd restore did not complete. Inspect the host unit state and retry."
        return 1
    fi
    if [[ "$DRY_RUN" != "true" ]]; then
        HOST_PCSCD_STOPPED=false
        HOST_PCSCD_SOCKET_WAS_ACTIVE=false
        HOST_PCSCD_SOCKET_ENABLED_STATE=unknown
        HOST_PCSCD_SERVICE_WAS_ACTIVE=false
        HOST_PCSCD_SERVICE_ENABLED_STATE=unknown
        save_state
    fi
    if [[ "$started" == "true" ]]; then
        ok "Host pcscd restored to its original active/enabled state."
    else
        ok "Host pcscd re-enabled where it was enabled before; it stays stopped because it was not active before."
    fi
}

maybe_restore_host_pcscd() {
    [[ "$HOST_PCSCD_STOPPED" == "true" ]] || return 0
    tui_yesno "Host pcscd" "This TUI stopped the host pcscd units and disabled the ones it could.

Restore their original active/enabled state now?" || return 0
    restore_host_pcscd_impl || true
}

cmd_usb_stop_host_pcscd() {
    if ! command -v systemctl >/dev/null 2>&1; then
        tui_msg "Host pcscd" "systemctl is unavailable; host pcscd state cannot be changed."
        return 0
    fi
    if [[ "$HOST_PCSCD_STOPPED" == "true" ]]; then
        info "This TUI already stopped the host pcscd units. Use Restore host pcscd to reverse it."
        return 0
    fi

    local unit active enabled_state any_active=false any_enabled=false
    HOST_PCSCD_SOCKET_WAS_ACTIVE=false
    HOST_PCSCD_SOCKET_ENABLED_STATE=unknown
    HOST_PCSCD_SERVICE_WAS_ACTIVE=false
    HOST_PCSCD_SERVICE_ENABLED_STATE=unknown
    for unit in pcscd.socket pcscd.service; do
        active=false
        enabled_state="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
        enabled_state="${enabled_state:-unknown}"
        systemctl is-active --quiet "$unit" 2>/dev/null && active=true
        case "$unit" in
            pcscd.socket)
                HOST_PCSCD_SOCKET_WAS_ACTIVE="$active"
                HOST_PCSCD_SOCKET_ENABLED_STATE="$enabled_state" ;;
            pcscd.service)
                HOST_PCSCD_SERVICE_WAS_ACTIVE="$active"
                HOST_PCSCD_SERVICE_ENABLED_STATE="$enabled_state" ;;
        esac
        [[ "$active" == "true" ]] && any_active=true
        if host_pcscd_enabled_state_is_disableable "$enabled_state"; then
            any_enabled=true
        fi
    done
    if [[ "$any_active" != "true" && "$any_enabled" != "true" ]]; then
        tui_msg "Host pcscd" "The host pcscd.service and pcscd.socket units are not active and no disableable unit is enabled; there is nothing to stop."
        return 0
    fi

    tui_yesno "Stop host pcscd" "Stop the host pcscd units?

The host smart-card stack stops working until restored. The socket and any
enabled service are disabled so activation cannot restart them; a static or
indirect unit is only stopped. The TUI records each unit's original state and
offers Restore host pcscd afterwards. Do this only when the host pcscd service
holds the USB reader and the worker sees no reader." || return 0

    # Persist the original per-unit state before changing anything so a partial
    # stop/disable still leaves a restore path.
    if [[ "$DRY_RUN" != "true" ]]; then
        HOST_PCSCD_STOPPED=true
        save_state
    fi

    local failed=0
    for unit in pcscd.socket pcscd.service; do
        host_pcscd_unit_present "$unit" || continue
        case "$unit" in
            pcscd.socket) enabled_state="$HOST_PCSCD_SOCKET_ENABLED_STATE" ;;
            pcscd.service) enabled_state="$HOST_PCSCD_SERVICE_ENABLED_STATE" ;;
        esac
        run systemctl stop "$unit" || failed=1
        if host_pcscd_enabled_state_is_disableable "$enabled_state"; then
            run systemctl disable "$unit" || failed=1
        fi
    done
    if ((failed)); then
        tui_msg "Host pcscd" "Host pcscd stop/disable did not complete. Use Restore host pcscd to return to the recorded state."
        return 1
    fi
    ok "Host pcscd stopped; disableable units were disabled. Restart the pcscd sidecar, then use Restore host pcscd when finished."
}

cmd_usb_restore_host_pcscd() {
    if ! command -v systemctl >/dev/null 2>&1; then
        tui_msg "Host pcscd" "systemctl is unavailable; host pcscd state cannot be changed."
        return 0
    fi
    if [[ "$HOST_PCSCD_STOPPED" != "true" ]]; then
        tui_msg "Host pcscd" "This TUI has no record of stopping the host pcscd units."
        return 0
    fi
    tui_yesno "Restore host pcscd" "Restore the host pcscd units to the state recorded before this TUI stopped them?

Units that were active before are started again. Units that were not active
before stay stopped; they are only re-enabled if they were enabled before." || return 0
    restore_host_pcscd_impl || true
}

usb_status_text() {
    local chain="not installed" service state configured
    hotplug_chain_present && chain="installed"
    service="$(hotplug_service_state)"
    [[ -n "$service" ]] || service="unknown"
    configured="$(hotplug_configured_project)"
    printf 'TUI release: %s\nProject: %s\nUSB overlay: %s\nHotplug chain: %s\nService: %s\nLast result: %s\nConfigured project: %s\n' \
        "${SEALFORGE_RELEASE_TAG:-development}" "$PROJECT_NAME" "$USB" "$chain" "$service" "$(hotplug_service_result)" "$configured"
    if command -v systemctl >/dev/null 2>&1; then
        printf 'Host pcscd.service: %s\nHost pcscd.socket: %s\n' \
            "$(host_pcscd_unit_state pcscd.service)" \
            "$(host_pcscd_unit_state pcscd.socket)"
        if host_pcscd_active_any; then
            printf '\nThe host pcscd service is active and can hold the USB reader, so the\nworker sidecar may see no readers. Stop it only on explicit confirmation.\n'
        fi
        if [[ "$HOST_PCSCD_STOPPED" == "true" ]]; then
            printf '\nThis TUI stopped the host pcscd units. Use Restore host pcscd to\nreturn them to the original state:\n  pcscd.socket  active-before: %s, enabled-state-before: %s\n  pcscd.service active-before: %s, enabled-state-before: %s\n' \
                "$HOST_PCSCD_SOCKET_WAS_ACTIVE" "$HOST_PCSCD_SOCKET_ENABLED_STATE" \
                "$HOST_PCSCD_SERVICE_WAS_ACTIVE" "$HOST_PCSCD_SERVICE_ENABLED_STATE"
        fi
    fi
    if ! command -v systemctl >/dev/null 2>&1 || ! command -v udevadm >/dev/null 2>&1; then
        printf '\nsystemd and udev are required for hotplug; one is unavailable.\n'
    fi
}

cmd_usb_diagnostics() {
    if [[ "$USB" != "true" ]]; then
        tui_msg "USB diagnostics" "The USB token overlay is disabled. Enable it in Environment settings first."
        return 0
    fi
    local output="" module
    output+=$'== Host USB ==\n'
    output+="$(lsusb 2>&1 || printf 'lsusb is unavailable.\n')"$'\n'
    output+=$'== PC/SC readers ==\n'
    output+="$(compose exec -T sealforge-worker-jsign \
        sh -c 'opensc-tool --list-readers; opensc-tool -a' 2>&1 || true)"$'\n'
    output+=$'== USB device nodes in the pcscd sidecar ==\n'
    output+="$(compose exec -T sealforge-pcscd \
        sh -c 'ls -l /dev/bus/usb/*/* 2>/dev/null || echo "no USB nodes"' 2>&1 || true)"$'\n'
    output+=$'== PKCS#11 files visible to the worker ==\n'
    output+="$(compose exec -T sealforge-worker-jsign \
        sh -c 'ls -1A /usr/lib/pkcs11 | sort' 2>&1 || true)"$'\n'
    output+=$'== Worker PC/SC reachability ==\n'
    output+="$(usb_probe_worker)"$'\n'
    output+=$'== Last hotplug service lines ==\n'
    output+="$(journalctl -u sealforge-pcscd-hotplug.service --no-pager -n 20 2>&1 || true)"

    module="$(tui_input "PKCS#11 module" "Absolute module path inside the worker. Leave empty to skip slot/object inspection." "")" || return 0
    if [[ -n "$module" ]]; then
        output+=$'\n== PKCS#11 slots ==\n'
        output+="$(compose exec -T sealforge-worker-jsign \
            pkcs11-tool --module "$module" -L 2>&1 || true)"$'\n'
        output+=$'== Token objects ==\n'
        output+="$(compose exec -T sealforge-worker-jsign \
            pkcs11-tool --module "$module" -O 2>&1 || true)"
    fi
    tui_text "USB token diagnostics" "$output"
}

usb_probe_worker() {
    local output="" attempt
    for attempt in 1 2 3 4 5; do
        output="$(compose exec -T sealforge-worker-jsign \
            /app/SealForge.Worker.Jsign --pcsc-reachability-child /run/pcscd/pcscd.comm 2>&1 || true)"
        [[ "$output" == "Reachable readers="* ]] && break
        [[ "$DRY_RUN" == "true" ]] && break
        sleep 1
    done
    printf '%s' "${output:-no response}"
}

usb_show_failure() {
    local title="$1" output="$2"
    tui_text "$title" "${output:-No command output was captured.}"
}

hotplug_installer_path() {
    local source="$SCRIPT_DIR/deploy/scripts/sealforge-hotplug-install.sh"
    if [[ "$SCRIPT_DIR" == "$DEPLOY_DIR" ]]; then
        printf '%s' "$DEPLOY_DIR/deploy/scripts/sealforge-hotplug-install.sh"
        return 0
    fi

    # The release bundle is extracted under /tmp, whose world-writable parent
    # is intentionally rejected by the installer's source trust check. Stage
    # only the four hotplug artifacts inside the root-owned deployment.
    local stage="$DEPLOY_DIR/.sealforge-hotplug-stage"
    rm -rf "$stage"
    install -d -o 0 -g 0 -m 0750 "$stage" "$stage/scripts" "$stage/udev" "$stage/systemd"
    install -o 0 -g 0 -m 0750         "$SCRIPT_DIR/deploy/scripts/sealforge-hotplug-install.sh"         "$SCRIPT_DIR/deploy/scripts/pcscd-hotplug-rescan" "$stage/scripts/"
    install -o 0 -g 0 -m 0644         "$SCRIPT_DIR/deploy/udev/99-sealforge-token.rules" "$stage/udev/"
    install -o 0 -g 0 -m 0644         "$SCRIPT_DIR/deploy/systemd/sealforge-pcscd-hotplug.service" "$stage/systemd/"
    printf '%s' "$stage/scripts/sealforge-hotplug-install.sh"
}

cleanup_hotplug_stage() {
    rm -rf "$DEPLOY_DIR/.sealforge-hotplug-stage"
}

cmd_usb_repair() {
    if [[ "$USB" != "true" ]]; then
        tui_msg "USB overlay disabled" "Enable the USB token overlay in Environment settings first."
        return 0
    fi
    if ! command -v systemctl >/dev/null 2>&1 || ! command -v udevadm >/dev/null 2>&1; then
        tui_msg "Hotplug unavailable" "systemd and udev are required for automatic hotplug. The stack can still use the USB overlay."
        return 0
    fi
    local script
    script="$(hotplug_installer_path)"
    [[ -f "$script" ]] || { tui_msg "USB repair" "Hotplug installer is missing: $script"; return 0; }
    [[ "$script" != "$DEPLOY_DIR"/* ]] || assert_deploy_file_trust "$script"
    tui_yesno "Repair USB stack" "Repair the host hotplug chain, restart the pcscd sidecar, and verify the reader?

This writes root-owned udev/systemd files and briefly restarts pcscd. The signing
worker is not restarted by this action." || return 0

    local output
    if ! output="$(run bash "$script" install "$PROJECT_NAME" 2>&1)"; then
        cleanup_hotplug_stage
        usb_show_failure "USB repair failed" "$output"
        return 1
    fi
    cleanup_hotplug_stage
    if [[ "$DRY_RUN" != "true" ]]; then
        HOTPLUG_INSTALLED=true
        save_state
    fi

    if [[ "$DRY_RUN" == "true" ]]; then
        tui_msg "USB repair" "Dry run: the hotplug chain and service restart were not applied."
        return 0
    fi
    cmd_usb_rescan
}

cmd_usb_install() {
    if [[ "$USB" != "true" ]]; then
        tui_msg "USB overlay disabled" "Enable the USB token overlay in Environment settings first."
        return 0
    fi
    if ! command -v systemctl >/dev/null 2>&1 || ! command -v udevadm >/dev/null 2>&1; then
        tui_msg "Hotplug unavailable" "systemd and udev are required for USB hotplug. The stack still runs without it.

After replugging the token, restart the pcscd sidecar from this menu."
        return 0
    fi
    local script
    script="$(hotplug_installer_path)"
    [[ -f "$script" ]] || { tui_msg "Hotplug" "Hotplug installer not found: $script"; return 0; }
    [[ "$script" != "$DEPLOY_DIR"/* ]] || assert_deploy_file_trust "$script"
    tui_yesno "Install USB hotplug" "Install or repair the host udev/systemd chain for project '$PROJECT_NAME'?

This writes root-owned files under /usr/local/libexec, /etc/udev and
/etc/systemd. The USB overlay must already be enabled." || return 0
    local output
    if ! output="$(run bash "$script" install "$PROJECT_NAME" 2>&1)"; then
        cleanup_hotplug_stage
        usb_show_failure "USB hotplug installation failed" "$output"
        return 1
    fi
    cleanup_hotplug_stage
    if [[ "$DRY_RUN" != "true" ]]; then
        HOTPLUG_INSTALLED=true
        save_state
    fi
    tui_msg "USB hotplug" "The host udev/systemd chain was installed or repaired."
}

cmd_usb_remove() {
    if ! hotplug_chain_present; then
        if [[ "$HOTPLUG_INSTALLED" == "true" && "$DRY_RUN" != "true" ]]; then
            HOTPLUG_INSTALLED=false
            save_state
        fi
        tui_msg "Hotplug" "No USB hotplug chain is installed."
        return 0
    fi
    tui_yesno "Remove USB hotplug" "Remove the host udev/systemd hotplug chain?

Containers and the USB overlay are not changed. After replugging the token,
the pcscd sidecar must be restarted manually from this menu." || return 0
    local script
    script="$(hotplug_installer_path)"
    [[ -f "$script" ]] || { tui_msg "Hotplug" "Hotplug installer not found: $script"; return 0; }
    [[ "$script" != "$DEPLOY_DIR"/* ]] || assert_deploy_file_trust "$script"
    local output
    if ! output="$(run bash "$script" uninstall 2>&1)"; then
        cleanup_hotplug_stage
        usb_show_failure "USB hotplug removal failed" "$output"
        return 1
    fi
    cleanup_hotplug_stage
    if [[ "$DRY_RUN" != "true" ]]; then
        HOTPLUG_INSTALLED=false
        save_state
    fi
    tui_msg "USB hotplug" "The host udev/systemd chain was removed."
}

cmd_usb_rescan() {
    if ! hotplug_chain_present; then
        tui_msg "Hotplug service" "No USB hotplug chain is installed. Run Repair USB stack first."
        return 0
    fi
    if ! command -v systemctl >/dev/null 2>&1; then
        tui_msg "Hotplug service" "systemctl is unavailable."
        return 0
    fi
    local output journal result
    run systemctl reset-failed sealforge-pcscd-hotplug.service >/dev/null 2>&1 || true
    if ! output="$(run systemctl restart sealforge-pcscd-hotplug.service 2>&1)"; then
        journal="$(journalctl -u sealforge-pcscd-hotplug.service --no-pager -n 25 2>&1 || true)"
        usb_show_failure "Hotplug service failed" "$output"$'\n\n'"$journal"
        return 1
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        tui_msg "Hotplug service" "Dry run: the service was not restarted."
        return 0
    fi
    result="$(hotplug_service_result)"
    output="$(usb_probe_worker)"
    journal="$(journalctl -u sealforge-pcscd-hotplug.service --no-pager -n 12 2>&1 || true)"
    tui_text "Hotplug service restarted" "Service result: ${result:-unknown}

PC/SC: $output

Recent service log:
$journal"
}

cmd_usb_restart_sidecar() {
    if [[ "$USB" != "true" ]]; then
        tui_msg "pcscd restart" "The USB overlay is disabled."
        return 0
    fi
    local sidecar_id
    sidecar_id="$(compose ps -q sealforge-pcscd 2>/dev/null | head -n 1)"
    if [[ -z "$sidecar_id" ]]; then
        tui_msg "pcscd restart" "The pcscd sidecar is not running. Use Services → Start all services."
        return 0
    fi
    tui_yesno "Restart pcscd sidecar" "Restart only the pcscd sidecar to re-enumerate USB readers?

Compose dependency restart would also restart the signing worker; this action
restarts the sidecar container directly. The signing worker may need the PIN
again after the reader is re-enumerated." || return 0
    local output reachability readers
    if ! output="$(run docker_local restart "$sidecar_id" 2>&1)"; then
        usb_show_failure "pcscd restart failed" "$output"
        return 1
    fi
    if [[ "$DRY_RUN" != "true" ]]; then
        reachability="$(usb_probe_worker)"
        case "$reachability" in
            "Reachable readers="*)
                readers="${reachability#Reachable readers=}"
                if [[ "$readers" =~ ^[0-9]+$ ]]; then
                    if ((readers == 0)); then
                        tui_msg "pcscd restarted" "pcscd is reachable, but no reader is visible to the worker.

Check VM USB passthrough; the host pcscd service may hold the reader."
                    else
                        tui_msg "pcscd restarted" "PC/SC is reachable with $readers reader(s) visible."
                    fi
                else
                    tui_msg "pcscd restarted" "The reader count was not understood: $reachability"
                fi ;;
            Reachable)
                tui_msg "pcscd restarted" "pcscd is reachable." ;;
            *)
                tui_msg "pcscd restarted" "PC/SC reachability was not confirmed:
$reachability" ;;
        esac
    else
        tui_msg "pcscd restart" "Dry run: the sidecar was not restarted."
    fi
}

cmd_usb_logs() {
    if ! command -v journalctl >/dev/null 2>&1; then
        tui_msg "Hotplug logs" "journalctl is unavailable. Inspect the host systemd journal directly."
        return 0
    fi
    local output
    output="$(journalctl -u sealforge-pcscd-hotplug.service --no-pager -n 120 2>&1 || true)"
    tui_text "Hotplug logs" "$output"
}

cmd_usb_menu() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    init_values
    assert_deploy_trust
    local choice
    while :; do
        local -a usb_choices=(
            diagnostics "Run token / reader diagnostics"
            repair "Repair USB stack (hotplug + pcscd)"
            rescan "Restart hotplug service"
            restart "Restart pcscd sidecar"
        )
        if [[ "$HOST_PCSCD_STOPPED" == "true" ]]; then
            usb_choices+=(restore-host "Restore host pcscd")
        else
            usb_choices+=(stop-host "Stop host pcscd (frees the reader)")
        fi
        usb_choices+=(
            logs "Show hotplug logs"
            remove "Remove hotplug chain"
            back "Back to main menu"
        )
        choice=$(tui_menu "USB token / hotplug" "$(usb_status_text)" "${usb_choices[@]}") || return 0
        case "$choice" in
            diagnostics) cmd_usb_diagnostics ;;
            repair) cmd_usb_repair ;;
            rescan) cmd_usb_rescan ;;
            restart) cmd_usb_restart_sidecar ;;
            stop-host) cmd_usb_stop_host_pcscd ;;
            restore-host) cmd_usb_restore_host_pcscd ;;
            logs) cmd_usb_logs ;;
            remove) cmd_usb_remove ;;
            back) return 0 ;;
        esac
    done
}

# --- TLS certificate menu ----------------------------------------------

cmd_tls_status() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    init_values
    local status
    if ! status="$(tls_runtime status 2>&1)"; then
        tui_msg "TLS certificate" "The host TLS store could not be read. Inspect the terminal log."
        return 1
    fi
    tui_text "TLS certificate" "$status"
}

cmd_tls_import() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    init_values
    local cert key ca out expected
    cert=$(tui_input "TLS certificate" "Absolute path to the PEM certificate chain (leaf first)." "") || return 0
    key=$(tui_input "TLS private key" "Absolute path to the matching PEM private key." "") || return 0
    [[ -n "$cert" && -n "$key" ]] || return 0
    [[ -f "$cert" && -r "$cert" ]] || { tui_msg "TLS certificate" "Cannot read $cert"; return 0; }
    [[ -f "$key" && -r "$key" ]] || { tui_msg "TLS private key" "Cannot read $key"; return 0; }
    ca=$(tui_input "Issuing CA (optional)" "Absolute path to the issuing CA root for a private chain. Leave empty when the chain is publicly trusted." "") || return 0
    if [[ -n "$ca" && ( ! -f "$ca" || ! -r "$ca" ) ]]; then
        tui_msg "Issuing CA" "Cannot read $ca"
        return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        tls_validate_settings "$cert" "$key" "$ca" || return 1
        dim "[DRY-RUN] Would import $cert and $key, recreate only nginx and verify the TLS endpoint."
        return 0
    fi
    local -a args=(--cert "$cert" --key "$key")
    [[ -n "$ca" ]] && args+=(--ca "$ca")
    if ! out="$(tls_runtime import "${args[@]}" 2>&1)"; then
        tui_msg "TLS certificate rejected" "The certificate and key were not accepted.

$out"
        return 1
    fi
    expected="$(printf '%s\n' "$out" | sed -n 's/^Active TLS certificate replaced: //p' | tail -n 1)"
    tui_msg "TLS certificate updated" "The helper replaced the active pair, recreated only nginx and verified the TLS endpoint.

SHA-256: ${expected:-reported in the terminal log}

The Web and signing Worker containers were not restarted. Install the issuing CA root on every client (browsers, API consumers, CI runners). SealForge cannot verify client trust."
}

cmd_tls_csr() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    init_values
    local csr_path="$DEPLOY_DIR/tls/pending/request.csr"
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would generate a pending key and CSR in the host TLS store."
        return 0
    fi
    if ! tls_runtime csr >/dev/null; then
        tui_msg "CSR generation failed" "The pending key and CSR could not be created. Inspect the terminal log."
        return 1
    fi
    tui_text "Certificate signing request" "The CSR was saved to:
  $csr_path

Send this file to your CA, then use 'Install signed certificate' with the returned chain.

The pending private key stays in the host TLS store."
}

cmd_tls_install_response() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    init_values
    local cert ca out expected
    cert=$(tui_input "Signed certificate" "Absolute path to the CA-signed PEM chain for the pending CSR (leaf first)." "") || return 0
    [[ -n "$cert" ]] || return 0
    ca=$(tui_input "Issuing CA (optional)" "Absolute path to the issuing CA root for an extra verify step. Leave empty to skip." "") || return 0
    [[ -f "$cert" && -r "$cert" ]] || { tui_msg "Signed certificate" "Cannot read $cert"; return 0; }
    if [[ -n "$ca" && ( ! -f "$ca" || ! -r "$ca" ) ]]; then
        tui_msg "Issuing CA" "Cannot read $ca"
        return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would install $cert for the pending CSR, recreate only nginx and verify the TLS endpoint."
        return 0
    fi
    local -a args=(--cert "$cert")
    [[ -n "$ca" ]] && args+=(--ca "$ca")
    if ! out="$(tls_runtime install-response "${args[@]}" 2>&1)"; then
        tui_msg "Signed certificate rejected" "The response was not accepted and the pending CSR is unchanged.

$out"
        return 1
    fi
    expected="$(printf '%s\n' "$out" | sed -n 's/^Signed TLS certificate installed: //p' | tail -n 1)"
    tui_msg "TLS certificate updated" "The helper installed the signed pair, recreated only nginx and verified the TLS endpoint.

SHA-256: ${expected:-reported in the terminal log}

The Web and signing Worker containers were not restarted."
}

cmd_tls_rollback() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    init_values
    tui_yesno "Rollback TLS configuration" "This will restore the previous TLS configuration from the backup store.

The Web and signing Worker containers are not restarted.

Continue?" || return 0
    local result
    if result="$(run tls_runtime rollback 2>&1)"; then
        tui_msg "TLS rolled back" "The helper reported:
$result

The Web and signing Worker containers were not restarted."
    else
        tui_msg "Rollback failed" "The helper reported:
$result

Nothing was changed. Fix the issue and retry."
    fi
}

cmd_tls_menu() {
    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    local choice
    choice=$(tui_menu "TLS certificate" "One managed certificate store. HTTPS is always enabled; client trust is the operator's responsibility." \
        status "Show the active certificate and pending CSR" \
        import "Upload a PEM certificate chain and private key" \
        csr "Generate a CSR for a new private key" \
        install "Install a signed certificate for the pending CSR" \
        rollback "Confirm manual rollback to the previous TLS configuration" \
        back "Back to main menu") || return 0
    case "$choice" in
        status) cmd_tls_status ;;
        import) cmd_tls_import ;;
        csr) cmd_tls_csr ;;
        install) cmd_tls_install_response ;;
        rollback) cmd_tls_rollback ;;
        back) return 0 ;;
    esac
}

cmd_restore_system_backup() {
    local archive target
    local -a replacement=()
    ensure_age || return 1
    archive=$(tui_input "Restore system backup" "Enter the absolute path to the encrypted backup.") || return 0
    [[ -n "$archive" ]] || return 0
    target="$DEPLOY_DIR"
    if [[ -f "$STATE_FILE" ]]; then
        replacement=(--replace "$DEPLOY_DIR")
        target=$(tui_input "Restore destination" \
            "Select a new, empty directory. The current deployment will stop but its files and volumes will be kept." \
            "$DEPLOY_DIR-restored-$(date -u +%Y%m%dT%H%M%SZ)") || return 0
    fi
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would verify the encrypted backup and restore to $target."
        return 0
    fi
    if [[ ! -f "$STATE_FILE" ]]; then
        preflight
    fi
    if python3 -I "$BACKUP_HELPER" restore "$archive" --directory "$target" "${replacement[@]}"; then
        DEPLOY_DIR="$target"
        ENV_FILE="$DEPLOY_DIR/$ENV_FILE_NAME"
        STATE_FILE="$DEPLOY_DIR/$STATE_FILE_NAME"
        load_state
        if [[ "$USB" == "true" ]]; then
            warn "Reconnect the token and check the host's PC/SC hotplug setup for project $PROJECT_NAME."
        fi
        ok "Use --dir $DEPLOY_DIR to manage the restored installation."
        tui_msg "System restore complete" "The encrypted backup was restored to:
$DEPLOY_DIR"
        return 0
    fi
    tui_msg "System restore failed" "The encrypted backup was not restored. The existing deployment was not changed.

Review the error above and retry."
    return 1
}

cmd_system_backup() {
    local choice archive
    ensure_age || return 1
    choice=$(tui_menu "Backups" "Backups contain deployment credentials. Store the encrypted file and passphrase separately." \
        create "Create encrypted backup" verify "Verify backup" restore "Restore to a new deployment" back "Back to main menu") || return 0
    case "$choice" in
        back) return 0 ;;
        create)
            local passphrase_mode passphrase="" passphrase_confirm="" backup_status=0
            archive=$(tui_input "Create system backup" "Enter an absolute output path. The default is under the installation backups directory; a root-controlled path outside the installation is also allowed." \
                "$DEPLOY_DIR/backups/sealforge-$(date -u +%Y%m%dT%H%M%SZ).tar.age") || return 0
            passphrase_mode=$(tui_menu "Backup passphrase" "How should the backup encryption passphrase be provided?" \
                auto "Auto-generate a strong passphrase and show it once" \
                manual "Enter my own passphrase") || return 0
            if [[ "$passphrase_mode" == "auto" ]]; then
                passphrase="$(openssl rand -hex 24)" || die "Could not generate a backup passphrase."
                [[ -n "$passphrase" ]] || die "Could not generate a backup passphrase."
            else
                passphrase=$(tui_password "Backup passphrase" "Enter the encryption passphrase for this backup.") || return 0
                if [[ -z "$passphrase" ]]; then
                    tui_msg "Backup passphrase" "The passphrase cannot be empty. The backup was not created."
                    return 0
                fi
                passphrase_confirm=$(tui_password "Backup passphrase" "Enter the same passphrase again.") || {
                    unset passphrase
                    return 0
                }
                if [[ "$passphrase_confirm" != "$passphrase" ]]; then
                    unset passphrase passphrase_confirm
                    tui_msg "Backup passphrase" "The passphrases do not match. The backup was not created."
                    return 0
                fi
                unset passphrase_confirm
            fi
            tui_yesno "Pause the deployment" "This stops Web, nginx and the signing worker while capturing the backup.
Let signing work finish first. The worker may need the PIN again after it starts.
The backup includes the PKCS#11 files you supplied. Proceed only if you may copy them." || {
                unset passphrase
                return 0
            }
            exec 3<<<"$passphrase"
            run python3 -I "$BACKUP_HELPER" create "$archive" --directory "$DEPLOY_DIR" --passphrase-fd 3 || backup_status=$?
            exec 3<&-
            if ((backup_status == 0)); then
                if [[ "$passphrase_mode" == "auto" ]]; then
                    tui_text "System backup complete" "Encrypted backup created:
$archive

Auto-generated passphrase:
$passphrase

Store the passphrase separately from the backup. It cannot be recovered."
                else
                    tui_msg "System backup complete" "The encrypted backup was created:
$archive"
                fi
                unset passphrase
                return 0
            fi
            unset passphrase
            tui_msg "System backup failed" "The encrypted backup was not created. Review the error above and retry."
            return 1
            ;;
        verify)
            archive=$(tui_input "Verify system backup" "Enter the absolute path to the encrypted backup.") || return 0
            [[ -n "$archive" ]] || return 0
            if run python3 -I "$BACKUP_HELPER" verify "$archive"; then
                tui_msg "Backup verified" "The encrypted backup passed authentication and structural checks:
$archive

A restore rehearsal is still required to validate the restored environment."
                return 0
            fi
            tui_msg "Backup verification failed" "The encrypted backup was not accepted. Review the error above and retry."
            return 1
            ;;
        restore) cmd_restore_system_backup ;;
    esac
}

project_volumes() {
    docker_local volume ls -q --filter "label=com.docker.compose.project=$PROJECT_NAME" 2>/dev/null || true
}

remove_volumes() {
    local mode="$1"
    local volume label
    for volume in $(project_volumes); do
        label="$(docker_local volume inspect "$volume" --format '{{index .Labels "com.docker.compose.volume"}}' 2>/dev/null || true)"
        if [[ "$mode" == "all" || ( "$mode" == "db" && "$label" == "pgdata" ) ]]; then
            if run docker_local volume rm "$volume"; then
                ok "Removed volume: $volume"
            else
                warn "Could not remove volume: $volume"
            fi
        else
            dim "Kept volume: $volume ($label)"
        fi
    done
}

cmd_uninstall() {
    init_values
    if [[ ! -f "$STATE_FILE" && ! -f "$DEPLOY_DIR/docker-compose.yml" ]]; then
        tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."
        return 0
    fi
    assert_deploy_trust
    if [[ "$DRY_RUN" != "true" ]]; then
        docker_local info >/dev/null 2>&1 || die "Docker Engine is not running; refusing to report a partial uninstall."
    fi
    tui_yesno "Uninstall" "Stop and remove the SealForge containers for project '$PROJECT_NAME'?

Use Backups first if you need to keep an encrypted copy." || return 0

    local data_choice
    data_choice=$(tui_menu "Data removal" "What should happen to persistent volumes?" \
        keep "Keep all data volumes (default)" \
        db "Remove only the PostgreSQL volume" \
        all "Remove ALL SealForge volumes (destructive)") || return 0
    case "$data_choice" in
        keep|db|all) ;;
        *) warn "Unknown data removal choice: $data_choice"; return 0 ;;
    esac

    if [[ "$data_choice" != "keep" ]]; then
        local confirmation
        confirmation=$(tui_input "Destructive action" "Type DESTROY to confirm $data_choice data removal." "") || return 0
        [[ "$confirmation" == "DESTROY" ]] || { tui_msg "Cancelled" "Data removal cancelled."; return 0; }
    fi

    info "Stopping containers ..."
    if ! run compose down --remove-orphans; then
        warn "Compose down reported an error; verifying label-scoped containers."
    fi

    if [[ "$DRY_RUN" != "true" ]]; then
        local remaining
        remaining="$(docker_local ps -aq --filter "label=com.docker.compose.project=$PROJECT_NAME" 2>/dev/null || true)"
        if [[ -n "$remaining" ]]; then
            die "Containers remain after compose down. Refusing to remove volumes.
Inspect: docker ps -a --filter label=com.docker.compose.project=$PROJECT_NAME"
        fi
    fi

    if [[ "$data_choice" == "db" || "$data_choice" == "all" ]]; then
        remove_volumes "$data_choice"
    fi

    if [[ "$HOTPLUG_INSTALLED" == "true" && -f "$DEPLOY_DIR/deploy/scripts/sealforge-hotplug-install.sh" ]]; then
        if tui_yesno "USB hotplug" "Remove the udev/systemd hotplug chain installed for this deployment?"; then
            assert_deploy_file_trust "$DEPLOY_DIR/deploy/scripts/sealforge-hotplug-install.sh"
            run bash "$DEPLOY_DIR/deploy/scripts/sealforge-hotplug-install.sh" uninstall || warn "Hotplug removal failed."
            HOTPLUG_INSTALLED=false
        fi
    fi

    maybe_restore_host_pcscd

    save_state

    if [[ "$(realpath -e "$SCRIPT_DIR" 2>/dev/null || true)" == "$(realpath -m "$DEPLOY_DIR" 2>/dev/null || true)" ]]; then
        info "Deployment directory kept: the TUI is running from it. Run from the checkout to remove it."
    elif
        local removal_text="Remove the deployment directory $DEPLOY_DIR?

This deletes .env, the managed tls/ certificate store, certs/, and any PKCS#11
modules and trust files in that directory. Persistent Docker volumes follow the
data-removal choice above."
        if [[ -d "$DEPLOY_DIR/backups" && ! -L "$DEPLOY_DIR/backups" ]]; then
            removal_text+=$'\n\nThe backups/ directory is kept.'
        fi
        tui_yesno "Deployment files" "$removal_text"
    then
        local confirmation
        confirmation=$(tui_input "Delete directory" "Type DELETE to remove $DEPLOY_DIR." "") || return 0
        if [[ "$confirmation" == "DELETE" ]]; then
            local depth keep_backups=false entry
            assert_separate_dirs
            depth="$(awk -F/ '{print NF-1}' <<<"$DEPLOY_REAL")"
            ((depth >= 2)) || die "Refusing to remove a top-level directory: $DEPLOY_REAL"
            [[ ! -L "$DEPLOY_DIR" ]] || die "Refusing to remove a symlinked deployment directory: $DEPLOY_DIR"
            if [[ -d "$DEPLOY_REAL/backups" && ! -L "$DEPLOY_REAL/backups" ]]; then
                keep_backups=true
            fi
            if [[ "$DRY_RUN" == "true" ]]; then
                if [[ "$keep_backups" == "true" ]]; then
                    dim "[DRY-RUN] Would remove deployment files in $DEPLOY_REAL and keep backups/"
                else
                    dim "[DRY-RUN] Would remove $DEPLOY_REAL"
                fi
            elif [[ "$keep_backups" == "true" ]]; then
                shopt -s nullglob dotglob
                for entry in "$DEPLOY_REAL"/*; do
                    [[ "${entry##*/}" == "backups" ]] && continue
                    rm -rf -- "$entry"
                done
                shopt -u nullglob dotglob
                ok "Deployment directory removed; backups kept in $DEPLOY_REAL/backups."
            else
                rm -rf -- "$DEPLOY_REAL"
                ok "Deployment directory removed."
            fi
        else
            info "Directory kept."
        fi
    fi

    ok "Uninstall complete. Data mode: $data_choice."
}

cmd_setup_admin() {
    [[ "$DRY_RUN" == "true" || -f "$STATE_FILE" ]] || {
        tui_msg "Not installed" "Install SealForge before setting up its first administrator."
        return 0
    }
    assert_deploy_trust
    if ! run compose exec sealforge-web dotnet /app/SealForge.Web.dll setup-admin; then
        warn "Administrator setup did not finish. Use Deployment → Set up first administrator to retry."
        return 0
    fi
    [[ "$DRY_RUN" == "true" ]] && return 0

    tui_msg "MFA is not enrolled yet" "The first administrator exists, but MFA is not enrolled yet.

Until MFA is enrolled, the account password alone can start MFA enrollment.
If someone who learns the password signs in first, they would enroll their own
authenticator and take over the account.

Do it now:
  1. Open ${VALUES[SEALFORGE_PUBLIC_URL]} on a trusted device and network.
  2. Sign in as the new administrator to enroll MFA.
  3. Save the recovery codes, then sign in again with password + TOTP.

Use Deployment → Set up first administrator again only to retry an interrupted creation."
}

cmd_upgrade() {
    # Update running SealForge stack from Docker Hub using a pinned release tag.
    # Requires SOURCE=hub and signed release metadata.
    #
    # Flow: query GitHub Releases for latest stable tag → compare versions →
    # download and verify release-metadata.json → validate → deploy.
    #
    # We never write SEALFORGE_IMAGE_VERSION=latest. The target SemVer tag is
    # written to .env so that normal TUI actions (reconfigure, redeploy) use it.

    [[ -f "$STATE_FILE" ]] || { tui_msg "Not installed" "No TUI deployment was found at $DEPLOY_DIR."; return 0; }
    assert_deploy_trust
    preflight
    init_values

    # 1. Hub-mode gate.
    if [[ "$SOURCE" != "hub" ]]; then
        tui_msg "Upgrade unavailable" "Upgrade from Docker Hub is only available for Docker Hub deployments.

Current source: $SOURCE

The deployment source is fixed at install time; to use Docker Hub, install a new deployment with --source hub."
        return 0
    fi

    # 2. Current version from .env.
    local current_version="${VALUES[SEALFORGE_IMAGE_VERSION]:-}"

    # 3. Query GitHub Releases API for latest stable release tag.
    # Pick first published, non-draft release from the JSON array.
    local github_release_tag=""
    local gh_body
    gh_body="$(curl -fsSL --max-time 15 \
        "https://api.github.com/repos/${RELEASE_REPOSITORY}/releases?per_page=100" 2>/dev/null || true)"
    if [[ -n "$gh_body" ]]; then
        github_release_tag="$(printf '%s' "$gh_body" \
            | python3 -c '
import json, sys
try:
    releases = json.load(sys.stdin)
except Exception:
    sys.exit(1)
for r in releases:
    if r.get("draft") or not r.get("published_at"):
        continue
    tag = r.get("tag_name", "")
    if tag and not r.get("prerelease"):
        print(tag)
        sys.exit(0)
sys.exit(1)
' 2>/dev/null || true)"
    fi
    # Abort on API failure — no target_tag=unknown.
    if [[ -z "$github_release_tag" ]]; then
        tui_msg "Upgrade failed" "Could not query GitHub Releases API.
Check network connectivity and retry.
No changes were made to your deployment."
        return 1
    fi

    # 4. If target tag equals installed version, report current and exit.
    if [[ -n "$current_version" && -n "$github_release_tag" && "$current_version" == "$github_release_tag" ]]; then
        tui_msg "Already up to date" "Your deployment is already on the latest release tag.

Current version: $current_version
Latest release:  $github_release_tag

No update is available."
        return 0
    fi

    # 5. Validate SemVer and check for downgrade.
    if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/deploy/scripts/version-grammar.sh" ]]; then
        # shellcheck disable=SC1091
        . "$SCRIPT_DIR/deploy/scripts/version-grammar.sh"
    fi
    if [[ -n "$current_version" ]] && declare -F is_strict_semver >/dev/null 2>&1; then
        is_strict_semver "$current_version" || current_version=""
    elif [[ -n "$current_version" ]]; then
        local semver_pattern='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
        [[ "$current_version" =~ $semver_pattern ]] || current_version=""
    fi
    if [[ -n "$github_release_tag" ]] && declare -F is_strict_semver >/dev/null 2>&1; then
        if ! is_strict_semver "$github_release_tag"; then
            tui_msg "Upgrade failed" "GitHub returned an invalid release tag: $github_release_tag
Expected format: v<MAJOR>.<MINOR>.<PATCH>
No changes were made."
            return 1
        fi
    elif [[ -n "$github_release_tag" ]]; then
        local semver_pattern='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
        if [[ ! "$github_release_tag" =~ $semver_pattern ]]; then
            tui_msg "Upgrade failed" "GitHub returned an invalid release tag: $github_release_tag
Expected format: v<MAJOR>.<MINOR>.<PATCH>
No changes were made."
            return 1
        fi
    fi

    # Reject downgrade when we can compare.
    if [[ -n "$current_version" ]]; then
        if ! version_ge "${github_release_tag#v}" "${current_version#v}"; then
            tui_msg "Downgrade detected" "The GitHub release tag ($github_release_tag) is older than your
installed version ($current_version).

Only newer releases are offered. No changes were made."
            return 0
        fi
    fi

    # Major version bump warning (only when first SemVer number increases).
    if [[ -n "$current_version" ]]; then
        local current_major="${current_version#v}"
        current_major="${current_major%%.*}"
        local latest_major="${github_release_tag#v}"
        latest_major="${latest_major%%.*}"

        if [[ -n "$latest_major" && "$latest_major" != "$current_major" ]] && \
           (( 10#$latest_major > 10#$current_major )); then
            if ! tui_yesno "Major version bump detected" \
                "Current version: $current_version
Latest GitHub release: $github_release_tag

This is a major version bump. Review the release notes before proceeding.

Release notes: https://github.com/${RELEASE_REPOSITORY}/releases/tag/$github_release_tag

Do you want to continue with the upgrade?" ; then
                tui_msg "Upgrade cancelled" "No changes were made."
                return 0
            fi
        fi
    elif [[ -z "$current_version" ]]; then
        if ! tui_yesno "Version unknown" "Current release tag is not recorded in .env.

We cannot compare versions. The upgrade will still update images to the latest
available release. Review the release notes at
https://github.com/${RELEASE_REPOSITORY}/releases/tag/$github_release_tag

Continue?"; then
            tui_msg "Upgrade cancelled" "No changes were made."
            return 0
        fi
    fi

    # 6. Save original values for rollback BEFORE any prompting.
    local orig_version="${VALUES[SEALFORGE_IMAGE_VERSION]:-}"
    local orig_web_digest="${VALUES[SEALFORGE_WEB_IMAGE_DIGEST]:-}"
    local orig_worker_digest="${VALUES[SEALFORGE_WORKER_IMAGE_DIGEST]:-}"

    local target_tag="${github_release_tag}"
    if ! load_release_metadata "$target_tag"; then
        tui_msg "Upgrade failed" "The signed release metadata for $target_tag could not be downloaded or verified.

No changes were made. Check network connectivity and retry."
        return 1
    fi

    # 7. Validate via verify_hub_images() before deploying.
    if ! verify_hub_images; then
        tui_msg "Upgrade failed" "The provided digests did not pass the production preflight.

No changes were made to your deployment. Check the digests and retry."
        # Restore original values on failure.
        VALUES[SEALFORGE_IMAGE_VERSION]="$orig_version"
        VALUES[SEALFORGE_WEB_IMAGE_DIGEST]="$orig_web_digest"
        VALUES[SEALFORGE_WORKER_IMAGE_DIGEST]="$orig_worker_digest"
        return 1
    fi

    # 8. Show what will change and require confirmation.
    local diff_lines="The following images will be updated:
"
    diff_lines+="  target tag: ${orig_version:-unknown} -> $target_tag
"
    if [[ -n "$orig_web_digest" ]]; then
        diff_lines+="  web:    ${orig_web_digest:0:16}… -> ${VALUES[SEALFORGE_WEB_IMAGE_DIGEST]:0:16}…
"
    fi
    if [[ -n "$orig_worker_digest" ]]; then
        diff_lines+="  worker: ${orig_worker_digest:0:16}… -> ${VALUES[SEALFORGE_WORKER_IMAGE_DIGEST]:0:16}…
"
    fi
    diff_lines+="

New images will be pulled and the stack redeployed.

Preserved:
  - .env credentials and project name
  - TLS certificates and CA trust files
  - PKCS#11 modules and volumes

Containers will be briefly interrupted."

    if ! tui_yesno "Confirm upgrade" "$diff_lines" ; then
        tui_msg "Upgrade cancelled" "No changes were made."
        # Restore original values.
        VALUES[SEALFORGE_IMAGE_VERSION]="$orig_version"
        VALUES[SEALFORGE_WEB_IMAGE_DIGEST]="$orig_web_digest"
        VALUES[SEALFORGE_WORKER_IMAGE_DIGEST]="$orig_worker_digest"
        return 0
    fi

    # Write the new pin set. Keep the previous values in memory for rollback.
    write_env_file
    save_state

    # Pull and redeploy. Roll back .env on pull or startup failure.
    info "Pulling new images from Docker Hub ..."
    if [[ "$DRY_RUN" == "true" ]]; then
        dim "[DRY-RUN] Would pull and redeploy with updated images."
        ok "Dry run upgrade complete. No host changes were made."
        return 0
    fi

    if ! run compose pull; then
        warn "Image pull failed. Rolling back .env to the previous state."
        VALUES[SEALFORGE_IMAGE_VERSION]="$orig_version"
        VALUES[SEALFORGE_WEB_IMAGE_DIGEST]="$orig_web_digest"
        VALUES[SEALFORGE_WORKER_IMAGE_DIGEST]="$orig_worker_digest"
        write_env_file
        save_state
        tui_msg "Upgrade failed" "Image pull failed. The previous image version was restored.

Check Docker Hub access and credentials, then retry."
        return 1
    fi

    if ! tls_prepare_effective; then
        warn "TLS configuration preparation failed. Rolling back .env to the previous state."
        VALUES[SEALFORGE_IMAGE_VERSION]="$orig_version"
        VALUES[SEALFORGE_WEB_IMAGE_DIGEST]="$orig_web_digest"
        VALUES[SEALFORGE_WORKER_IMAGE_DIGEST]="$orig_worker_digest"
        write_env_file
        save_state
        tui_msg "Upgrade failed" "TLS configuration preparation failed. The previous image version was restored.

Inspect the TLS settings and retry."
        return 1
    fi

    info "Redeploying the stack ..."
    if ! run compose up -d --remove-orphans; then
        warn "Compose redeploy failed. Rolling back .env to the previous state."
        VALUES[SEALFORGE_IMAGE_VERSION]="$orig_version"
        VALUES[SEALFORGE_WEB_IMAGE_DIGEST]="$orig_web_digest"
        VALUES[SEALFORGE_WORKER_IMAGE_DIGEST]="$orig_worker_digest"
        write_env_file
        save_state
        tui_msg "Upgrade failed" "Compose redeploy failed. The previous image version was restored.

Check the logs and retry."
        return 1
    fi

    if wait_health; then
        ok "Upgrade complete. Running version: ${VALUES[SEALFORGE_IMAGE_VERSION]:-unknown}"
        tui_msg "Upgrade succeeded" "Upgrade complete. Running version: ${VALUES[SEALFORGE_IMAGE_VERSION]:-unknown}"
    else
        warn "Health check did not pass after upgrade. Recent service status:"
        compose ps || true
        warn "Inspect logs from Services → Show logs. The deployment was kept for troubleshooting."
        tui_msg "Upgrade failed" "The stack did not pass its health check after the upgrade.

The deployment was kept for troubleshooting. Inspect the service logs and retry or roll back."
        return 1
    fi
}

# --- main menu ---------------------------------------------------------

main_menu() {
    local release_label="${SEALFORGE_RELEASE_TAG:-development}"
    local -a actions=()
    if [[ -f "$STATE_FILE" ]]; then
        actions=(
            deployment "Deployment — reconfigure, upgrade, uninstall"
            settings "Environment settings — edit .env inputs and redeploy"
            tls "TLS certificate — status, import, CSR, rollback"
            services "Services — health, logs, start / stop / restart"
            usb "USB token / hotplug — overlay, host chain, diagnostics"
            backups "Backups — create, verify, restore"
            quit "Exit"
        )
    else
        actions=(
            install "Install / reconfigure"
            restore "Install from system backup"
            quit "Exit"
        )
    fi

    local choice
    choice=$(tui_menu "Main menu — $release_label" "SealForge at $DEPLOY_DIR — release $release_label

Project: $PROJECT_NAME   Source: $SOURCE   USB: $USB" \
        "${actions[@]}") || return 1
    case "$choice" in
        install) ACTIVE_OPERATION="Installation"; cmd_install || true ;;
        restore) ACTIVE_OPERATION="System restore"; cmd_restore_system_backup || true ;;
        deployment) ACTIVE_OPERATION="Deployment"; cmd_deployment_menu || true ;;
        settings) ACTIVE_OPERATION="Settings update"; cmd_settings || true ;;
        tls) ACTIVE_OPERATION="TLS operation"; cmd_tls_menu || true ;;
        services) ACTIVE_OPERATION="Services"; cmd_services_menu || true ;;
        usb) ACTIVE_OPERATION="USB operation"; cmd_usb_menu || true ;;
        backups) ACTIVE_OPERATION="Backups"; cmd_system_backup || true ;;
        quit) return 1 ;;
    esac
    ACTIVE_OPERATION=""
    return 0
}

# --- self-test ---------------------------------------------------------

self_test() {
    local failures=0
    local key var

    printf 'SealForge TUI self-test\n'
    for key in "${ENV_KEYS[@]}"; do
        [[ -n "$(setting_label "$key")" ]] || { err "Missing label for $key"; failures=$((failures + 1)); }
    done

    local -a compose_files=()
    for key in "$SCRIPT_DIR"/docker-compose.yml "$SCRIPT_DIR"/docker-compose.prod.yml "$SCRIPT_DIR"/docker-compose.usb.yml; do
        if [[ -f "$key" ]]; then
            compose_files+=("$key")
        fi
    done
    ((${#compose_files[@]} > 0)) || { err "No Compose files found next to $SCRIPT_PATH"; failures=$((failures + 1)); }

    local vars
    vars="$(grep -hv '^[[:space:]]*#' "${compose_files[@]}" \
        | grep -oE '\$\{[A-Z_][A-Z0-9_]*' \
        | sed 's/^${//' \
        | sort -u)"
    while IFS= read -r var; do
        [[ -n "$var" ]] || continue
        if ! is_env_key "$var"; then
            err "Compose variable not exposed by the TUI: $var"
            failures=$((failures + 1))
        fi
    done <<<"$vars"

    local fn
    for fn in tui_msg tui_yesno tui_input tui_password tui_menu tui_text \
        preflight init_values settings_menu write_env_file deploy_stack \
        prompt_hub_inputs assert_separate_dirs check_project_collision \
        ensure_age assert_deploy_trust sync_deploy_files cmd_uninstall cmd_upgrade cmd_setup_admin \
        cmd_system_backup cmd_restore_system_backup \
        tls_helper_path tls_helper tls_runtime tls_validate_settings \
        tls_validate_supplied tls_check_path_overlap tls_validate_final_settings \
        tls_init_if_needed show_pending_csr \
        tls_prepare_check tls_prepare_effective \
        cmd_tls_status cmd_tls_import \
        cmd_tls_csr cmd_tls_install_response cmd_tls_menu \
        cmd_deployment_menu cmd_services_menu service_control_action \
        cmd_usb_menu cmd_usb_diagnostics cmd_usb_repair hotplug_installer_path cleanup_hotplug_stage \
        cmd_usb_install cmd_usb_remove \
        cmd_usb_rescan cmd_usb_restart_sidecar cmd_usb_logs hotplug_chain_present \
        cmd_usb_stop_host_pcscd cmd_usb_restore_host_pcscd \
        maybe_restore_host_pcscd restore_host_pcscd_impl \
        host_pcscd_enabled_state_is_disableable \
        assert_deploy_file_trust; do
        declare -F "$fn" >/dev/null || { err "Missing function: $fn"; failures=$((failures + 1)); }
    done

    if [[ -f "$SCRIPT_DIR/.env.example" ]]; then
        for key in "${ENV_KEYS[@]}"; do
            grep -qE "^#?[[:space:]]*$key=" "$SCRIPT_DIR/.env.example" \
                || { err "Missing .env.example entry: $key"; failures=$((failures + 1)); }
        done
    fi

    version_ge 2.24.4 2.24.4 || { err "version_ge rejected an equal version"; failures=$((failures + 1)); }
    version_ge 2.25.0 2.24.4 || { err "version_ge rejected a newer minor version"; failures=$((failures + 1)); }
    version_ge v5.7.1 2.24.4 || { err "version_ge rejected a newer major version"; failures=$((failures + 1)); }
    if version_ge 2.24.3 2.24.4; then
        err "version_ge accepted an older patch version"
        failures=$((failures + 1))
    fi

    # Public hostname validation.
    validate_public_host "sealforge.example.com" || { err "valid FQDN rejected"; failures=$((failures + 1)); }
    validate_public_host "localhost" || { err "single-label host rejected"; failures=$((failures + 1)); }
    validate_public_host "192.168.1.10" || { err "IPv4 host rejected"; failures=$((failures + 1)); }
    if validate_public_host "https://sealforge.example.com"; then
        err "hostname with scheme accepted"
        failures=$((failures + 1))
    fi
    if validate_public_host "sealforge.example.com:8443"; then
        err "hostname with port accepted"
        failures=$((failures + 1))
    fi
    if validate_public_host "bad..example.com"; then
        err "empty label accepted"
        failures=$((failures + 1))
    fi

    # SEALFORGE_HTTPS_PORT validation: valid values
    validate_setting SEALFORGE_HTTPS_PORT "443" || { err "default port 443 rejected"; failures=$((failures + 1)); }
    validate_setting SEALFORGE_HTTPS_PORT "1" || { err "port 1 rejected"; failures=$((failures + 1)); }
    validate_setting SEALFORGE_HTTPS_PORT "65535" || { err "port 65535 rejected"; failures=$((failures + 1)); }
    validate_setting SEALFORGE_HTTPS_PORT "0443" || { err "leading-zero port 0443 rejected"; failures=$((failures + 1)); }
    validate_setting SEALFORGE_HTTPS_PORT "00001" || { err "leading-zero port 00001 rejected"; failures=$((failures + 1)); }
    validate_setting SEALFORGE_HTTPS_PORT "08" || { err "port 08 (leading zero, base-10) rejected"; failures=$((failures + 1)); }

    # SEALFORGE_HTTPS_PORT validation: rejected values
    local rejected
    for rejected in "" "0" "65536" "-1" "abc" "443.0" " 443" "443 " "99999" "0065536" "100000" "00000000001"; do
        if validate_setting SEALFORGE_HTTPS_PORT "$rejected"; then
            err "port '$rejected' should have been rejected"
            failures=$((failures + 1))
        fi
    done

    if ((failures > 0)); then
        err "Self-test failed with $failures problem(s)."
        return 1
    fi
    ok "Self-test passed: $((${#ENV_KEYS[@]})) settings, ${#compose_files[@]} Compose files."
}

# --- entrypoint --------------------------------------------------------

while (($#)); do
    case "$1" in
        --source)
            [[ $# -ge 2 ]] || die "--source requires hub or local."
            case "$2" in
                hub|local) SOURCE="$2" ;;
                *) die "--source must be hub or local." ;;
            esac
            shift 2 ;;
        --dir)
            [[ $# -ge 2 ]] || die "--dir requires a path."
            DEPLOY_DIR="$2"; DIR_EXPLICIT=true; shift 2 ;;
        --dry-run)
            DRY_RUN=true; shift ;;
        --self-test)
            SELF_TEST=true; shift ;;
        --version)
            printf 'SealForge TUI %s\n' "${SEALFORGE_RELEASE_TAG:-development}"
            exit 0 ;;
        --help|-h)
            usage; exit 0 ;;
        *)
            die "Unknown option: $1 (use --help)" ;;
    esac
done

[[ "$DEPLOY_DIR" == /* && "$DEPLOY_DIR" != "/" ]] || die "Deployment directory must be an absolute non-root path."
ENV_FILE="$DEPLOY_DIR/$ENV_FILE_NAME"
STATE_FILE="$DEPLOY_DIR/$STATE_FILE_NAME"

detect_platform

if [[ "$SELF_TEST" == "true" ]]; then
    self_test
    exit $?
fi

if [[ "$DRY_RUN" != "true" ]] && ((EUID != 0)); then
    command -v sudo >/dev/null 2>&1 || die "Run as root (sudo is not available)."
    exec sudo -E bash "$SCRIPT_PATH" "${ORIGINAL_ARGS[@]}"
fi

if [[ "$DRY_RUN" != "true" ]]; then
    command -v flock >/dev/null 2>&1 || die "flock is required to lock the SealForge manager."
    manager_lock_dir=/run/sealforge-tui
    mkdir -m 0700 "$manager_lock_dir" 2>/dev/null || true
    [[ ! -L "$manager_lock_dir" && -d "$manager_lock_dir" &&
        "$(stat -c '%u:%a' "$manager_lock_dir")" == "0:700" ]] || die "Unsafe manager lock directory."
    exec {MANAGER_LOCK}>"$manager_lock_dir/manager.lock"
    flock -n "$MANAGER_LOCK" || die "Another SealForge manager is running."
fi

detect_tui
# Ubuntu's whiptail/newt can lose keyboard input when the installer was piped
# through sudo, leaving the terminal line discipline in an unusable state.
# Reset the sane flags before the first full-screen dialog.
if [[ -t 0 ]]; then
    stty sane 2>/dev/null || true
fi
TUI_ACTIVE=true

if [[ -f "$STATE_FILE" ]]; then
    load_state
fi

if [[ "$DRY_RUN" != "true" ]]; then
    mkdir -p "$DEPLOY_DIR" 2>/dev/null || true
fi

while main_menu; do :; done
