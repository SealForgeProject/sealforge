#!/bin/bash
set -Eeuo pipefail
IFS=$'\n\t'
umask 077

readonly helper_name=pcscd-hotplug-rescan
readonly rule_name=99-sealforge-token.rules
readonly unit_name=sealforge-pcscd-hotplug.service
readonly helper_target=/usr/local/libexec/sealforge/${helper_name}
readonly rule_target=/etc/udev/rules.d/${rule_name}
readonly unit_target=/etc/systemd/system/${unit_name}
readonly project_target=/etc/sealforge/pcscd-project
readonly service_name=sealforge-pcscd-hotplug.service
readonly script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly helper_source=${script_dir}/${helper_name}
readonly rule_source=${script_dir}/../udev/${rule_name}
readonly unit_source=${script_dir}/../systemd/${unit_name}
readonly udevadm=/usr/bin/udevadm
readonly systemctl=/usr/bin/systemctl
readonly install=/usr/bin/install
readonly rm=/usr/bin/rm
readonly rmdir=/usr/bin/rmdir
readonly stat=/usr/bin/stat

fail() {
    printf 'sealforge hotplug install: %s\n' "$1" >&2
    exit 1
}

require_root() {
    [[ "$(/usr/bin/id -u)" == 0 ]] || fail 'must run as root'
}

validate_project() {
    local project=$1
    [[ "$project" =~ ^[a-z0-9][a-z0-9_.-]{0,62}$ ]] || fail 'project name is invalid'
}

check_directory_chain() {
    local current=$1
    while :; do
        [[ -L "$current" ]] && fail 'a parent path is a symlink'
        [[ -d "$current" ]] || fail 'a parent path is not a directory'
        local owner group mode
        owner=$($stat -c '%u' "$current")
        group=$($stat -c '%g' "$current")
        mode=$($stat -c '%a' "$current")
        [[ "$owner" == 0 && "$group" == 0 ]] || fail 'a parent path is not root-owned'
        (( (8#$mode & 0022) == 0 )) || fail 'a parent path is writable by group or other'
        [[ "$current" == / ]] && break
        current=${current%/*}
        [[ -n "$current" ]] || current=/
    done
}

ensure_directory() {
    local directory=$1
    local mode=$2
    [[ ! -L "$directory" ]] || fail 'refusing a symlinked install directory'
    if [[ -e "$directory" ]]; then
        [[ -d "$directory" ]] || fail 'install directory is not a directory'
    else
        local parent=${directory%/*}
        [[ -n "$parent" ]] || parent=/
        check_directory_chain "$parent"
        $install -d -o 0 -g 0 -m "$mode" "$directory"
    fi
    [[ -d "$directory" ]] || fail 'install directory is not a directory'
    check_directory_chain "$directory"
    $install -d -o 0 -g 0 -m "$mode" "$directory"
}

check_target() {
    local target=$1
    [[ ! -L "$target" ]] || fail 'refusing a symlinked target path'
    if [[ -e "$target" ]]; then
        [[ -f "$target" ]] || fail 'target path is not a regular file'
    fi
    local parent=${target%/*}
    [[ -d "$parent" ]] || return 0
    check_directory_chain "$parent"
}

check_source() {
    local source=$1 owner group mode parent
    [[ -f "$source" && ! -L "$source" ]] || fail 'deployment source artifact is missing or a symlink'
    owner=$($stat -c '%u' "$source")
    group=$($stat -c '%g' "$source")
    mode=$($stat -c '%a' "$source")
    [[ "$owner" == 0 && "$group" == 0 ]] || fail 'deployment source artifact is not root-owned'
    (( (8#$mode & 0022) == 0 )) || fail 'deployment source artifact is writable by group or other'
    parent=${source%/*}
    [[ -n "$parent" ]] || parent=/
    check_directory_chain "$parent"
}

reload_host_services() {
    $udevadm control --reload-rules
    $systemctl daemon-reload
}

install_artifacts() {
    local project=$1
    check_source "$helper_source"
    check_source "$rule_source"
    check_source "$unit_source"

    ensure_directory /usr/local/libexec 0755
    ensure_directory /usr/local/libexec/sealforge 0750
    ensure_directory /etc/udev 0755
    ensure_directory /etc/udev/rules.d 0755
    ensure_directory /etc/systemd 0755
    ensure_directory /etc/systemd/system 0755
    ensure_directory /etc/sealforge 0750

    check_target "$helper_target"
    check_target "$rule_target"
    check_target "$unit_target"
    check_target "$project_target"

    $install -o 0 -g 0 -m 0750 "$helper_source" "$helper_target"
    $install -o 0 -g 0 -m 0644 "$rule_source" "$rule_target"
    $install -o 0 -g 0 -m 0644 "$unit_source" "$unit_target"
    printf '%s\n' "$project" > "$project_target"
    /usr/bin/chown 0:0 "$project_target"
    /usr/bin/chmod 0644 "$project_target"

    reload_host_services
    printf '%s\n' "Installed $service_name."
    printf '%s\n' "Helper: $helper_target (root:root, mode 0750)"
    printf '%s\n' "Rule: $rule_target (root:root, mode 0644)"
    printf '%s\n' "Unit: $unit_target (root:root, mode 0644)"
    $systemctl status --no-pager --full "$service_name" || true
}

uninstall_artifacts() {
    check_target "$helper_target"
    check_target "$rule_target"
    check_target "$unit_target"
    check_target "$project_target"

    $rm -f -- "$helper_target" "$rule_target" "$unit_target" "$project_target"
    reload_host_services
    $rmdir --ignore-fail-on-non-empty /usr/local/libexec/sealforge /etc/sealforge 2>/dev/null || true
    printf '%s\n' "Uninstalled $service_name artifacts."
}

require_root
case "${1:-install}" in
    install)
        (( $# <= 2 )) || fail 'usage: sealforge-hotplug-install.sh [install [project]|uninstall|rollback]'
        project_name=${2:-sealforge}
        validate_project "$project_name"
        install_artifacts "$project_name"
        ;;
    uninstall|rollback)
        (( $# == 1 )) || fail 'usage: sealforge-hotplug-install.sh [install [project]|uninstall|rollback]'
        uninstall_artifacts
        ;;
    *)
        fail 'usage: sealforge-hotplug-install.sh [install [project]|uninstall|rollback]'
        ;;
esac
