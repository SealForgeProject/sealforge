#!/usr/bin/env bash
# Shared version validator: SemVer ∩ Docker tag grammar.
# Sourced by build-release.sh and verify-production-images.sh.
# Both scripts MUST accept/reject the identical set of versions:
#   accept: v1.2.3, v1.2.3-alpha.1, v1.2.3--, v1.2.3-alpha.-
#   reject: v1.2.3+build.5, v1.2.3.4, v1.2.3..x, v01.2.3, v1.2.3-01
#
# Rules (semver.org §2 + Docker tag grammar):
#   - Must start with 'v' prefix.
#   - MAJOR.MINOR.PATCH are non-negative integers without leading zeros.
#   - Optional prerelease: dot-separated identifiers of [0-9A-Za-z-].
#     Numeric identifiers must not have leading zeros (0 is allowed alone).
#     A lone hyphen is a valid non-numeric prerelease identifier.
#   - Build metadata (+...) is valid SemVer but invalid in a Docker tag → rejected.
#   - The assembled tag "worker-jsign-<version>" must match
#     ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ (Docker tag length + charset).

is_strict_semver() {
    local value="$1"
    local prerelease=""
    local number
    local identifier
    local docker_tag

    [[ "$value" == v* ]] || return 1

    # Build metadata (+...) is valid SemVer but invalid in a Docker tag.
    [[ "$value" != *+* ]] || return 1
    docker_tag="worker-jsign-${value}"
    [[ "$docker_tag" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || return 1
    value="${value#v}"

    if [[ "$value" == *-* ]]; then
        prerelease="${value#*-}"
        value="${value%%-*}"
        [[ -n "$prerelease" && "$prerelease" != .* && "$prerelease" != *. && "$prerelease" != *..* ]] || return 1
        while IFS= read -r identifier; do
            [[ "$identifier" =~ ^[0-9A-Za-z-]+$ ]] || return 1
            # SemVer permits a lone hyphen as a non-numeric prerelease identifier.
            if [[ "$identifier" =~ ^[0-9]+$ && "$identifier" != 0 && "$identifier" == 0* ]]; then
                return 1
            fi
        done < <(printf '%s\n' "$prerelease" | tr '.' '\n')
    fi

    [[ "$value" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 1
    for number in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"; do
        [[ "$number" == 0 || "$number" != 0* ]] || return 1
    done
}
