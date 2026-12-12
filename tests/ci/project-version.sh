#!/usr/bin/env bash
# Print the release tag derived from the single version source.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

prefix="$(sed -n 's:.*<VersionPrefix>\(.*\)</VersionPrefix>.*:\1:p' Directory.Build.props | head -1)"
suffix="$(sed -n 's:.*<VersionSuffix>\(.*\)</VersionSuffix>.*:\1:p' Directory.Build.props | head -1)"
[[ -n "$prefix" ]] || { echo "ERROR: Directory.Build.props has no VersionPrefix" >&2; exit 1; }
[[ -z "$suffix" ]] || prefix="$prefix-$suffix"
printf 'v%s\n' "$prefix"
