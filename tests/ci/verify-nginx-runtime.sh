#!/usr/bin/env bash
# Shell entry point for the stock Nginx runtime smoke test.
# Runs the Python driver with the same environment scrubbing as other CI tests.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Scrub Compose/Docker project overrides to avoid leaking project names
for key in "${!SEALFORGE_@}" "${!COMPOSE_@}" "${!DOCKER_@}"; do
    unset "$key" 2>/dev/null || true
done

exec python3 "${SCRIPT_DIR}/verify_nginx_runtime.py"
