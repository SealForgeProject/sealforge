#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Test the deployed permission/API/Worker path. No direct token/PIN/alias bypass.
exec python3 "$ROOT/tests/ci/physical-token-e2e.py" "$@"
