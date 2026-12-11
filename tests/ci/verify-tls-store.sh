#!/usr/bin/env bash
# Behaviour checks for the host-managed TLS certificate store helper.
# The Python fixtures use only the host openssl and temporary directories.
set -Eeuo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
exec python3 -I tests/ci/test-tls-store.py "$@"
