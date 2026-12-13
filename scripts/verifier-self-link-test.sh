#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 1 ]]; then echo "Usage: $0 PERMISSION_SET" >&2; exit 2; fi
# Use a dedicated test transaction; the public GET advances its state.
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
OUTPUT_DIR="$out" bash scripts/verifier-http-create.sh "$1" >/dev/null
OID4VP_TEST_LINK="$(cat "$out/oid4vp-link.txt")" go test ./internal/services/holder -run '^TestOwnAuthorizationLink$' -count=1 -v
