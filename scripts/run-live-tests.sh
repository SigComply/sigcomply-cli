#!/usr/bin/env bash
# Runs `go test -tags live` for the live E2E workflow (.github/workflows/live-e2e.yml).
#
#   scripts/run-live-tests.sh <test regex> <package>...
#
# go test runs without -v, so the log holds only the summary and the
# failure messages of failing tests. Those messages are written to be safe
# for a public log (cmd/sigcomply/live_e2e_harness_test.go,
# sourcetest.PublicError).
set -euo pipefail

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <test regex> <package>..." >&2
    exit 2
fi
pattern="$1"
shift

exec go test -tags live -count=1 -timeout 80m -run "$pattern" "$@"
