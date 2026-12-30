#!/usr/bin/env bash
# Makes sure that the root module has no dependencies. The adapters are modules of their own.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off GOFLAGS=-mod=mod

modules=$(go list -m all)
if [ "$modules" != "github.com/amedina068/mothtrap-go" ]; then
    printf 'The root module has dependencies:\n%s\n' "$modules" >&2
    exit 1
fi
if [ -e go.sum ]; then
    echo "The root module has a go.sum file, but it needs none." >&2
    exit 1
fi
echo "The root module has no dependencies."
