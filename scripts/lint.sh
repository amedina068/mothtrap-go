#!/usr/bin/env bash
# Checks the format, then runs go vet, staticcheck and govulncheck in each module.
#
#   scripts/lint.sh              # all the checks
#   scripts/lint.sh --offline    # no govulncheck, which reads a database on the network
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK=off

STATICCHECK=honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK=golang.org/x/vuln/cmd/govulncheck@v1.11.0

files=$(gofmt -l ./*.go internal gin examples contract)
if [ -n "$files" ]; then
    printf 'Run gofmt -w on these files:\n%s\n' "$files" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
GOBIN="$work" go install "$STATICCHECK"
[ "${1:-}" = "--offline" ] || GOBIN="$work" go install "$GOVULNCHECK"

for module in . gin examples; do
    echo "Module $module"
    (
        cd "$module"
        go vet ./...
        "$work/staticcheck" ./...
    )
done
[ "${1:-}" != "--offline" ] || exit 0

for module in . gin examples; do
    echo "Vulnerabilities of the module $module"
    (
        cd "$module"
        "$work/govulncheck" ./...
    )
done
