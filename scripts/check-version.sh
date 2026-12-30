#!/usr/bin/env bash
# Makes sure that the version of the code, of gin/go.mod and of the CHANGELOG match.
#
#   scripts/check-version.sh                 # CI: the version is valid
#   scripts/check-version.sh 0.1.0           # release: the tag is the version
#   scripts/check-version.sh --notes 0.1.0   # prints the section of the CHANGELOG
set -euo pipefail
cd "$(dirname "$0")/.."

fail() {
    echo "$1" >&2
    exit 1
}

if [ "${1:-}" = "--notes" ]; then
    awk -v heading="## [${2:?The version is missing.}] - " '
        index($0, "## [") == 1 { found = index($0, heading) == 1; next }
        found { print }
    ' CHANGELOG.md
    exit 0
fi

version=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' version.go)
[ -n "$version" ] || fail "version.go has no line with the version."
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] ||
    fail "The version $version is not X.Y.Z or X.Y.Z-suffix."
grep -qF '## [Unreleased]' CHANGELOG.md || fail "CHANGELOG.md has no section ## [Unreleased]."

# Go ignores the replace line of gin/go.mod in an app, so the required version must exist.
required=$(sed -n 's/^[[:space:]]*github.com\/amedina068\/mothtrap-go v\([^[:space:]]*\)$/\1/p' gin/go.mod)
[ "$required" = "$version" ] || fail "gin/go.mod requires the version $required, but the code has $version."

if [ $# -gt 0 ]; then
    wanted=${1#v}
    [ "$wanted" = "$version" ] || fail "The tag has the version $wanted, but the code has $version."
    grep -qE "^## \[${version//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md ||
        fail "CHANGELOG.md has no section ## [$version] - YYYY-MM-DD."
fi
echo "The version is $version."
