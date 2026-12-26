#!/usr/bin/env bash
# Checks the package boundaries of .golangci.yml in a way that no nolint comment lifts.
#
#   .github/boundaries.sh [package pattern...]
#
# The boundaries are depguard rules, and golangci-lint drops an issue where a nolint
# comment says so: beside the import, above the package clause, naming depguard or
# no linter at all. A `//line` comment does the same by giving the file the name of a
# test. So depguard runs alone here, on a copy of the tree in which those words mean
# nothing. That needs no list of the spellings the linter accepts, which a search for
# the comment would.
#
# Without a pattern it checks everything, the module in internal/sqltest included. Like
# any run of golangci-lint it sees the files that are compiled on GOOS and GOARCH, so
# not one that a build constraint leaves out there.
# Needs golangci-lint, at the version ci.yml pins, on PATH.
set -euo pipefail

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar --exclude=./.git -cf - . | tar -xf - -C "$tmp"
cd "$tmp"

# The words may be part of a string or a name: nothing here runs, and a name is
# changed everywhere.
find . -name '*.go' -exec \
  sed -i -E 's/nolint/no_lint/Ig; s,(//|/\*)line ,\1 line ,g' {} +

lint() { golangci-lint run --allow-parallel-runners --timeout=5m --enable-only=depguard "$@"; }

if [ "$#" -gt 0 ]; then
  lint "$@"
else
  lint ./...
  cd internal/sqltest
  lint ./...
fi
