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
# the comment would. The configuration is always that of the root: golangci-lint would
# otherwise take one beside the module it runs in.
#
# Without a pattern it checks every module, those of the examples too: a new one is
# checked without an edit here. A run of
# golangci-lint sees only the files that are compiled on its GOOS and GOARCH, so there
# is one for each system in .dependency-footprint, and for linux one more without cgo.
# What no run sees is a file for another processor than this machine's, for another
# system, for darwin or windows with cgo, or behind a build tag.
# Needs a linux machine with a C compiler, and golangci-lint, at the version ci.yml pins,
# on PATH.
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

# lint <package pattern...> in the module of the working directory. Every run is made,
# whatever the one before it found.
failed=0
lint() {
  local target
  for target in linux/1 linux/0 darwin/0 windows/0; do
    echo "${PWD#"$tmp"}/ on ${target%/*}, CGO_ENABLED=${target#*/}"
    GOOS=${target%/*} CGO_ENABLED=${target#*/} \
      golangci-lint run --config="$tmp/.golangci.yml" --allow-parallel-runners --timeout=5m --enable-only=depguard "$@" || failed=1
  done
}

if [ "$#" -gt 0 ]; then
  lint "$@"
else
  modules=$(find . -name go.mod -printf '%h\n' | LC_ALL=C sort)
  for module in $modules; do
    cd "$tmp/$module"
    lint ./...
  done
fi
exit "$failed"
