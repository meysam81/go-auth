#!/usr/bin/env bash
# Tests that the footprint holds what a consumer compiles with cgo, the default where
# there is a C compiler, and what a consumer compiles without it: a dependency here
# imports one more module in each case.
#
#   .github/dependency-footprint-test.sh
#
# Needs go on PATH, and no network.
set -euo pipefail

script=$(cd "$(dirname "$0")" && pwd)/dependency-footprint.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/m/.github" "$tmp/m/one" "$tmp/dep" "$tmp/withcgo" "$tmp/without"
cp "$script" "$tmp/m/.github/"
cat >"$tmp/m/go.mod" <<'MOD'
module example.com/m

go 1.26

require (
	example.com/dep v0.0.0
	example.com/withcgo v0.0.0
	example.com/without v0.0.0
)

replace (
	example.com/dep => ../dep
	example.com/withcgo => ../withcgo
	example.com/without => ../without
)
MOD
cat >"$tmp/dep/go.mod" <<'MOD'
module example.com/dep

go 1.26

require (
	example.com/withcgo v0.0.0
	example.com/without v0.0.0
)
MOD
printf 'package one\n\nimport _ "example.com/dep"\n' >"$tmp/m/one/a.go"
printf 'package dep\n' >"$tmp/dep/a.go"
printf '//go:build cgo\n\npackage dep\n\nimport _ "example.com/withcgo"\n' >"$tmp/dep/b.go"
printf '//go:build !cgo\n\npackage dep\n\nimport _ "example.com/without"\n' >"$tmp/dep/c.go"
for name in withcgo without; do
  printf 'module example.com/%s\n\ngo 1.26\n' "$name" >"$tmp/$name/go.mod"
  printf 'package %s\n' "$name" >"$tmp/$name/a.go"
done

want='example.com/dep <- one
example.com/withcgo <- one
example.com/without <- one'
for cgo in 0 1; do
  got=$(CGO_ENABLED=$cgo "$tmp/m/.github/dependency-footprint.sh" | grep -v '^#')
  if [ "$got" != "$want" ]; then
    echo "FAIL called with CGO_ENABLED=$cgo:"
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") | sed 's/^/  | /'
    exit 1
  fi
  echo "ok called with CGO_ENABLED=$cgo"
done
