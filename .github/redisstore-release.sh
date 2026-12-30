#!/usr/bin/env bash
# Refuses a release of redisstore that requires a version of the library which is not
# released.
#
#   .github/redisstore-release.sh <base commit>
#
# A tag of redisstore is for good: the module proxy keeps it. Nobody else has the
# `replace` of its go.mod, so whoever imports it builds with the version required there,
# and that has to be one the library promised, not a commit between two releases. The
# library is therefore released first, the version is raised next, and the release of
# redisstore merges last (docs/ci.md).
#
# A release is a change of the version of redisstore in the manifest or of its changelog,
# the two files release-please writes. Released means that origin has the tag.
set -euo pipefail

base=${1:?usage: $0 <base commit>}
library=github.com/meysam81/go-auth/v2
manifest=.release-please-manifest.json
changelog=redisstore/CHANGELOG.md
cd "$(dirname "$0")/.."
git rev-parse --verify --quiet "$base^{commit}" >/dev/null || {
  echo "::error::$base is not a commit of this checkout; whether this releases redisstore is unknown"
  exit 1
}

# 0.0.0 is how release-please writes that a module was never released.
version='.redisstore // "0.0.0"'
old=$(git show "$base:$manifest" | jq -er "$version")
new=$(jq -er "$version" "$manifest")
if [ "$old" = "$new" ] && git diff --quiet "$base" -- "$changelog"; then
  echo "no release of redisstore: it stays at $new"
  exit 0
fi

required=$(cd redisstore && go mod edit -json | jq -r --arg library "$library" '.Require[]? | select(.Path == $library).Version')
refuse() {
  echo "::error file=redisstore/go.mod::$1; release the library first, then raise the version here (docs/ci.md)"
  exit 1
}
[ -n "$required" ] || refuse "redisstore does not require $library"
# The pattern of golang.org/x/mod/module. A tag of that form would not make it a release.
if [[ $required =~ ^v[0-9]+\.(0\.0-|[0-9]+\.[0-9]+-([^+]*\.)?0\.)[0-9]{14}-[A-Za-z0-9]+(\+.*)?$ ]]; then
  refuse "redisstore requires $library $required, a pseudo-version"
fi
tags=$(git ls-remote --tags origin) || {
  echo "::error::could not read the tags of origin; whether $library $required is released is unknown"
  exit 1
}
[[ $'\n'$tags$'\n' == *$'\t'"refs/tags/$required"$'\n'* ]] ||
  refuse "redisstore requires $library $required, which has no tag"
echo "redisstore $new requires $library $required, which is released"
