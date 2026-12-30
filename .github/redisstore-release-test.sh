#!/usr/bin/env bash
# Tests which pull requests redisstore-release.sh takes for a release of redisstore, and
# which of them it refuses, in a repository of its own whose origin is a directory.
#
#   .github/redisstore-release-test.sh
#
# Needs go and jq on PATH.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

git init -q --bare "$tmp/origin"
git init -q --bare "$tmp/empty"
mkdir -p "$tmp/repo/.github" "$tmp/repo/redisstore"
cd "$tmp/repo"
git init -q
git remote add origin "$tmp/origin"
cp "$here/redisstore-release.sh" .github/

# manifest <version of redisstore, or none> [version of the library]
manifest() {
  jq -n --arg module "$1" --arg library "${2:-2.0.0-alpha.6}" \
    '{".": $library} + if $module == "none" then {} else {redisstore: $module} end' >.release-please-manifest.json
}
requires() { sed -i "s|\(go-auth/v2\) v.*|\1 $1|" redisstore/go.mod; }
release() { # <version>
  manifest "$1"
  echo "## $1" >>redisstore/CHANGELOG.md
}
base() { # <branch>: the tree as it stands is what a case starts from
  git add -A
  git -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false commit -qm "$1"
  git branch "$1"
}

echo '# Changelog' >CHANGELOG.md
cat >redisstore/go.mod <<'MOD'
module github.com/meysam81/go-auth/redisstore

go 1.26.12

require (
	github.com/meysam81/go-auth/v2 v2.0.0-alpha.6
	github.com/redis/go-redis/v9 v9.24.1
)

replace github.com/meysam81/go-auth/v2 => ../
MOD
manifest none
base unlisted
manifest 0.0.0
base unreleased
release 0.1.0
base released

tagged_pseudo=v2.0.0-alpha.6.0.20270101000000-0123456789ab
git push -q origin HEAD:refs/tags/v2.0.0-alpha.6 HEAD:refs/tags/v2.0.0-alpha.70 "HEAD:refs/tags/$tagged_pseudo" \
  HEAD:refs/tags/redisstore/v2.0.0-alpha.8 HEAD:refs/heads/v2.0.0-alpha.9

failed=0

# t <name> <base> <edit> <pass|fail> <what the output says>
t() {
  local name=$1 base=$2 edit=$3 want=$4 says=$5 got=pass out
  git reset -q --hard "$base" && git clean -fdq
  git remote set-url origin "$tmp/origin"
  eval "$edit"
  git add -A
  out=$(.github/redisstore-release.sh "$base" 2>&1) || got=fail
  if [ "$got" = "$want" ] && [[ $out == *"$says"* ]]; then
    echo "ok $name"
  else
    echo "FAIL $name: $got, want $want with '$says'"
    # Changed, so that an expected ::error is not read as an annotation.
    sed 's/^/  | /; s/::error/error/' <<<"$out"
    failed=1
  fi
}

none='no release of redisstore'
t 'nothing changes' released : pass "$none"
t 'the library is released' released 'manifest 0.1.0 2.0.0-alpha.7; echo "## 2.0.0-alpha.7" >>CHANGELOG.md' pass "$none"
t 'a pseudo-version, and no release' released 'requires "$tagged_pseudo"' pass "$none"
t 'the required version is raised, and no release' released 'requires v2.0.0-alpha.70' pass "$none"
t 'the module enters the manifest as never released' unlisted 'manifest 0.0.0' pass "$none"

ok='v2.0.0-alpha.6, which is released'
t 'a release' released 'release 0.2.0' pass "$ok"
t 'the first release' unreleased 'release 0.1.0' pass "$ok"
t 'the first release of a module the manifest does not list' unlisted 'release 0.1.0' pass "$ok"
t 'a release without the replace' released 'release 0.2.0; sed -i "/^replace/d" redisstore/go.mod' pass "$ok"
t 'a requirement on a line of its own' released 'release 0.2.0; sed -i "/go-auth\/v2 v/d" redisstore/go.mod
  echo "require github.com/meysam81/go-auth/v2 v2.0.0-alpha.6 // raised" >>redisstore/go.mod' pass "$ok"

for pseudo in v2.0.0-alpha.5.0.20261225173702-e9544eabef84 v2.0.1-0.20261225173702-e9544eabef84 \
  v2.0.0-20261225173702-e9544eabef84 "$tagged_pseudo"; do
  t "the pseudo-version $pseudo" released 'release 0.2.0; requires "$pseudo"' fail "$pseudo, a pseudo-version"
done
t 'a pseudo-version in the first release' unreleased 'release 0.1.0; requires "$tagged_pseudo"' fail 'a pseudo-version'
t 'a version without a tag, though a longer tag starts with it' released 'release 0.2.0; requires v2.0.0-alpha.7' fail 'v2.0.0-alpha.7, which has no tag'
t 'a pattern that a tag matches' released 'release 0.2.0; requires "v2.0.0-alpha.*"' fail 'errors parsing'
t 'a tag of redisstore, not of the library' released 'release 0.2.0; requires v2.0.0-alpha.8' fail 'has no tag'
t 'a branch, not a tag' released 'release 0.2.0; requires v2.0.0-alpha.9' fail 'has no tag'
t 'no requirement of the library' released 'release 0.2.0; sed -i "/go-auth\/v2 v/d" redisstore/go.mod' fail 'does not require'
t 'a requirement of v1 of the library' released 'release 0.2.0; sed -i "s|go-auth/v2 v.*|go-auth v1.1.4|" redisstore/go.mod' fail 'does not require'
t 'a requirement that is commented out' released 'release 0.2.0; sed -i "s|github.com/meysam81/go-auth/v2 v|// &|" redisstore/go.mod' fail 'does not require'
t 'a new version without a changelog' released 'manifest 0.2.0; requires v2.0.0-alpha.7' fail 'has no tag'
t 'a new changelog without a version' released 'echo "## 0.2.0" >>redisstore/CHANGELOG.md; requires v2.0.0-alpha.7' fail 'has no tag'

# The file of this tree is read as well. An origin without a tag refuses whatever it requires.
real=$(sed -n 's|.*github.com/meysam81/go-auth/v2 \(v[^ ]*\).*|\1|p' "$here/../redisstore/go.mod")
t 'the go.mod of this tree' released 'release 0.2.0; cp "$here/../redisstore/go.mod" redisstore/; git remote set-url origin "$tmp/empty"' \
  fail "requires github.com/meysam81/go-auth/v2 ${real:?}, "

t 'an origin that does not answer' released 'release 0.2.0; git remote set-url origin "$tmp/nowhere"' fail 'could not read the tags'
t 'a go.mod that go cannot read' released 'release 0.2.0; echo "require (" >>redisstore/go.mod' fail 'errors parsing'
t 'a manifest that is no JSON' released 'echo "{" >.release-please-manifest.json' fail ''
t 'no manifest' released 'rm .release-please-manifest.json' fail ''

git reset -q --hard released
if .github/redisstore-release.sh no-such-commit >/dev/null 2>&1; then
  echo "FAIL a base that does not exist: passed"
  failed=1
else
  echo "ok a base that does not exist"
fi

exit "$failed"
