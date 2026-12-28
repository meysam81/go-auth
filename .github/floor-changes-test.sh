#!/usr/bin/env bash
# Tests which changes of a floor floor-changes.sh reports.
#
#   .github/floor-changes-test.sh
set -euo pipefail

script=$(cd "$(dirname "$0")" && pwd)/floor-changes.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/.github" "$tmp/internal/sqltest" "$tmp/redisstore"
cp "$script" "$tmp/.github/"
cd "$tmp"
git init -q
printf '# comment\none 97\ntwo 90.5\nthree 0\n' >.coverage-floor
printf 'one 98\nhelper none\n' >.mutation-floor
printf 'one 92\n' >internal/sqltest/.coverage-floor
printf '. 97\n' | tee redisstore/.coverage-floor >redisstore/.mutation-floor
git add .
git -c user.name=test -c user.email=test@example.com -c commit.gpgsign=false commit -qm base

failed=0

# t <name> <edit> [expected line...]
t() {
  local name=$1 edit=$2 want got rc=0
  shift 2
  want=$(printf '%s\n' "$@")
  git checkout -q -- . && git clean -fdq
  eval "$edit"
  got=$(.github/floor-changes.sh HEAD) || rc=$?
  if [ "$rc" -eq 0 ] && [ "$got" = "$want" ]; then
    echo "ok $name"
  else
    echo "FAIL $name: exit $rc"
    # Changed, so that an expected ::warning is not read as an annotation.
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") | sed 's/^/  | /; s/::warning/warning/' || true # diff exits 1
    failed=1
  fi
}

coverage='::warning file=.coverage-floor::'
t 'nothing changed' :
t 'a floor rises, and a package is added' 'sed -i "s/^one .*/one 98/" .coverage-floor; echo "new 1" >>.coverage-floor'
t 'a comment changes' 'sed -i "s/^# .*/# other/" .coverage-floor'
t 'a floor falls' 'sed -i "s/^one .*/one 9/" .coverage-floor' "${coverage}one: the floor falls from 97 to 9"
t 'a floor falls by a tenth' 'sed -i "s/^two .*/two 90.4/" .coverage-floor' "${coverage}two: the floor falls from 90.5 to 90.4"
t 'a line is gone' 'sed -i "/^two /d" .coverage-floor' "${coverage}two: the floor of 90.5 is gone"
t 'a line is commented out' 'sed -i "s/^two /# two /" .coverage-floor' "${coverage}two: the floor of 90.5 is gone"
t 'a floor becomes none' 'sed -i "s/^one .*/one none/" .mutation-floor' '::warning file=.mutation-floor::one: the floor falls from 98 to none'
t 'none becomes a floor' 'sed -i "s/^helper .*/helper 5/" .mutation-floor'
t 'a line without a floor is gone' 'sed -i "/^helper /d" .mutation-floor'
t 'a file is gone' 'rm internal/sqltest/.coverage-floor' '::warning file=internal/sqltest/.coverage-floor::one: the floor of 92 is gone'
t 'a file is empty' ': >internal/sqltest/.coverage-floor' '::warning file=internal/sqltest/.coverage-floor::one: the floor of 92 is gone'
t 'a floor of redisstore falls' 'echo ". 96" >redisstore/.coverage-floor' '::warning file=redisstore/.coverage-floor::.: the floor falls from 97 to 96'
t 'a floor of redisstore is gone' 'rm redisstore/.mutation-floor' '::warning file=redisstore/.mutation-floor::.: the floor of 97 is gone'
t 'a file is new' 'echo "one 1" >internal/sqltest/.mutation-floor'
t 'two files change' 'sed -i "s/^one .*/one 9/" .coverage-floor .mutation-floor' \
  "${coverage}one: the floor falls from 97 to 9" '::warning file=.mutation-floor::one: the floor falls from 98 to 9'

if .github/floor-changes.sh no-such-commit >/dev/null 2>&1; then
  echo "FAIL a base that does not exist: passed"
  failed=1
else
  echo "ok a base that does not exist"
fi

exit "$failed"
