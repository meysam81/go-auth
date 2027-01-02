#!/usr/bin/env bash
# The mutation gate: gremlins changes one condition or operator at a time and
# reruns the package's tests; .mutation-floor holds the share of those mutants
# the tests must kill.
#
#   .github/mutation-floor.sh list             the packages that have a floor
#   .github/mutation-floor.sh check <package>  mutate one, compare with its floor
#
#   .github/mutation-floor.sh sql-list
#   .github/mutation-floor.sh sql-check <package>
#
# The tests beside the packages of sqlstore have no database, so check tests no mutant
# of what a statement answers. sql-list and sql-check do the same as the two above with
# the tests of internal/sqltest added, on SQLite, against the floors in
# internal/sqltest/.mutation-floor.
#
#   .github/mutation-floor.sh redis-list
#   .github/mutation-floor.sh redis-check <package>
#
# The same for the module redisstore, whose package is `.`, against the floors in
# redisstore/.mutation-floor. GOAUTH_TEST_REDIS_ADDR names a server that nothing else uses
# meanwhile (.github/redis-server.sh starts one).
#
# Needs gremlins, at the version ci.yml pins, and jq on PATH.
set -euo pipefail

# gremlins hands GOFLAGS to the tests of each mutant. -short leaves out the
# tests that compare durations: they take minutes, and what else runs decides
# them when several mutants run at once. It also leaves out the slowest runs at
# volume, whose seconds would be paid once for every mutant.
export GOWORK=off GOFLAGS=-short
cd "$(dirname "$0")/.."
tmp=
trap 'rm -rf "$tmp"' EXIT

fail() {
  echo "::error::$*" >&2
  exit 1
}

# gremlins reads a configuration file from the module it runs in, which can switch off
# the mutators that a test does not kill. It takes the name .gremlins with any extension
# it knows, or with none, so nothing in the tree may start with that name. A comment in
# the source does the same for a statement, a declaration or, above the package clause,
# a whole file.
refuse_config() {
  local found
  found=$(find . -path ./.git -prune -o -iname '.gremlins*' -print)
  [ -z "$found" ] || fail "the gate runs gremlins with no configuration but its own; remove ${found//$'\n'/ }"
  found=$(find . -path ./.git -prune -o -name '*.go' -exec grep -qF '//nomutant:' {} \; -print)
  [ -z "$found" ] || fail "no mutator may be switched off in the source; remove the //nomutant comment from ${found//$'\n'/ }"
}

# list <floors> <package pattern> [module directory] fails closed in both directions, like the coverage
# gate: a package with no line looks the same as one no test pins, and a line whose
# package is gone is what a rename that lost its gate leaves behind.
list() {
  local floors=$1 pattern=$2 dir=${3-.} module have want bad
  refuse_config
  [ -f "$floors" ] || fail "$floors does not exist"
  bad=$(awk '!/^[[:space:]]*(#|$)/ && (NF != 2 || $2 !~ /^([0-9]+(\.[0-9]+)?|none)$/ || ($2 != "none" && ($2 + 0 <= 0 || $2 + 0 > 100)) || seen[$1]++)' "$floors")
  [ -z "$bad" ] || fail "$floors: a line is '<package> <percent above 0, at most 100>' or '<package> none', once per package: ${bad//$'\n'/, }"
  module=$(go -C "$dir" list -m)
  # A package without Go files outside its tests has nothing to mutate.
  have=$(go -C "$dir" list -f '{{if .GoFiles}}{{.ImportPath}}{{end}}' "$pattern" | sed "s|^${module}/||; s|^${module}\$|.|" | LC_ALL=C sort)
  want=$(awk '!/^[[:space:]]*(#|$)/ { print $1 }' "$floors" | LC_ALL=C sort)
  bad=$(LC_ALL=C comm -23 <(printf '%s\n' "$have") <(printf '%s\n' "$want"))
  [ -z "$bad" ] || fail "no line in $floors for: ${bad//$'\n'/ }"
  bad=$(LC_ALL=C comm -13 <(printf '%s\n' "$have") <(printf '%s\n' "$want"))
  [ -z "$bad" ] || fail "$floors names packages that do not exist: ${bad//$'\n'/ }"
  bad=$(awk '!/^[[:space:]]*(#|$)/ && $2 != "none" { print $1 }' "$floors")
  [ -n "$bad" ] || fail "$floors holds no floor; the gate certified nothing"
  printf '%s\n' "$bad"
}

# floor <floors> <package pattern> <package> [module directory] reads one floor, from a file that list accepts.
floor() {
  local floor
  list "$1" "$2" "${4-.}" >/dev/null
  floor=$(awk -v pkg="$3" '$1 == pkg { print $2 }' "$1")
  [[ "$floor" =~ ^[0-9] ]] || fail "$3 has no floor in $1"
  printf '%s\n' "$floor"
}

check() {
  local pkg=$1 floor
  floor=$(floor .mutation-floor ./... "$pkg")
  tmp=$(mktemp -d)
  # -E / leaves out the packages below this one; each has a line of its own.
  # The timeout is a multiple of the time the unmutated tests took, which a
  # warm build cache makes shorter than one compilation, hence the minimum.
  gremlins unleash --workers="${GREMLINS_WORKERS:-4}" --timeout-min=60s \
    --exclude-files=/ --output="$tmp/report" "./$pkg"
  judge "$pkg" "$floor" "$tmp/report"
}

sql_check() {
  local pkg=$1 floor start
  floor=$(floor internal/sqltest/.mutation-floor ./sqlstore/... "$pkg")
  tmp=$(mktemp -d)
  # gremlins knows the tests of one module, so in a copy of the tree internal/sqltest
  # becomes a package of the library's module, with the same drivers.
  mkdir "$tmp/tree"
  tar --exclude=./.git -cf - . | tar -xf - -C "$tmp/tree"
  cd "$tmp/tree"
  go mod edit -json internal/sqltest/go.mod |
    jq -r --arg m "$(go list -m)" '.Require[] | select(.Path != $m) | "-require=\(.Path)@\(.Version)"' |
    xargs -r go mod edit
  cat internal/sqltest/go.sum >>go.sum
  rm internal/sqltest/go.mod internal/sqltest/go.sum
  # Not on PostgreSQL: there a mutant that leaves a transaction open can keep its locks
  # for good, and whether a test fails before another one waits for them depends on the
  # speed of the machine. CI=false lets the tests of PostgreSQL alone skip themselves.
  export CI=false GOAUTH_TEST_POSTGRES_DSN=
  # The first test that fails has decided about a mutant; without -failfast the others
  # then wait minutes for writes that never come. Left out are also the tests of the
  # suites, which run broken stores and must see them fail, and those of SQLite under
  # contention, which take ten seconds each time.
  GOFLAGS="$GOFLAGS -failfast -skip=^(TestVariants_|Test[A-Za-z]+_DocumentedSettingsUnderContention\$)|^Test.*\$/^postgres\$"
  start=$SECONDS
  go test -count=1 -coverpkg=./sqlstore/... -coverprofile="$tmp/profile" ./sqlstore/... ./internal/sqltest
  # Five minutes: a test that waits for a competing call gives up after two.
  gremlins unleash --workers="${GREMLINS_WORKERS:-4}" --timeout-min=300s --exclude-files=/ \
    --cross-package --coverage-profile="$tmp/profile" --coverage-elapsed="$((SECONDS - start + 1))s" \
    --output="$tmp/report" "./$pkg"
  judge "$pkg" "$floor" "$tmp/report"
}

redis_check() {
  local pkg=$1 floor
  floor=$(floor redisstore/.mutation-floor ./... "$pkg" redisstore)
  tmp=$(mktemp -d)
  cd redisstore
  # The tests of the broken scripts are left out: they must see their own tests fail.
  GOFLAGS="$GOFLAGS -failfast -skip=^TestVariants_"
  # Without a server the tests skip, unless CI is true. Then they fail, and gremlins, which
  # runs them once without a mutant, stops there.
  export CI=true
  # One worker: the tests change settings of the server while they run. The limit on
  # memory ends a mutant that collects errors in a loop without an end.
  gremlins unleash --workers=1 --timeout-min=300s --test-memory-limit=4G --exclude-files=/ \
    --output="$tmp/report" "./$pkg"
  # A mutant that dies in the middle of a test leaves the server as that test had set it,
  # and the tests of every mutant after it could fail for that reason alone.
  go test -count=1 "./$pkg" ||
    fail "$pkg: the tests fail on the server that the mutants used; a mutant counted as killed may have failed for that"
  judge "$pkg" "$floor" "$tmp/report"
}

# judge <package> <floor> <report of gremlins>
judge() {
  local pkg=$1 floor=$2 report=$3 counts killed counted score
  # gremlins leaves a mutant without a verdict out of its efficacy, so a slow
  # runner, or a comment that skips the mutant, could hide a survivor. Here it
  # counts against the floor. With no mutant at all gremlins writes no report
  # and exits 0.
  [ -s "$report" ] || fail "$pkg: gremlins wrote no report; nothing was tested"
  counts=$(jq -r '[.files[].mutations[].status]
    | [(map(select(. == "KILLED")) | length),
       (map(select(IN("KILLED", "LIVED", "TIMED OUT", "ERRORED", "SKIPPED"))) | length)]
    | @tsv' "$report")
  read -r killed counted <<<"$counts"
  [ "$counted" -gt 0 ] || fail "$pkg: no mutant got a verdict; nothing was tested"
  score=$(awk -v k="$killed" -v n="$counted" 'BEGIN { printf "%.2f", k * 100 / n }')
  {
    echo "### $pkg"
    echo
    echo "$killed of $counted mutants killed: $score %, floor $floor %"
    echo
    jq -r '.files[] | .file_name as $f | .mutations[]
      | select(IN(.status; "KILLED", "NOT VIABLE") | not)
      | "- \(.status) \(.type) at \($f):\(.line):\(.column)"' "$report" | LC_ALL=C sort
  } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  awk -v s="$score" -v f="$floor" 'BEGIN { exit !(s + 0 >= f + 0) }' ||
    fail "$pkg: mutation efficacy $score % is below its floor of $floor %; the mutants listed above are behaviour no test pins"
}

case "${1:-}" in
  list) list .mutation-floor ./... ;;
  check) check "${2:?package}" ;;
  sql-list) list internal/sqltest/.mutation-floor ./sqlstore/... ;;
  sql-check) sql_check "${2:?package}" ;;
  redis-list) list redisstore/.mutation-floor ./... redisstore ;;
  redis-check) redis_check "${2:?package}" ;;
  *) fail "usage: $0 list | sql-list | redis-list | check <package> | sql-check <package> | redis-check <package>" ;;
esac
