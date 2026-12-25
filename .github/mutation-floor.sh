#!/usr/bin/env bash
# The mutation gate: gremlins changes one condition or operator at a time and
# reruns the package's tests; .mutation-floor holds the share of those mutants
# the tests must kill.
#
#   .github/mutation-floor.sh list             the packages that have a floor
#   .github/mutation-floor.sh check <package>  mutate one, compare with its floor
#
# Needs gremlins, at the version ci.yml pins, and jq on PATH.
set -euo pipefail

# gremlins hands GOFLAGS to the tests of each mutant. -short leaves out the
# tests that compare durations: they take minutes, and what else runs decides
# them when several mutants run at once.
export GOWORK=off GOFLAGS=-short
cd "$(dirname "$0")/.."
floors=.mutation-floor

fail() {
  echo "::error::$*" >&2
  exit 1
}

# list fails closed in both directions, like the coverage gate: a package with
# no line looks the same as one no test pins, and a line whose package is gone
# is what a rename that lost its gate leaves behind.
list() {
  local module have want bad
  bad=$(awk '!/^[[:space:]]*(#|$)/ && (NF != 2 || $2 !~ /^([0-9]+(\.[0-9]+)?|none)$/ || ($2 != "none" && ($2 + 0 <= 0 || $2 + 0 > 100)) || seen[$1]++)' "$floors")
  [ -z "$bad" ] || fail "$floors: a line is '<package> <percent above 0, at most 100>' or '<package> none', once per package: ${bad//$'\n'/, }"
  module=$(go list -m)
  # A package without Go files outside its tests has nothing to mutate.
  have=$(go list -f '{{if .GoFiles}}{{.ImportPath}}{{end}}' ./... | sed "s|^${module}/||" | LC_ALL=C sort)
  want=$(awk '!/^[[:space:]]*(#|$)/ { print $1 }' "$floors" | LC_ALL=C sort)
  bad=$(LC_ALL=C comm -23 <(printf '%s\n' "$have") <(printf '%s\n' "$want"))
  [ -z "$bad" ] || fail "no line in $floors for: ${bad//$'\n'/ }"
  bad=$(LC_ALL=C comm -13 <(printf '%s\n' "$have") <(printf '%s\n' "$want"))
  [ -z "$bad" ] || fail "$floors names packages that do not exist: ${bad//$'\n'/ }"
  bad=$(awk '!/^[[:space:]]*(#|$)/ && $2 != "none" { print $1 }' "$floors")
  [ -n "$bad" ] || fail "$floors holds no floor; the gate certified nothing"
  printf '%s\n' "$bad"
}

check() {
  local pkg=$1 floor report counts killed counted score
  floor=$(awk -v pkg="$pkg" '$1 == pkg { print $2 }' "$floors")
  [[ "$floor" =~ ^[0-9] ]] || fail "$pkg has no floor in $floors"
  report=$(mktemp)
  # shellcheck disable=SC2064 # the path is fixed here, not when the trap runs
  trap "rm -f '$report'" EXIT
  # -E / leaves out the packages below this one; each has a line of its own.
  # The timeout is a multiple of the time the unmutated tests took, which a
  # warm build cache makes shorter than one compilation, hence the minimum.
  gremlins unleash --workers="${GREMLINS_WORKERS:-4}" --timeout-min=60s \
    --exclude-files=/ --output="$report" "./$pkg"
  # gremlins leaves a mutant without a verdict out of its efficacy, so a slow
  # runner could hide a survivor. Here it counts against the floor. With no
  # mutant at all gremlins writes no report and exits 0.
  [ -s "$report" ] || fail "$pkg: gremlins wrote no report; nothing was tested"
  counts=$(jq -r '[.files[].mutations[].status]
    | [(map(select(. == "KILLED")) | length),
       (map(select(IN("KILLED", "LIVED", "TIMED OUT", "ERRORED"))) | length)]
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
  list) list ;;
  check) check "${2:?package}" ;;
  *) fail "usage: $0 list | check <package>" ;;
esac
