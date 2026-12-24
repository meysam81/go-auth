#!/usr/bin/env bash
# Tests the branches of mutation-floor.sh that must fail closed, on a module of
# its own and with a gremlins that only reports the verdicts a case asks for.
#
#   .github/mutation-floor-test.sh
#
# Needs go and jq on PATH.
set -euo pipefail

script=$(cd "$(dirname "$0")" && pwd)/mutation-floor.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GITHUB_STEP_SUMMARY=/dev/null
export PATH="$tmp/bin:$PATH"

mkdir "$tmp/bin"
cat >"$tmp/bin/gremlins" <<'STUB'
#!/usr/bin/env bash
# Like gremlins, no mutant means no report and exit 0.
for arg in "$@"; do case $arg in --output=*) out=${arg#--output=} ;; esac; done
[ -n "${VERDICTS:-}" ] || exit 0
jq -cn --arg v "$VERDICTS" '{files: [{file_name: "a.go", mutations: [
  $v | split(",")[] | split("*") as [$status, $n] | range($n | tonumber)
  | {status: $status, type: "T", line: 1, column: 1}]}]}' >"$out"
STUB
chmod +x "$tmp/bin/gremlins"

failed=0

# t <name> <"ok" or the message it must fail with> <edit> <script arguments...>
t() {
  local name=$1 want=$2 edit=$3 out rc=0 verdict=FAIL
  shift 3
  rm -rf "$tmp/m"
  mkdir -p "$tmp/m/.github" "$tmp/m/one" "$tmp/m/two" "$tmp/m/helper"
  cp "$script" "$tmp/m/.github/"
  printf 'module example.com/m\n\ngo 1.26\n' >"$tmp/m/go.mod"
  for pkg in one two helper; do echo "package $pkg" >"$tmp/m/$pkg/a.go"; done
  printf '# comment\none 98\ntwo 93.2\nhelper none\n' >"$tmp/m/.mutation-floor"
  (cd "$tmp/m" && eval "$edit")
  out=$("$tmp/m/.github/mutation-floor.sh" "$@" 2>&1) || rc=$?
  if [ "$want" = ok ]; then
    [ "$rc" -ne 0 ] || verdict=ok
  elif [ "$rc" -ne 0 ] && grep -qF -- "$want" <<<"$out"; then
    verdict=ok
  fi
  echo "$verdict $name"
  if [ "$verdict" = FAIL ]; then
    echo "  exit $rc, want: $want"
    # Indented, so that an expected ::error:: is not read as an annotation.
    sed 's/^/  | /; s/::error::/error: /' <<<"$out"
    failed=1
  fi
}

t 'list: complete file' ok : list
t 'list: package without a line' 'no line in' 'sed -i "/^two /d" .mutation-floor' list
t 'list: line without a package' 'do not exist' 'echo "gone 98" >>.mutation-floor' list
t 'list: repeated line' 'once per package' 'echo "one 1" >>.mutation-floor' list
t 'list: floor is not a number' 'once per package' 'sed -i "s/^one .*/one 98%/" .mutation-floor' list
t 'list: floor of zero' 'once per package' 'sed -i "s/^one .*/one 0/" .mutation-floor' list
t 'list: floor above 100' 'once per package' 'sed -i "s/^one .*/one 101/" .mutation-floor' list
t 'list: third field' 'once per package' 'sed -i "s/^one .*/one 98 none/" .mutation-floor' list
t 'list: no floor at all' 'holds no floor' 'sed -i -E "s/ [0-9.]+$/ none/" .mutation-floor' list

VERDICTS='KILLED*1' \
  t 'check: package without a floor' 'has no floor' : check helper
VERDICTS='KILLED*1' \
  t 'check: unknown package' 'has no floor' : check gone
VERDICTS='' \
  t 'check: no report' 'wrote no report' : check one
VERDICTS='NOT VIABLE*3,NOT COVERED*2' \
  t 'check: no verdict' 'no mutant got a verdict' : check one
VERDICTS='KILLED*49,LIVED*1' \
  t 'check: at the floor' ok : check one
VERDICTS='KILLED*48,LIVED*1' \
  t 'check: just below the floor' 'below its floor' : check one
VERDICTS='KILLED*48,TIMED OUT*1' \
  t 'check: a timed out mutant counts' 'below its floor' : check one
VERDICTS='KILLED*48,ERRORED*1' \
  t 'check: an errored mutant counts' 'below its floor' : check one
VERDICTS='KILLED*9,NOT VIABLE*5,NOT COVERED*5' \
  t 'check: not viable and not covered do not count' ok : check one

exit "$failed"
