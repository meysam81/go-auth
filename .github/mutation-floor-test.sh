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
  mkdir -p "$tmp/m/.github" "$tmp/m/one" "$tmp/m/two" "$tmp/m/helper" "$tmp/m/sqlstore" "$tmp/m/internal/sqltest"
  cp "$script" "$tmp/m/.github/"
  printf 'module example.com/m\n\ngo 1.26\n' >"$tmp/m/go.mod"
  for pkg in one two helper sqlstore; do echo "package $pkg" >"$tmp/m/$pkg/a.go"; done
  printf '# comment\none 98\ntwo 93.2\nhelper none\nsqlstore 98\n' >"$tmp/m/.mutation-floor"
  echo 'package sqltest' >"$tmp/m/internal/sqltest/a_test.go"
  printf 'module example.com/m/internal/sqltest\n\ngo 1.26\n\nrequire example.com/m v0.0.0\n\nreplace example.com/m => ../..\n' >"$tmp/m/internal/sqltest/go.mod"
  : >"$tmp/m/internal/sqltest/go.sum"
  printf '# comment\nsqlstore 95\n' >"$tmp/m/internal/sqltest/.mutation-floor"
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
t 'list: no floor file' 'does not exist' 'rm .mutation-floor' list
t 'list: a comment that switches a mutator off' 'remove the //nomutant comment from ./two/a.go' 'echo "//nomutant:arithmetic-base sums" >>two/a.go' list
for name in .gremlins.yaml .gremlins.yml .gremlins.json .gremlins one/.gremlins.yaml; do
  t "list: $name in the tree" "but its own; remove ./$name" "echo 'silent: true' >$name" list
done
t 'list: a link named .gremlins.yaml' 'remove ./.gremlins.yaml' 'ln -s go.mod .gremlins.yaml' list

VERDICTS='KILLED*1' \
  t 'check: package without a floor' 'has no floor' : check helper
VERDICTS='KILLED*1' \
  t 'check: unknown package' 'has no floor' : check gone
VERDICTS='KILLED*1' \
  t 'check: a configuration of gremlins in the tree' 'remove ./.gremlins.yaml' 'echo "silent: true" >.gremlins.yaml' check one
VERDICTS='KILLED*1' \
  t 'check: a comment that switches mutators off' 'remove the //nomutant comment' 'printf "//nomutant:all\npackage one\n" >one/a.go' check one
VERDICTS='KILLED*1' \
  t 'check: such a comment right behind code' 'comment from ./one/a.go' 'printf "package one\n\nvar A = \"a\"//nomutant:all\n" >one/a.go' check one
VERDICTS='KILLED*1' \
  t 'check: repeated line' 'once per package' 'echo "one 1" >>.mutation-floor' check one
VERDICTS='KILLED*1' \
  t 'check: floor is not a number' 'once per package' 'sed -i "s/^one .*/one 9O/" .mutation-floor' check one
VERDICTS='KILLED*1' \
  t 'check: floor of zero' 'once per package' 'sed -i "s/^one .*/one 0/" .mutation-floor' check one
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
VERDICTS='KILLED*48,SKIPPED*1' \
  t 'check: a mutant switched off in the source counts' 'below its floor' : check one
VERDICTS='KILLED*9,NOT VIABLE*5,NOT COVERED*5' \
  t 'check: not viable and not covered do not count' ok : check one

sql='internal/sqltest/.mutation-floor'
t 'sql-list: complete file' ok : sql-list
t 'sql-list: package without a line' "no line in $sql for: sqlstore/new" 'mkdir sqlstore/new && echo "package new" >sqlstore/new/a.go' sql-list
t 'sql-list: line without a package' "$sql names packages that do not exist: one" "echo 'one 98' >>$sql" sql-list
t 'sql-list: repeated line' 'once per package' "echo 'sqlstore 1' >>$sql" sql-list
t 'sql-list: a configuration of gremlins in the tree' 'remove ./.gremlins.yaml' 'echo "silent: true" >.gremlins.yaml' sql-list
t 'sql-list: a comment that switches mutators off' 'remove the //nomutant comment' 'echo "//nomutant:all" >>sqlstore/a.go' sql-list
VERDICTS='KILLED*19,LIVED*1' \
  t 'sql-check: at the floor' ok : sql-check sqlstore
VERDICTS='KILLED*18,LIVED*1' \
  t 'sql-check: just below the floor' 'below its floor of 95 %' : sql-check sqlstore
VERDICTS='KILLED*1' \
  t 'sql-check: package without a floor' 'has no floor' : sql-check one
VERDICTS='KILLED*1' \
  t 'sql-check: the tests fail without a mutant' 'FAIL' 'printf "package sqltest\n\nimport \"testing\"\n\nfunc TestIt(t *testing.T) { t.Fatal() }\n" >internal/sqltest/a_test.go' sql-check sqlstore

exit "$failed"
