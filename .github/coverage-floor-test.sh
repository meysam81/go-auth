#!/usr/bin/env bash
# Tests what coverage-floor.awk must refuse, on a profile of two packages.
#
#   .github/coverage-floor-test.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failed=0

# t <name> <"ok" or the message it must fail with> <floors> [profile]
#
# In the default profile package one is 50 % covered and package two/sub 75 %.
t() {
  local name=$1 want=$2 floors=$3 out rc=0 verdict=FAIL
  local profile=${4-'mode: atomic\nexample.com/m/one/a.go:1.1,2.2 1 1\nexample.com/m/one/a.go:3.1,4.2 1 0\nexample.com/m/two/sub/b.go:1.1,2.2 3 7\nexample.com/m/two/sub/b.go:3.1,4.2 1 0\n'}
  printf '%b' "$floors" >"$tmp/floors"
  printf '%b' "$profile" >"$tmp/profile"
  out=$(awk -v module=example.com/m -f "$root/.github/coverage-floor.awk" "$tmp/floors" "$tmp/profile") || rc=$?
  if [ "$want" = ok ]; then
    [ "$rc" -ne 0 ] || verdict=ok
  elif [ "$rc" -ne 0 ] && grep -qF -- "$want" <<<"$out"; then
    verdict=ok
  fi
  echo "$verdict $name"
  if [ "$verdict" = FAIL ]; then
    echo "  exit $rc, want: $want"
    sed 's/^/  | /' <<<"$out"
    failed=1
  fi
}

line='a line is "<package> <percent from 0 to 100>", once per package'

t 'at the floor' ok '# comment\n\none 50\ntwo/sub 75\n'
t 'a decimal floor' ok 'one 49.5\ntwo/sub 75.0\n'
t 'a floor of zero, for a package without tests' ok 'one 0\ntwo/sub 75\n'
t 'below the floor' 'below floor 51%' 'one 51\ntwo/sub 75\n'
t 'below a decimal floor' 'below floor 50.5%' 'one 50.5\ntwo/sub 75\n'
t 'a package without a line' 'no floor recorded' 'one 50\n'
t 'a line without a package' 'absent from the profile' 'one 50\ntwo/sub 75\ngone 1\n'
t 'a second line lowers the floor' "$line: one 1" 'one 97\ntwo/sub 75\none 1\n'
t 'the same line twice' "$line: one 50" 'one 50\none 50\ntwo/sub 75\n'
t 'the floor is a word' "$line: one ninety" 'one ninety\ntwo/sub 75\n'
t 'the floor starts with a digit' "$line: one 9O" 'one 9O\ntwo/sub 75\n'
t 'the floor is missing' "$line: one" 'one\ntwo/sub 75\n'
t 'the floor is a comment' "$line: one # 97" 'one # 97\ntwo/sub 75\n'
t 'a comment behind the floor' "$line: one 50 # measured" 'one 50 # measured\ntwo/sub 75\n'
t 'the floor has a percent sign' "$line: one 50%" 'one 50%\ntwo/sub 75\n'
t 'the floor is negative' "$line: one -1" 'one -1\ntwo/sub 75\n'
t 'the floor has an exponent' "$line: one 5e1" 'one 5e1\ntwo/sub 75\n'
t 'the floor is above 100' "$line: one 101" 'one 101\ntwo/sub 75\n'
t 'no floor at all' 'no floor recorded' '# comment\n'
t 'an empty floor file' "$line" ''
t 'an empty profile' 'absent from the profile' 'one 50\n' 'mode: atomic\n'

# The committed files, against a profile that covers every package they name.
for floors in .coverage-floor internal/sqltest/.coverage-floor; do
  t "$floors is well formed" ok "$(cat "$root/$floors")" \
    "mode: atomic\n$(awk '!/^[[:space:]]*(#|$)/ { printf "example.com/m/%s/a.go:1.1,2.2 1 1\\n", $1 }' "$root/$floors")"
done

exit "$failed"
