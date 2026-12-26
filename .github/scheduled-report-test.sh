#!/usr/bin/env bash
# Runs the step of scheduled.yml that reports a failure, with a gh that knows the open
# issues a case names. The report may go to an issue only when the workflow opened it.
#
#   .github/scheduled-report-test.sh
#
# Needs yq and jq on PATH.
set -euo pipefail

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

yq -r '.jobs.report.steps[0].run' .github/workflows/scheduled.yml >"$tmp/step.sh"
[ "$(wc -l <"$tmp/step.sh")" -gt 5 ] || { echo "FAIL could not read the step"; exit 1; }

mkdir "$tmp/bin"
# It answers a list with every issue, whatever the filter: the step may not rest on
# what a filter leaves out.
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
if [ "$1 $2" = "issue list" ]; then
  echo "$ISSUES"
  exit 0
fi
case "$1 $2" in
"issue create") [ -e "$STATE/label" ] || { echo "could not add label: not found" >&2; exit 1; } ;;
"label create") : >"$STATE/label" ;;
esac
echo "$1 $2 $3" >>"$STATE/calls"
STUB
chmod +x "$tmp/bin/gh"

failed=0

# issue <number> <author> <is_bot> <title> [label]
issue() {
  jq -cn --argjson n "$1" --arg a "$2" --argjson b "$3" --arg t "$4" --arg l "${5-}" \
    '{number: $n, title: $t, author: {login: $a, is_bot: $b}, labels: (if $l == "" then [] else [{name: $l}] end)}'
}

# t <name> <"new" or the number of the issue it must comment on> [issue...]
t() {
  local name=$1 want=$2 got rc=0
  shift 2
  rm -rf "$tmp/state"
  mkdir "$tmp/state"
  want=$([ "$want" = new ] && printf 'label create scheduled-run\nissue create --title' || echo "issue comment $want")
  ISSUES=$(printf '%s\n' "$@" | jq -cs .) STATE="$tmp/state" PATH="$tmp/bin:$PATH" \
    BRANCH=v2 RUN=nightly RUN_URL=http://127.0.0.1/run \
    NEEDS='{"race":{"result":"success"},"govulncheck":{"result":"failure"}}' \
    bash -e "$tmp/step.sh" >"$tmp/out" 2>&1 || rc=$?
  got=$(cat "$tmp/state/calls" 2>/dev/null || true)
  if [ "$rc" -eq 0 ] && [ "$got" = "$want" ]; then
    echo "ok $name"
  else
    echo "FAIL $name: exit $rc, called: ${got//$'\n'/, }"
    sed 's/^/  | /' "$tmp/out"
    failed=1
  fi
}

title='nightly: failing on v2'
app=app/github-actions
own=$(issue 9 "$app" true "$title" scheduled-run)
t 'no open issue' new
t 'the issue the workflow opened' 9 "$own"
t 'an issue of a stranger with the title' new "$(issue 7 someone false "$title")"
t 'an issue of a stranger that got the label' new "$(issue 7 someone false "$title" scheduled-run)"
t 'an account that has the name of the app' new "$(issue 7 "$app" false "$title" scheduled-run)"
t 'an issue of another app' new "$(issue 7 app/other true "$title" scheduled-run)"
t 'an issue of another workflow, without the label' new "$(issue 7 "$app" true "$title")"
t 'the issue of the other run' new "$(issue 7 "$app" true 'mutation: failing on v2' scheduled-run)"
t 'the issue of the workflow behind that of a stranger' 9 "$(issue 7 someone false "$title")" "$own"

exit "$failed"
