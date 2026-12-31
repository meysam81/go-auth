#!/usr/bin/env bash
# Tests gate-mirror.sh with a gh that serves the runs and the jobs a case names.
#
#   .github/gate-mirror-test.sh
#
# Needs jq and yq on PATH.
set -euo pipefail

cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/bin"
# The n-th question about the runs gets the file runs.n, or the last one there is. A line
# of a file is a page, and only --paginate gets more than the first.
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
*"/actions/workflows/ci.yml/runs?"*"head_sha=abc&"*)
  n=$(($(cat "$STATE/asked" 2>/dev/null || echo 0) + 1))
  echo "$n" >"$STATE/asked"
  while [ ! -e "$STATE/runs.$n" ]; do n=$((n - 1)); [ "$n" -gt 0 ] || exit 1; done
  file=$STATE/runs.$n ;;
*"/jobs?"*"filter=latest"*)
  all=$*
  id=${all#*/actions/runs/}
  file=$STATE/jobs.${id%%/*} ;;
*) echo "unexpected: gh $*" >&2; exit 1 ;;
esac
case " $* " in *" --paginate "*) cat "$file" ;; *) head -n 1 "$file" ;; esac
STUB
chmod +x "$tmp/bin/gh"

# run <id> <display title> [status] [minute it was created at]
run() {
  jq -cn --argjson id "$1" --arg t "$2" --arg s "${3-completed}" --arg m "${4-10}" \
    '{id: $id, display_title: $t, status: $s, head_sha: "abc", created_at: "2026-01-01T00:\($m):00Z"}'
}
# runs <n> <run>...: the n-th answer about the runs, on one page
runs() {
  local n=$1
  shift
  printf '%s\n' "$@" | jq -cs '{total_count: length, workflow_runs: .}' >"$STATE/runs.$n"
}
# jobs <run id> <conclusion of ci-gate>
jobs() {
  jq -cn --arg c "$2" '{total_count: 2, jobs: [{name: "test", conclusion: "success"}, {name: "ci-gate", conclusion: $c}]}' >"$STATE/jobs.$1"
}

failed=0
# new starts a case; check <exit code> <text of the output> <case> runs the script on it.
new() { STATE=$(mktemp -d "$tmp/case.XXXX"); export STATE; }
check() {
  local out code=0
  out=$(PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r PR_NUMBER=7 HEAD_SHA=abc OWN_RUN_ID=99 \
    GATE_MIRROR_TRIES=3 GATE_MIRROR_PAUSE=0.05 GATE_MIRROR_WAIT="${WAIT-60}" ./gate-mirror.sh 2>&1) || code=$?
  if [ "$code" = "$1" ] && [[ $out == *"$2"* ]]; then
    echo "ok $3"
  else
    echo "FAIL $3: exit $code: $out"
    failed=1
  fi
}

new; runs 1 "$(run 1 '#7: fix: a')"; jobs 1 success
check 0 "runs/1 " "the complete run is green"
new; runs 1 "$(run 1 '#7: fix: a')"; jobs 1 failure
check 1 "failure" "the complete run is red"
new; runs 1 "$(run 1 '#7: fix: a')"; jobs 1 cancelled
check 1 "cancelled" "the complete run was cancelled"
new; runs 1 "$(run 1 '#7: a' queued)"; for n in 2 3 4 5; do runs $n "$(run 1 '#7: a' in_progress)"; done
runs 6 "$(run 1 '#7: a')"; jobs 1 success
check 0 "runs/1 " "it is still running, for more rounds than there are tries, then green"
new; runs 1 "$(run 1 '#7: a' in_progress)"; jobs 1 success
WAIT=1 check 1 "has not finished" "it is still running at the deadline"

new; runs 1
check 1 "no complete run" "there is no complete run"
new; runs 1; runs 2 "$(run 1 '#7: a')"; jobs 1 success
check 0 "runs/1 " "the complete run is listed late"
new; runs 1 "$(run 1 '#7 description: a')"; jobs 1 success
check 1 "no complete run" "only another description-only run is there"
new; runs 1 "$(run 1 '#77: a')" "$(run 2 '#8: #7: a')" "$(run 3 '#7')"; for n in 1 2 3; do jobs $n success; done
check 1 "no complete run" "the complete run belongs to another pull request"
new; runs 1 "$(run 99 '#7: a')"; jobs 99 success
check 1 "no complete run" "its own run is not the complete run"

new; runs 1 "$(run 1 '#7: a' completed 10)" "$(run 2 '#7: a' completed 11)"; jobs 1 success; jobs 2 failure
check 1 "runs/2 " "the older run is green, the newer red"
new; runs 1 "$(run 1 '#7: a' completed 10)" "$(run 2 '#7: a' completed 11)"; jobs 1 failure; jobs 2 success
check 0 "runs/2 " "the older run is red, the newer green"
new; runs 1 "$(run 1 '#7: a' in_progress 10)"; jobs 1 success; jobs 2 failure
runs 2 "$(run 2 '#7: a' in_progress 11)" "$(run 1 '#7: a' completed 10)"; runs 3 "$(run 2 '#7: a' completed 11)" "$(run 1 '#7: a')"
check 1 "runs/2 " "a newer run appears while it waits"

new; runs 1 "$(run 1 '#7: a')"
echo '{"total_count": 1, "jobs": [{"name": "test", "conclusion": "success"}]}' >"$STATE/jobs.1"
check 1 "no job" "the complete run has no ci-gate"
new; runs 1 "$(run 1 '#7: a')"
printf '%s\n' '{"total_count": 2, "jobs": [{"name": "test", "conclusion": "failure"}]}' \
  '{"total_count": 2, "jobs": [{"name": "ci-gate", "conclusion": "success"}]}' >"$STATE/jobs.1"
check 0 "runs/1 " "ci-gate is on the second page of the jobs"
new; runs 1 "$(run 1 '#7: a')"
echo '{"total_count": 2, "jobs": [{"name": "ci-gate", "conclusion": "success"}]}' >"$STATE/jobs.1"
check 1 "could not be read" "a page of the jobs is missing"
new
# shellcheck disable=SC2016 # nothing in the title may expand
runs 1 "$(run 1 '#7: "; $(touch pwned) \(1) %s `id`')"; jobs 1 success
check 0 "runs/1 " "a title with code in it is only text"

new
check 1 "could not be read" "gh fails"
new; : >"$STATE/runs.1"
check 1 "could not be read" "the answer about the runs is empty"
new; echo '{"message": "Not Found"}' >"$STATE/runs.1"
check 1 "could not be read" "the answer is not a list"
new; runs 1 "$(run 1 '#7: a')"; : >"$STATE/jobs.1"
check 1 "could not be read" "the answer about the jobs is empty"
new; : >"$STATE/runs.1"; runs 2 "$(run 1 '#7: a')"; jobs 1 success
check 0 "runs/1 " "one bad answer is asked again"

# The script must give up before the job is stopped, or nobody reads why it failed.
minutes=$(yq -r '.jobs["ci-gate"]["timeout-minutes"]' workflows/ci.yml)
wait=$(sed -n 's/.*GATE_MIRROR_WAIT:-\([0-9]*\)}.*/\1/p' gate-mirror.sh)
if [ "$((minutes * 60))" -ge "$((wait + 300))" ]; then
  echo "ok the script gives up five minutes or more before the job does"
else
  echo "FAIL the job stops after $minutes minutes, the script after $wait seconds"
  failed=1
fi
exit "$failed"
