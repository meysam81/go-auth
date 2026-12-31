#!/usr/bin/env bash
# The gate of a run that only an edited description started. It tested nothing, so it
# repeats the verdict of the newest complete run of the same pull request on the same
# commit: it waits for that run, and passes only when the ci-gate of that run passed.
# Whatever it cannot find or read is a failure.
#
# ci.yml names a complete run "#<number>: <title>" and a description-only run
# "#<number> description: <title>".
#
# It reads GITHUB_REPOSITORY, PR_NUMBER, HEAD_SHA, OWN_RUN_ID and the token of gh from
# the environment. Needs gh and jq on PATH.
set -euo pipefail

: "${GITHUB_REPOSITORY:?}" "${PR_NUMBER:?}" "${HEAD_SHA:?}" "${OWN_RUN_ID:?}"
tries=${GATE_MIRROR_TRIES:-10}    # rounds in a row that find no run or no readable answer
pause=${GATE_MIRROR_PAUSE:-30}    # seconds between two rounds
patience=${GATE_MIRROR_WAIT:-7200} # seconds in all; the timeout of the job is longer

# list <key> <path> prints the entries of every page as one array, and fails when there
# are not as many as GitHub says.
list() {
  timeout 60 gh api --paginate "repos/$GITHUB_REPOSITORY/actions/$2" | jq -ces --arg key "$1" '
    (map(.[$key]) | add) as $all
    | if length > 0 and last.total_count == ($all | length) then $all else error("not the whole list") end'
}

# newest prints the id and the status of the newest complete run, or nothing.
newest() {
  list workflow_runs "workflows/ci.yml/runs?event=pull_request&head_sha=$HEAD_SHA&per_page=100" |
    jq -r --arg prefix "#$PR_NUMBER: " --arg own "$OWN_RUN_ID" --arg head "$HEAD_SHA" '
      map(select((.id | tostring) != $own and .head_sha == $head and (.display_title | startswith($prefix))))
      | max_by([.created_at, .id]) // empty | "\(.id) \(.status)"'
}

# verdict <run id> prints the conclusion of the ci-gate of the latest attempt of a run.
verdict() {
  list jobs "runs/$1/jobs?filter=latest&per_page=100" |
    jq -r 'map(select(.name == "ci-gate")) | if length == 1 then .[0].conclusion else "no job of that name" end'
}

fail() {
  echo "::error::ci-gate: $1"
  exit 1
}

missed=0
while true; do
  problem=""
  if ! run=$(newest); then
    problem="the list of runs could not be read; run this job again"
  elif [ -z "$run" ]; then
    problem="no complete run of pull request $PR_NUMBER on $HEAD_SHA; push again, or close and reopen the pull request"
  elif [ "${run#* }" = completed ]; then
    id=${run%% *}
    if got=$(verdict "$id"); then
      said="the complete run https://github.com/$GITHUB_REPOSITORY/actions/runs/$id ended with ci-gate: $got"
      [ "$got" = success ] || fail "$said"
      echo "$said"
      exit 0
    fi
    problem="the jobs of run $id could not be read; run this job again"
  fi

  if [ -n "$problem" ]; then
    missed=$((missed + 1))
    [ "$missed" -lt "$tries" ] || fail "$problem"
  else
    missed=0
  fi
  [ "$SECONDS" -lt "$patience" ] || fail "the complete run has not finished after $patience seconds; run this job again when it has"
  sleep "$pause"
done
