#!/usr/bin/env bash
# Tests what ci.yml starts for each event of a pull request: a complete run, whose
# ci-gate decides, or, when the description alone changed, a run that starts no job but
# one of another name. Such a run may neither cancel the complete one nor leave a check
# named ci-gate on the commit: GitHub counts a job that is skipped as a success.
#
# It evaluates the expressions of the file for the payload of each event, as GitHub
# documents them: && and || give back a value, a missing property is empty, and an object
# is true.
#
#   .github/ci-runs-test.sh [workflow file]
#
# Needs yq and node on PATH.
set -euo pipefail

file=${1-$(dirname "$0")/workflows/ci.yml}
CONCURRENCY=$(yq -r '.concurrency | @json' "$file") JOBS=$(yq -r '.jobs | @json' "$file") node - <<'NODE'
const concurrency = JSON.parse(process.env.CONCURRENCY);
const jobs = JSON.parse(process.env.JOBS);

let failed = 0;
const t = (name, ok, got) => {
  console.log(ok ? `ok ${name}` : `FAIL ${name}: ${got}`);
  if (!ok) failed = 1;
};

// value evaluates one expression. Only what these need is known; the rest throws.
function value(expression, github, needs = {}) {
  const names = { github, needs };
  const js = expression.replace(/'[^']*'|[A-Za-z_][\w-]*(?:\.[\w-]+)*(\(\))?/g, (token, call) => {
    if (token.startsWith("'") || token === "null" || token === "true" || token === "false") return token;
    if (token === "always()") return "true";
    const [root, ...path] = token.split(".");
    if (call || !(root in names)) throw new Error(`unknown in an expression: ${token}`);
    return `(${JSON.stringify(path)}.reduce((at, key) => at?.[key] ?? "", ${root}))`;
  });
  return Function("github", "needs", `return (${js.replace(/([=!])=/g, "$1==")});`)(github, needs);
}
const text = (s, github) =>
  String(s).replace(/\$\{\{(.*?)\}\}/gs, (_, e) => value(e.trim(), github));
const condition = (s) => String(s).trim().replace(/^\$\{\{(.*)\}\}$/s, "$1");

// starts returns the names of the checks that a run starts. A job waits for those it
// needs, and is skipped with them unless it says always().
function starts(github) {
  const run = {};
  const runs = (id) => {
    if (id in run) return run[id];
    const job = jobs[id];
    const needed = [job.needs ?? []].flat().map(runs).every(Boolean);
    const own = job.if === undefined || Boolean(value(condition(job.if), github));
    return (run[id] = own && (needed || /\balways\(\)/.test(job.if ?? "")));
  };
  return Object.keys(jobs).filter(runs).map((id) => text(jobs[id].name ?? id, github));
}

const pull = (action, changes) => ({
  workflow: "ci", event_name: "pull_request", ref: "refs/pull/7/merge",
  event: { action, pull_request: { number: 7, title: "fix: a" }, ...(changes && { changes }) },
});
const events = {
  "a pull request is opened": pull("opened"),
  "a pull request is reopened": pull("reopened"),
  "a push to a pull request": pull("synchronize"),
  "the title changes": pull("edited", { title: { from: "feat: a" } }),
  "the title was empty": pull("edited", { title: { from: "" } }),
  "the title and the description change": pull("edited", { title: { from: "feat: a" }, body: { from: "x" } }),
  "the base changes": pull("edited", { base: { ref: { from: "main" }, sha: { from: "0" } } }),
  "the base and the description change": pull("edited", { base: { ref: { from: "main" }, sha: { from: "0" } }, body: { from: "x" } }),
  "an edit that names no change": pull("edited", {}),
  "the description changes": pull("edited", { body: { from: "x" } }),
  "the description was empty": pull("edited", { body: { from: "" } }),
  "a push to v2": { workflow: "ci", event_name: "push", ref: "refs/heads/v2", event: {} },
  "a merge group": { workflow: "ci", event_name: "merge_group", ref: "refs/heads/gh-readonly-queue/v2/pr-7", event: { action: "checks_requested" } },
};
const every = Object.keys(jobs).filter((id) => id !== "release-please");
const group = (e) => text(concurrency.group, events[e]);
for (const [name, github] of Object.entries(events)) {
  const got = starts(github);
  const cancels = text(concurrency["cancel-in-progress"], github);
  if (name.startsWith("the description ")) {
    t(`${name}: one job runs, under a name that no ruleset requires`, got.length === 1 && !got.includes("ci-gate"), got);
    t(`${name}: it leaves the complete run alone`, group(name) !== group("a push to a pull request"), group(name));
    continue;
  }
  const want = name === "a push to v2" ? [...every, "release-please"] : every;
  t(`${name}: every job runs, and ci-gate has its name`, want.every((id) => got.includes(id)) && got.length === want.length, got);
  if (github.event_name === "pull_request") {
    t(`${name}: it takes the place of the run before it`, group(name) === group("a push to a pull request") && cancels === "true", `${group(name)} ${cancels}`);
  } else {
    t(`${name}: it is not cancelled`, cancels === "false", cancels);
  }
}

// A job that forgets the condition would run beside a description; a needed one that has
// another condition would be skipped in a complete run, which the table above shows.
const gate = jobs["ci-gate"];
t("no step of ci-gate runs for a description", gate.steps.every((s) => !value(condition(s.if ?? "true"), events["the description changes"])), "a step runs");
t("every step of ci-gate runs for a push", gate.steps.every((s) => value(condition(s.if ?? "true"), events["a push to a pull request"])), "a step does not");
process.exit(failed);
NODE
