#!/usr/bin/env bash
# Tests what ci.yml starts for each event of a pull request: a complete run, whose
# ci-gate decides, or, when the description alone changed, a run that starts no job but
# ci-gate, which repeats the verdict of the complete one (gate-mirror.sh). Such a run may
# not cancel the complete one. Its gate is never renamed, because GitHub looks for the
# required check in the newest run, nor skipped: GitHub counts that as a success.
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
CONCURRENCY=$(yq -r '.concurrency | @json' "$file") RUN_NAME=$(yq -r '.["run-name"] // ""' "$file") JOBS=$(yq -r '.jobs | @json' "$file") node - <<'NODE'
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
  const format = (s, ...args) => s.replace(/\{(\d)\}/g, (_, n) => args[n]);
  const js = expression.replace(/'[^']*'|[A-Za-z_][\w-]*(?:\.[\w-]+)*(\(\))?/g, (token, call) => {
    if (token.startsWith("'") || token === "null" || token === "true" || token === "false" || token === "format") return token;
    if (token === "always()") return "true";
    const [root, ...path] = token.split(".");
    if (call || !(root in names)) throw new Error(`unknown in an expression: ${token}`);
    return `(${JSON.stringify(path)}.reduce((at, key) => at?.[key] ?? "", ${root}))`;
  });
  return Function("github", "needs", "format", `return (${js.replace(/([=!])=/g, "$1==")});`)(github, needs, format);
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
const steps = (github) => jobs["ci-gate"].steps.filter((s) => value(condition(s.if ?? "true"), github)).map((s) => s.name).join(", ");
const decides = "Checkout code, Every job in this workflow is gated, Every needed job succeeded";
const repeats = "Checkout the script of the gate, Repeat the verdict of the complete run";
for (const [name, github] of Object.entries(events)) {
  const got = starts(github);
  const cancels = text(concurrency["cancel-in-progress"], github);
  const called = text(process.env.RUN_NAME, github).trim();
  if (name.startsWith("the description ")) {
    t(`${name}: one job runs, and it is named ci-gate`, got.length === 1 && got[0] === "ci-gate", got);
    t(`${name}: it repeats the verdict of the complete run`, steps(github) === repeats, steps(github));
    t(`${name}: it leaves the complete run alone`, group(name) !== group("a push to a pull request"), group(name));
    t(`${name}: the name of the run says so`, called === "#7 description: fix: a", called);
    continue;
  }
  const want = name === "a push to v2" ? [...every, "release-please"] : every;
  t(`${name}: every job runs, and ci-gate has its name`, want.every((id) => got.includes(id)) && got.length === want.length, got);
  t(`${name}: ci-gate decides`, steps(github) === decides, steps(github));
  const title = github.event_name === "pull_request" ? "#7: fix: a" : "";
  t(`${name}: the name of the run is "${title}"`, called === title, called);
  if (github.event_name === "pull_request") {
    t(`${name}: it takes the place of the run before it`, group(name) === group("a push to a pull request") && cancels === "true", `${group(name)} ${cancels}`);
  } else {
    t(`${name}: it is not cancelled`, cancels === "false", cancels);
  }
}
process.exit(failed);
NODE
