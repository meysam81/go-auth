# CI and branch protection

`.github/workflows/ci.yml` is the gate. It runs on a pull request targeting
`main` or `v2`, a push to `main` or `v2`, and a merge group. `v2` carries the v2
module until `v2.0.0` (see "Branches and releases" below).

`ci-gate` is the only check the ruleset requires. It passes only when every job
it needs succeeded: a skipped or cancelled job fails it. It also fails when a
job in `ci.yml` is missing from its `needs`, so adding a job means adding it
there, and a job cannot land ungated. `release-please` runs only on a push to
`main` or `v2` and releases from that branch.

One change of a pull request makes one complete run. A push, a new title and a new
base each start one, and it takes the place of the run before it. A new description
starts a run too, because GitHub offers no filter for it, but no job reads the
description. That run is in a concurrency group of its own and starts no job but
`ci-gate`, which repeats the verdict of the complete run: `.github/gate-mirror.sh` waits
for the newest complete run of the same pull request on the same commit and passes only
when the `ci-gate` of that run passed. When it finds no such run, cannot read the answer,
or has waited for two hours, it fails. It finds the run by its name, which `run-name` in
`ci.yml` sets: `#7: <title>` for a complete run, `#7 description: <title>` for the other.

Both halves answer something measured on this repository:

- The gate has the name `ci-gate` in every run, because GitHub looks for the required
  check in the newest run of the workflow. While the last job of a description-only run
  had another name, the commit listed a green `ci-gate` from the complete run and the
  merge was refused all the same ("base branch policy prohibits the merge"). Nor is the
  job ever skipped: GitHub counts a skipped job as a success.
- The run is not a complete one, because it would cancel the run before it.
  release-please pushes the release branch and writes the description a second later; the
  jobs of the cancelled run whose matrix was not computed yet (`fuzz` and the mutation
  jobs) then stayed on the pull request as red checks, although the second run was green.

For a maintainer:

- Editing a description neither restarts nor blocks anything, and cannot turn a red pull
  request green. A release pull request needs no closing and reopening.
- While the complete run is going, the description-only run waits for it and holds one
  runner.
- It repeats the verdict it saw. After re-running a failed complete run, re-run the
  `ci-gate` of the description-only run as well, or edit the description, or push.

When release-please changes the title as well, which it does for a new version number, the
second run is a complete one and takes the place of the first. The red checks of the
second fact can then appear on that commit; they go with the next push to the release
branch. `.github/ci-runs-test.sh` evaluates the conditions of `ci.yml` for the payload of
each event, and `.github/gate-mirror-test.sh` runs the script against the answers it may
get.

## What the gate guards beyond the tests

- **The exported API.** `api-diff` writes the difference between the base and
  the pull request into the run summary; `examples/` is a demonstration, not
  API, and is left out. The base is the first parent of the merge commit the
  job tests, so a base that moved after the last push is compared as it is
  now. An incompatible change is declared with `!` in the title
  (`feat(webauthn)!: ...`). While the base's `.release-please-manifest.json`
  holds a pre-release version, an undeclared one is a warning. From the first
  stable release on, an incompatible change fails unless it is declared **and**
  the module moves to its next major path (`/v3`): a declared break on the same
  path would have release-please tag `v3.0.0` on a `/v2` module, which Go
  refuses.
- **What a consumer compiles.** `.dependency-footprint` lists, per importable
  package, every package outside the standard library and this module that it
  compiles in on linux/amd64, darwin/arm64 or windows/amd64, with cgo or without
  (cgo is on wherever there is a C compiler). A line reads
  `<compiled package> <- <importable package>`, in that order because a secret
  scanner takes a package name such as `token` followed by a path for a
  credential; the script fails on a line of that shape. depguard only sees
  this module's own imports, so a dependency upgrade that starts pulling in a
  new package is invisible to it; here it is an added line in the diff.
  Regenerate with `.github/dependency-footprint.sh -w`.
- **The boundaries between the packages.** Every package has a depguard rule of
  its own that names each package of this module it may import (`docs/design.md`
  section 2). golangci-lint drops an issue where a `nolint` comment says so, so
  `checks` runs depguard once more with `.github/boundaries.sh`, on a copy of the
  tree in which no comment has that effect and with the root's configuration alone.
  It does so in every module of the repository, those below `examples/` too, for
  the files compiled on linux, with cgo and without, on darwin and on windows; the
  lint run sees those of linux/amd64 alone. Not seen are files for another processor or system, for darwin or windows
  with cgo, or behind a build tag such as `interop`. `.github/boundaries-test.sh`
  puts a forbidden import behind each such comment, in a file for each system, in
  each module and beside a configuration of the module's own, and expects a refusal.
- **The orders of an application.** `example` runs `examples/complete`, which wires the
  packages as their doc comments ask, and tests each order through its routes: what is
  counted before it is compared, what a change locks and revokes, which proof a step
  takes. A test there fails when its step is removed, so a change of a package that
  makes a documented order wrong shows here.
- **The Go floor.** `test` runs on the Go version go.mod declares as well as on
  the newest release, so code that needs a newer standard library fails before
  a consumer on the declared version finds out. For Go module updates, Renovate
  proposes only versions that build on that version (`constraintsFiltering` in
  `renovate.json` on `main`, the only one Renovate reads), security fixes
  excepted (`vulnerabilityAlerts`); tool pins in the workflows are not
  filtered. For the `go` directive itself, and a `toolchain` line
  should one appear, it proposes patch releases alone, which carry the security
  fixes: the minor version is raised by hand. A security alert is the exception: one
  whose fix needs a newer minor version may still propose it for a `toolchain` line.
- **32-bit platforms.** `build` runs `go vet ./...` for 386 and arm, with
  the `interop` tag and without it, which compiles every package of the library's
  module and its tests there. It does the same for `internal/sqltest` and
  `redisstore`, which have no such tag. Nothing runs on them.
- **How much the tests reach.** `test` compares the statement coverage of each
  package with its line in `.coverage-floor`; a line that is not one package and
  one number, once per package, fails, and so does a package without a line. The
  floors are two to three points below what was measured. That absorbs drift
  between runs, and a small real loss with it, such as the only test of one
  refusal: that each test is still there is for the review to see.
- **The floors themselves.** Every gate reads its floors from the change it
  tests, so a change that lowers one passes. Whether it may is left to the review:
  `checks` compares the floor files of the root, of `internal/sqltest` and of
  `redisstore` with the base branch and prints a warning
  for each floor that is lower or gone. The warning does not fail the job.
- **The parsers.** `packages` lists every package with a fuzz target, and
  `fuzz` runs one job for each: 30 seconds per target, with
  `-fuzzminimizetime=1x`, because by default Go may spend a minute shrinking a
  single input. Finding no target at all fails.
- **How hard the tests bite.** `mutation` runs one job for each package with a
  floor in `.mutation-floor`: gremlins changes one condition or operator at a
  time, and the share of those mutants the package's tests kill may not fall
  below the floor. Every package runs on every pull request, because its result
  also depends on the packages it imports. A mutant that ends without a verdict
  (it timed out, its run broke, or it was skipped) counts against the floor; one
  no test reaches is listed, is not part of the share, and is left to
  `.coverage-floor`. A configuration file of gremlins (`.gremlins*`) and a
  `//nomutant:` comment in a Go file can switch mutators off, so the job fails
  when the tree holds either. A new package needs a line: a percentage, or `none`
  for test helpers and examples. Locally, with the gremlins version `ci.yml` pins
  on `PATH`:
  `.github/mutation-floor.sh check webauthn`. The mutants run with `-short`,
  which leaves out the tests that compare durations: they take minutes, and what
  else runs decides them when several mutants run at once. The floor shows that a
  check is tested, not that it is the right check. A job has 20 minutes, and that of
  `oidcrp`, the slowest package, has 35: 1.6 times the longest of its runs on a busy
  machine, to be set again from the first runs on GitHub.
- **The mutants of `sqlstore`.** Its own tests have no database, so `mutation`
  reaches none of the mutants of what a statement answers. `sql-mutation` runs one
  job for each package of `sqlstore` with the tests of `internal/sqltest` added, on
  SQLite, against the floors in `internal/sqltest/.mutation-floor`. It leaves out
  PostgreSQL, where a mutant that keeps a transaction open can block the tests for
  good; that file names the mutants which only PostgreSQL reaches, and the
  `sql-store` job runs the same tests there. Locally:
  `.github/mutation-floor.sh sql-check sqlstore`.
- **The mutants of `redisstore`.** `redis-mutation` runs its tests on a single Redis
  node, against the floor in `redisstore/.mutation-floor`. The tests change settings of
  the server, so the mutants run one after the other. They run once without a mutant
  before, and fail when there is no server; and once after, because a mutant that dies
  in the middle of a test can leave the server changed, and then what looks like a
  killed mutant proves nothing. Left out are the tests that run broken scripts. Locally,
  with a server that nothing else uses:
  `GOAUTH_TEST_REDIS_ADDR=127.0.0.1:6379 .github/mutation-floor.sh redis-check .`.
- **The gates.** `packages` first feeds the scripts behind the gates what they
  must refuse or report: `.github/mutation-floor-test.sh`,
  `.github/coverage-floor-test.sh`, `.github/floor-changes-test.sh`,
  `.github/dependency-footprint-test.sh`, `.github/scheduled-report-test.sh`,
  `.github/ci-runs-test.sh`, `.github/gate-mirror-test.sh` and
  `.github/redisstore-release-test.sh`, which also runs the steps of `redis-release`
  against a library made for it.
- **The real server.** `hydra-interop` runs `internal/interop`, the tests of
  `hydra`, `oauthrs` and `oidcrp` against a real Ory Hydra, pinned by digest: the
  bodies and statuses the packages compare, whole authorization-code flows, and
  lists with records too large for a page, for which the server runs with dynamic
  client registration on. A login or consent challenge of that server outlives
  the job, so that no result depends on how fast the runner is; the tests of
  expiry have a second server, where one lasts 15 seconds, and start a flow again
  that expired before they could begin. The issuer of a third is an https address
  that the tests of `oidcrp` listen at with a certificate of their own, and forward
  from, because that package speaks to nothing but https. To run them locally,
  start the image three times with the environments the job names, set the
  variables of its last step (`GOAUTH_TEST_HYDRA_ADMIN_URL`,
  `GOAUTH_TEST_HYDRA_PUBLIC_URL`, `GOAUTH_TEST_HYDRA_EXPIRING_ADMIN_URL`,
  `GOAUTH_TEST_HYDRA_EXPIRING_PUBLIC_URL`, `GOAUTH_TEST_HYDRA_OIDC_ISSUER`,
  `GOAUTH_TEST_HYDRA_OIDC_ADMIN_URL`, `GOAUTH_TEST_HYDRA_OIDC_PUBLIC_URL`) and run
  `go test -tags interop ./internal/interop`; without a server they fail, never
  skip.
- **Equal time.** A step of `test` runs the two tests of `hash` that compare how
  long a password check takes for every kind of account,
  `TestAccountKindIsNotVisibleInTime` and `TestEqualiseTakesTheTimeOfACompare`,
  without the race detector, which distorts time and under which they skip. They
  compare medians with each other, never with a number of seconds, and measure a
  case outside the band again. The step fails when either did not run.
- **The release.** `release-please` tags and releases with the workflow's own token,
  and opens or updates the release pull requests, one for the library and one for
  `redisstore`, with the token of a GitHub App (the
  variable `RELEASE_APP_CLIENT_ID` and the secret `RELEASE_APP_PRIVATE_KEY`), because a
  pull request opened with the workflow's token starts no checks. Without the App it
  falls back to that token, and the pull request waits for a `ci-gate` that never
  reports. Squash merges take the pull request's title and leave the
  body out (the settings below), so the commit release-please reads is exactly
  the title `pr-title` checked. The release pull request cannot merge without
  `ci-gate` either, short of the bypass described below, so the change behind a
  release tag was checked. The push that creates the tag starts its own checks at
  the same time, and the tag does not wait for them: look at them before you use a
  new one.

## The separate modules

The Redis stores, the complete example and two test suites live in Go modules of
their own, so their drivers never enter the library's dependency graph, its
`go.sum`, or `.dependency-footprint`. All test the code of this tree:
`internal/sqltest`, `redisstore` and `examples/complete` replace
`github.com/meysam81/go-auth/v2` with it, and the browser test builds both examples
from it. The root `go test ./...` does not reach them; their jobs run `go vet`,
`go mod tidy -diff` and the tests. `internal/sqltest`, `redisstore` and
`examples/complete` are linted with the root's configuration, named in the step, so
that one beside the module does not replace it. A change to the root `go.mod` can
change `internal/sqltest/go.mod`, `redisstore/go.mod` and `examples/complete/go.mod`
too: run `go mod tidy` there (Renovate does it with `gomodTidyAll`).

- `examples/passkeys/e2e` (chromedp) builds and starts the examples and drives them
  in headless Chrome with a CDP virtual authenticator. The passkeys example, for a
  device-bound key and a synced passkey: registration, the autofill sign-in the
  page arms afterwards, and the sign-in button. The complete example, for one
  person from the sign-up to signing out everywhere, with the links of the messages
  it prints. Only a browser shows that what `PublicKeyCredential.toJSON` sends is
  what the library accepts, and only a browser runs the pages. It refuses to
  run when something already listens on `localhost:8080`, the address the
  examples are bound to. Locally: `cd examples/passkeys/e2e && go test ./...`
  (set `CHROME_PATH` if Chrome is not on `PATH`; without a browser it skips,
  unless `CI` is true).
- `internal/sqltest` (modernc.org/sqlite and pgx) runs `sqlstore` on SQLite and
  PostgreSQL: the `authtest` suites of its stores, forced interleavings, a
  failure at every event of every method, and broken statements that must fail.
  The `sql-store` job runs it on the oldest and the newest PostgreSQL that
  `sqlstore` supports, holds the packages to the floors in
  `internal/sqltest/.coverage-floor`, and lints and scans the module, which the
  jobs of the root do not see (`checks` holds it to its package boundary). The steps that do not depend on the server run on
  the entry marked `newest` only; a new major version takes the mark with it.
  Locally, start a server and name it (without the variable the PostgreSQL half
  skips, unless `CI` is true):

  ```sh
  docker run -d -p 127.0.0.1:5432:5432 -e POSTGRES_HOST_AUTH_METHOD=trust postgres:19-alpine
  cd internal/sqltest
  export GOAUTH_TEST_POSTGRES_DSN='postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable'
  go test -race -parallel 4 -timeout 40m ./...
  ```

  Each test works in a schema of its own and drops it. The tests count their
  connections and never open more than 44 at a time, so two runs fit on a server
  with the default limit of 100. Each broken variant that runs at a time is a
  process with 8 connections of its own, so a `-parallel` above 5 is lowered to 5.
  A database that syncs no disk is kept in `/dev/shm` when there is one, so that a
  disk that stands still fails no test; the tests of the documented SQLite
  settings use `TMPDIR`.

- `redisstore` (go-redis) is a package that applications import. Its tests need a
  server: `GOAUTH_TEST_REDIS_ADDR` names a single node or a one-node cluster, and
  the job `redis-store` runs both, because only a cluster refuses a script whose
  keys lie in different slots. Without the variable they skip, unless `CI` is true.
  They change the server while they run (memory limit, eviction policy, role, slots,
  script cache), so give them one of their own, and one run at a time:

  ```sh
  .github/redis-server.sh single redis:7-alpine 6379
  .github/redis-server.sh cluster redis:8-alpine 6380
  cd redisstore
  GOAUTH_TEST_REDIS_ADDR=127.0.0.1:6379 go test -race ./...
  GOAUTH_TEST_REDIS_ADDR=127.0.0.1:6380 go test -race ./...
  ```

  `GOAUTH_TEST_REDIS_BOUND=1` adds a session of 1,000,000 refreshes, which takes
  several hundred megabytes on the server; the job runs it as a step of its own that
  fails when the test did not run. The module has its own `.coverage-floor`,
  `.mutation-floor` and `.dependency-footprint`
  (`.github/dependency-footprint.sh -w redisstore`), and `checks` holds it to its package
  boundary.

  Its `go.mod` requires a version of the library and replaces it with this
  tree; a consumer's build ignores the `replace`. When a pull request changes that
  `go.mod` or the module's changelog, `redis-release` drops the `replace` in a copy
  and builds and tests it, so a change that needs something newer than the required
  version fails there, also when `go mod tidy` would find it in a newer release by
  itself. The same job refuses a release of `redisstore` whose `go.mod`
  requires a pseudo-version, or a version of the library without a tag
  (`.github/redisstore-release.sh`); "Releasing `redisstore`" below has the order.
  `api-diff` compares the module's API with the base like the
  library's; while it is on `v0`, an undeclared incompatible change is a warning.

- `examples/complete` (modernc.org/sqlite) is a runnable application and carries the
  tests of the rules that no package can test for itself. The job `example` runs them
  on SQLite and lints and scans the module, which the jobs of the root do not see.
  They need no server and no browser, and none skips. All of its SQL is written for
  PostgreSQL too. The module has no driver for it, so a run there adds one from
  outside the tree, here pgx, in copies of `go.mod` and `go.sum`:

  ```sh
  cd examples/complete
  mkdir -p /tmp/pg && cp go.mod go.sum /tmp/pg
  (cd /tmp/pg && go mod edit -require=github.com/jackc/pgx/v5@v5.12.0)
  export COMPLETE_TEST_DRIVER=pgx
  export COMPLETE_TEST_DSN='postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable'
  go test -race -parallel 6 -timeout 30m -mod=mod -modfile=/tmp/pg/go.mod -overlay=/tmp/pg/overlay.json .
  ```

  `overlay.json` puts a file with the blank import of the driver beside `main.go`:
  `{"Replace": {"<full path>/examples/complete/driver.go": "/tmp/pg/driver.go"}}`.
  Each test works in a schema of its own and drops it.

  With the build tag `conformance` the module also has the tests that the nightly job
  `oidc-conformance` runs: the relying-party plans of the OpenID Foundation, Basic RP and
  Config RP, 20 modules together. The suite plays the provider and the test the browser,
  against the routes of the application. For each module the test says what the application
  must do and where the suite must end. Measured with release 5.3.6 of the suite: 10 modules
  end as passed, and 2 as skipped, the suite's word for a client that refuses an unsigned ID
  token, as it may. The other 8 end only when the client asks for UserInfo, which this
  application never does; there it signs in, and the suite waits without a complaint in its
  log. So the run shows how the ID token, the discovery and the keys are judged. It is no
  certification. To run it locally, start both images as the job does, in one docker
  network in which the database is called `mongodb`, with the environment that the job
  names (the four `OIDC_` variables take any value). Then:

  ```sh
  cd examples/complete
  export COMPLETE_TEST_SUITE_URL=https://127.0.0.1:8443 COMPLETE_TEST_SUITE_BEHIND=http://127.0.0.1:8080
  go test -tags conformance -count=1 -v -run '^TestConformance_' .
  ```

## The nightly run

`.github/workflows/scheduled.yml` covers what changes without a commit: every
night it runs govulncheck against a current toolchain, the race detector three
times over shuffled tests on the Go version `go.mod` declares and on the newest
release, and every fuzz target for up to ten minutes (40 minutes shared across
all targets) from a corpus carried
between nights, and zizmor's online audits (an action pinned to a commit outside
its repository, an action version with an advisory), which the gate leaves out
so it cannot go red on a network failure. It also repeats the gate's
`hydra-interop` job, and `oidc-conformance` runs the complete example against the
conformance suite of the OpenID Foundation ("The separate modules" says what that
shows). Every Monday the same file runs
mutation testing (gremlins) on every package of the library's module with a floor and
writes the test efficacy and every surviving mutant into one run summary; the floors
are enforced by the gate, not here, and it has no database, so for `sqlstore` it
reports what `mutation` does.
A failure, a timeout included, opens one issue per run and branch,
`nightly: failing on <branch>` or `mutation: failing on <branch>`, with the label
`scheduled-run`, and later failures comment on it; close it once the cause is
fixed. An issue with that title that the workflow did not open, or that has lost
the label, is left alone, and the failure opens a new one.

GitHub fires `schedule` only on the default branch, and `workflow_dispatch`
runs a workflow only if a file at the same path exists there. Until `v2.0.0`
the default branch is `main`, which carries v1, so `main` holds its own
`.github/workflows/scheduled.yml` with the same two schedules, whose only job
is `gh workflow run scheduled.yml --ref v2` (with `-f run=mutation` on
Mondays); the dispatched run executes the `v2` copy. When `main` moves to v2,
the `v2` copy replaces it and its own schedule takes over.

## Branch protection

One ruleset, `main` (id `9982355`), covers the default branch and every `v*`
branch (`~DEFAULT_BRANCH` and `refs/heads/v*`), so today `main`, `v1` and `v2`,
and makes `ci-gate` required on all of them. Every branch it covers therefore
carries the job in its own `ci.yml`: a branch without it gets pull requests
that wait for a check that never reports. `main` and `v2` have it; `v1` is
still the v1.1.3 snapshot and gets it when the swap fast-forwards it to `main`
(below), so until then a pull request into `v1` cannot merge.

GitHub offers merge queues only to public repositories owned by an
organization ("Pull request merge queues are available in any public
repository owned by an organization", GitHub Docs, _Managing a merge queue_),
and this repository is owned by a user, so there is no queue. `ci.yml` keeps
its `merge_group` trigger so a queue works the day the repository can have
one; until then the trigger never fires.

Without a queue, a pull request is tested against the base it branched from,
not the base it lands on: two changes that each pass alone can still break
together. The ruleset leaves `strict_required_status_checks_policy` off, so
that gap is open. Turning it on closes it the manual way: a pull request whose
branch is behind its base must be updated ("Update branch") and pass `ci-gate`
again before it can merge. With one maintainer that update is rare, and it is
the queue's guarantee without the queue.

The required check is pinned to the GitHub Actions app (`integration_id` 15368),
so only a job in this repository's workflows can satisfy it: a status named
`ci-gate` posted by another app or token does not count.

There is one maintainer, so a required approval can never be given: every
merge would need the bypass, and the bypass skips the required check as well.
The ruleset therefore requires no approval, and the bypass stays for
emergencies only.

```sh
# 1. Confirm ci-gate is live on each branch the ruleset covers; v1 prints 0
#    until the swap.
for ref in main v1 v2; do
  printf '%s: ' "$ref"
  gh api "repos/meysam81/go-auth/contents/.github/workflows/ci.yml?ref=$ref" \
    --jq '.content' | base64 -d | grep -cE '^  ci-gate:'
done

# 2. Require ci-gate on the default branch and every v* branch. The PUT sends
#    the ruleset back whole, changed only in its include list and its required
#    checks.
gh api repos/meysam81/go-auth/rulesets/9982355 \
  | jq '{name, target, enforcement, bypass_actors,
         conditions: {ref_name: {include: ["~DEFAULT_BRANCH", "refs/heads/v*"], exclude: []}},
         rules: [.rules[] | if .type == "required_status_checks"
                   then .parameters.required_status_checks = [{context: "ci-gate", integration_id: 15368}]
                   else . end]}' \
  | gh api --method PUT repos/meysam81/go-auth/rulesets/9982355 --input -

# 3. A workflow must not be able to approve a pull request.
gh api --method PUT repos/meysam81/go-auth/actions/permissions/workflow \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false

# 4. A squash commit is the pull request's title and nothing else: release-please
#    also reads the body (extra entries, BREAKING CHANGE footers), which no check
#    sees. A breaking change is declared with `!` in the title instead.
gh api --method PATCH repos/meysam81/go-auth \
  -f squash_merge_commit_title=PR_TITLE -f squash_merge_commit_message=BLANK
```

`required_signatures` holds for squash merges made in the web UI: GitHub signs
the commit it creates.

The gate checks the pull request's own `ci.yml`: a pull request that deletes a
job from the file and from `ci-gate`'s `needs` passes it. A change to the
workflows is a change to the gate, and is reviewed as one.

## After the first merge

Merge each `v2` pull request that changes `scheduled.yml` before the `main`
one that dispatches it: until `v2` has the file, every nightly dispatch fails,
and until it has the `run` input, the Monday mutation dispatch is rejected.
GitHub dispatches a workflow to another branch only once it has run at least
once, so start it by hand once and confirm the run lands on `v2`:

```sh
gh workflow run scheduled.yml --ref main
gh run list --workflow scheduled.yml --branch v2 --limit 1
```

## Branches and releases

v2 is built on the `v2` branch, and its alpha and beta tags are cut there.
`main` keeps v1, and v1 fixes keep landing there, until `v2.0.0`; v1 then
continues on the `v1` branch for twelve months of security fixes.

release-please releases two packages from this repository, each with a pull request, a
changelog and tags of its own: the library (`v2...`, `CHANGELOG.md`) and `redisstore`
(`redisstore/v...`, `redisstore/CHANGELOG.md`). A commit that touches only `redisstore/`
is in the changelog of `redisstore` alone, one that touches both is in both. What
`release-please-config.json` says for the two:

- `separate-pull-requests`: without it the tool puts both releases into one pull request,
  and neither can wait for the other.
- `initial-version` and `bump-minor-pre-major` of `redisstore`: without the first its first
  release is `1.0.0`; without the second an incompatible change makes it `1.0.0`. The
  module proxy forgets neither. On `v0` an incompatible change raises the minor version;
  `1.0.0` comes from setting `release-as` for that package, when it is decided.
  Set a version there, inside its package, and never with a `Release-As` footer: a commit
  that touches both packages would give both that version.
- `prerelease` of `redisstore`: GitHub marks its `v0` releases as prereleases, so the
  library's stable release keeps the "Latest" label. The version stays `0.1.0`, without a
  suffix. From `1.0.0` on the key marks nothing.

**Releasing `redisstore`.** A tag of it is for good, and its consumers build with the
library version its `go.mod` requires. So, in this order:

1. Merge the library's release pull request, and wait for its tag.
2. In a pull request of its own, `build(redisstore): require v2.0.0-alpha.N of the library`,
   raise that version: `cd redisstore && go mod edit -require=github.com/meysam81/go-auth/v2@v2.0.0-alpha.N && go mod tidy`.
   The `replace` stays. `redis-release` builds and tests the module without it and must
   pass; if it fails, `redisstore` needs something the library has not released.
3. Merge the release pull request of `redisstore`. Step 2 is in its changelog, so
   release-please has rewritten it on top of step 2.

   The checks run on the pull request, not on the push that makes the tag, and nothing
   requires its branch to be current. So merge it only when it contains the last change of
   `redisstore/`, which this command says by succeeding, and its checks are green on that
   commit. If it fails, wait for the job `release-please` of the last push, or run it again:

   ```sh
   git fetch origin && git merge-base --is-ancestor \
     "$(git log -1 --format=%H origin/v2 -- :/redisstore)" \
     origin/release-please--branches--v2--components--redisstore
   ```

The release pull request of `redisstore` is open from its first unreleased commit on, and
its `ci-gate` is red for as long as `go.mod` requires a commit between two releases. That
is the order being enforced, not a fault. Step 1 gives it a conflict in
`.release-please-manifest.json`, which both releases change; step 2 clears it the same way.
Once `go.mod` requires a released version, a change that needs nothing newer is released
with step 3 alone.

The two packages share one configuration and one manifest, so the release commit of
`redisstore` is not one that touches only `redisstore/`: release-please lists it in the
library's next changelog, under chores, and opens the library's next release pull request
for it. Leave that one open until the library has a change of its own to release.

To see what a change of the configuration does, run the version of release-please that
the action in `ci.yml` contains, in a clone made for it, because `--local` checks out
another branch and resets it. `v2` in that clone is the branch with the change. A dry run
only reads, and `npx` fetches the dependencies of the tool without a lock file, so use a
token that can only read. In a file, named by a path with a slash in it, it stays off the
command line:

```sh
npx release-please@17.6.0 release-pr --dry-run --trace --local --local-path=/tmp/dry-run \
  --repo-url=meysam81/go-auth --target-branch=v2 --token=./read-only-token
```

**Versions.** For the library, release-please's `release-as` pins `2.0.0-alpha.1` and
`2.0.0-beta.1`, because prerelease versioning never changes type on its own. A
pin is removed by the first commit after its release PR merges: removing it
while that PR is open rewrites it to `2.0.0-alpha` with no number, and any other
commit first opens a duplicate release PR. `v2.0.0` comes from setting
`"prerelease": false`, which drops the suffix; `versioning` and
`prerelease-type` are removed after it. Removing the prerelease keys without
that step turns a `feat!` into `3.0.0`, and leaving `"prerelease": true` makes
the next fix `2.0.1-beta`.

**The swap**, at `v2.0.0`, in this order:

1. Freeze `main`.
2. Before the `2.0.0` release PR merges, merge `main` into `v2` with a signed
   merge commit, so `v2` contains `main`: v1-only changes resolve as deleted,
   `ci.yml` keeps `v2`'s jobs with the branches `main`, `v1` and `v2` (a push
   runs the workflow in the pushed commit, so dropping `v2` here would leave the
   release PR's merge untagged), and `renovate.json` lists `main` and `v1`.
3. Edit v1's entries out of the release PR's notes and its `CHANGELOG.md`, with
   no other push to `v2` in between, then merge it.
4. Fast-forward `v1` to `main`'s tip and `main` to `v2`, then delete `v2` and
   any release PR left on it, and drop `v2` from `ci.yml` in a later commit on
   `main`.

The merge commit and the fast-forwards need an admin bypass of the
pull-request, squash-only, linear-history and signed-commit rules. Merging
`main` in after `2.0.0` is tagged would make its newer v1 commits releasable
again and open a duplicate `2.0.1` on both branches. A squash instead of the
fast-forward would leave `v2`'s release commits outside `main`'s history, and
release-please would rescan all of `main` and propose `3.0.0`; the fallback then
is a commit setting `last-release-sha` to the squash commit, removed after the
next release. A v1.x release after `v2.0.0` becomes GitHub's "latest" release
(release-please sends no `make_latest`), so the release page is corrected by
hand.

The ruleset needs no change at the swap. It already covers the default branch
and `v1`, and after the swap both carry `ci-gate`: `main` takes `v2`'s `ci.yml`,
and `v1` is fast-forwarded to `main`'s last v1 commit, which has its own copy.
Once `v2` is deleted, `refs/heads/v*` matches `v1` alone.
