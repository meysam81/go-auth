# go-auth design

v1 was an audit and a repair; v2 is the shape the repairs kept pointing at. This is the canonical
design of the library: what each package does, the rules it enforces and asks of its caller, and why.
Each package's documentation, its doc comment with its conformance suite, is its contract; this document
is why the contract has that shape.

Parts of it are ahead of the code: the table in §2 says which packages are built. The shared sections
describe `v2.0.0`; a job, a suite or a rule they give to a package arrives with that package.

Module `github.com/meysam81/go-auth/v2`, Go 1.26.12 or newer.

---

## 1. The line

> **The library verifies credentials and emits verified facts. It never creates, mutates, or owns
> identity.**

This is a testable structural property, and v1 produced the evidence for it. Of the 35 findings of the
v1 audit (§12), the primitives produced more in raw count (21 against 12), but every one of them was
fixable inside its own mechanism: add PKCE, pin the token type, hash the token before it reaches the
store. The findings that could **not** be fixed inside v1 were all four of the ones where a component
owned an identity decision or wired two others together:

| Finding                              | Why it could not be fixed in v1                                                       |
| ------------------------------------ | ------------------------------------------------------------------------------------- |
| F-15 `BasicAuthMiddleware`           | bcrypt per request and no path to a second factor; only removal fixes it              |
| F-29 `BeginLogin` enumeration oracle | closing it changes what existing callers are told                                     |
| F-30 `NewMicrosoftProvider`          | a vendor convenience constructor that must disable issuer verification to work at all |
| F-35 half-wired MFA gate             | fixed only by removing the dependency on wiring, not by validating it                 |

F-35 shipped in a release and needed no attacker sophistication. `IsTOTPEnabled` answered
`(false, nil)` when the `Authenticator` held no `totp.Manager`; the MFA gate read that as "no factor
enrolled", and the password alone returned the user while the store said the factor was armed. The rule
it establishes governs this whole design:

> **A security question whose wrong answer is a bypass must not be answered from optional wiring.**

### 1.1 What the library does

Hashes and verifies passwords. Issues and consumes one-time tokens. Mints and verifies JWTs. Runs the
relying-party handshake of OpenID Connect and of a plain OAuth 2.0 profile and returns what the provider
proved. Runs WebAuthn ceremonies: registration, a second factor for a subject the caller already
authenticated, and discoverable passkey sign-in. Enrols and verifies TOTP and recovery codes. Holds a
second-factor or step-up exchange. Keeps server-side sessions, with refresh rotation, and binds each to
the credentials the subject held when it was made. Classifies a set of methods: multi-factor,
phishing-resistant, fresh. Budgets failed attempts and holds the hit order of password sign-in. Makes
keyed digests and sealed values. Writes and reads credentials on HTTP, guards origins, and makes
outbound requests that refuse non-public addresses. Emits audit events.

### 1.2 What the application does

Owns the user record and its identifier, and normalises identifiers. Decides whether an assertion refers
to an existing human, whether to provision on first sight and how accounts link. Decides tenancy and
whether an account may hold a session. Says which credentials a subject holds. Decides who may enrol or
remove a factor, what a recovery exchange requires, and whom to tell. Composes the primitives into its
sign-in, recovery and settings flows and answers its own HTTP requests. Sends email. Enforces RBAC.
Persists everything, in its own schema, inside its own transactions.

Some security duties no library code can carry out for it. Each is stated with its reason in the section
named:

- answer every credential kind and the credential epoch, from the writer, at one instant (`amr`);
- raise the epoch and revoke on every credential change, and revoke before lifting a suspension (`amr`);
- commit a consumed flow, a clone mark and a counted attempt even when the request fails (§4.2);
- rate-limit every unauthenticated `Begin`, and purge only expired flows (`store`);
- hit the attempt budgets in the stated order (`attempt`);
- never resolve a duplicate credential id by re-binding (`webauthn`);
- in a move from v1, keep an account that had a second factor from becoming password-only (§9).

### 1.3 Threat model

Assumed adversaries, in the order they matter:

1. **An unauthenticated internet attacker** with the sign-in, registration, password-reset and federated
   callback endpoints, able to replay, truncate, reorder and forge anything not cryptographically bound.
2. **A malicious or compromised identity provider**, or a tenant administrator who legitimately controls
   their own provider in a bring-your-own-connection deployment. This adversary can assert any claim
   set, publish hostile endpoints, mint tokens for other tenants or clients, answer on behalf of another
   provider, and assert any address.
3. **An attacker with read access to the credential store**: a SQL injection elsewhere in the
   application, a leaked backup, a snapshot on shared storage. Anything persisted in a directly
   replayable form is a full compromise.
4. **An authenticated user escalating**: replaying their own tokens outside the intended window or
   scope, rolling back a counter, reusing a one-time code.
5. **A holder of a stolen session token, or of a script foothold in the browser**, and what either can
   make permanent: a new credential, a new passkey, a session that outlives the foothold.
6. **A party presenting a token the authorization server issued for another resource**, for a machine
   client, or bound to another holder's key.

What answers the first: one answer and one cost for an unknown identifier and a wrong proof; online
guessing is budgeted per account and per network, and past a ceiling every attempt on an account is
answered alike; login CSRF is refused by the origin guards and by the browser binding of federated
flows. Guessing below the ceiling is bounded per window, not for ever.

What answers the second: every endpoint is checked, every token is bound to the issuer, audience and
flow, and an address is proven only by the rule its provider profile names (`oidcrp`).

What answers the fifth: adding or removing a credential asks for a fresh proof (the application's rule,
with `challenge` to carry it); the application then revokes the subject's other sessions, the credential
fingerprint and epoch refusing them if that revoke is late or lost; a refresh token reused outside a
short grace window ends its family; a deployment with live sessions compares each request's session
against the credentials held now; the session cookie carries the `__Host-` prefix and is not readable by
script; state-changing requests pass an origin guard. What does not: no token here is bound to a key the
client holds, so a stolen token works from anywhere until it expires or is revoked; a deployment that
trusts access tokens without reading the session record accepts that one outlives a revocation or a
credential change until it expires: at most 15 minutes behind `session.Stateless`, or the configured
`Lifetime` (up to 24 hours) for a `jwtx.Verifier` the application calls itself, plus the verifier's clock
leeway of at most 60 seconds; and a script running in the application's page can act as the user while it
runs.

What answers the sixth: `oauthrs` has audience and client-token rules, each a required, named choice, and
always refuses a token bound to a key.

Out of scope: physical access to the running process, a compromised Go toolchain, and side channels
below a network-observable timing difference.

---

## 2. Packages

One module at the repository root, and one further module for the Redis stores. A package imports only
what its row lists, beside the standard library.

| Package                                                                 | Status                  | Owns                                                                                                                                                                  | Imports from this module                                                                                              | Other modules                                      |
| ----------------------------------------------------------------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| `amr`                                                                   | built                   | methods, factor classes, policy, credential state                                                                                                                     | none                                                                                                                  | none                                               |
| `store`                                                                 | built                   | the single-use `FlowStore`, shared sentinels, flow ids                                                                                                                | none                                                                                                                  | none                                               |
| `audit`                                                                 | built                   | the closed event vocabulary, a required `Logger`, `Discard`, a `log/slog` adapter                                                                                     | `amr`                                                                                                                 | none                                               |
| `keyring`                                                               | built                   | key ids and states, per-purpose subkeys, self-describing digests and sealed values, two-phase rotation, the `Secret` type                                             | none                                                                                                                  | `golang.org/x/crypto`                              |
| `httpx`                                                                 | built                   | outbound clients: public addresses only at connect time, or pinned to one internal address                                                                            | none                                                                                                                  | none                                               |
| `hash`                                                                  | built                   | password hashing: argon2id written, bcrypt imported, parameter bounds, a concurrency limiter, equal-cost verification                                                 | none                                                                                                                  | `golang.org/x/crypto` (`argon2`, `bcrypt`)         |
| `token`                                                                 | built                   | one-time secrets: mint, keyed digest, check, single-winner consume, invalidation per subject                                                                          | `keyring`, `audit`, `store`                                                                                           | none                                               |
| `attempt`                                                               | built                   | attempt budgets: fixed-window counters, keyed budget keys, the password sign-in guard, its step-up marks, client network buckets                                      | `keyring`, `audit`                                                                                                    | none                                               |
| `jwtx`                                                                  | built                   | typed JWT issue and verify, one issuer and verifier per token family                                                                                                  | `keyring`, `amr`                                                                                                      | none                                               |
| `session`                                                               | built                   | server-side session families: keyed token digests, minting against a credential fingerprint, rotation with reuse detection, re-authentication, revocation, attributes | `keyring`, `audit`, `store`, `amr`                                                                                    | none                                               |
| `totp`                                                                  | built                   | RFC 6238 enrolment and verification, sealed secrets, durable replay guard, failure cap                                                                                | `keyring`, `audit`, `store`, `amr`                                                                                    | none                                               |
| `recovery`                                                              | built                   | single-use codes, keyed subject-bound digests, atomic spend                                                                                                           | `keyring`, `audit`, `store`, `amr`                                                                                    | none                                               |
| `challenge`                                                             | built                   | typed second-step and step-up store, opaque hand-off token, per-class budgets, the step-up rule                                                                       | `keyring`, `audit`, `store`, `amr`                                                                                    | none                                               |
| `webauthn`                                                              | built                   | registration, second-factor and passkey ceremonies                                                                                                                    | `store`, `amr`, `audit`                                                                                               | `github.com/go-webauthn/webauthn`                  |
| `oidcrp`                                                                | built                   | relying party for OpenID Connect and plain OAuth 2.0; presets as data: handshake in, verified facts out                                                               | `keyring`, `audit`, `store`, `httpx`                                                                                  | `github.com/coreos/go-oidc/v3` (with `go-jose/v4`) |
| `httpmw`                                                                | built                   | the session cookie, origin guards, client address, credential extraction, session and access-token middleware                                                         | `keyring`, `audit`, `amr`, `session`, `jwtx`                                                                          | none                                               |
| `oauthrs`                                                               | built                   | bearer extraction, introspection under required choices, protected-resource metadata, challenges                                                                      | `internal/outbound`                                                                                                   | none                                               |
| `hydra`                                                                 | built                   | Ory Hydra admin client: login and consent answers with audience, revocation, clients                                                                                  | `internal/outbound`                                                                                                   | none                                               |
| `sqlstore`                                                              | built, changes designed | the typed stores and the flow store on SQLite and PostgreSQL                                                                                                          | `store`, `keyring`, `amr`, `session`, `token`, `attempt`, `challenge`, `totp`, `recovery`, `sqlstore/internal/sqlkit` | none, no driver; PostgreSQL 15+ and SQLite 3.37+   |
| `sqlstore/webauthnstore`                                                | built                   | the WebAuthn stores on the same schema                                                                                                                                | `sqlstore`, `store`, `webauthn`, `sqlstore/internal/sqlkit`                                                           | none                                               |
| `authtest/...`                                                          | built, changes designed | one conformance suite per contract, memory stores, a virtual authenticator, a mock identity provider                                                                  | the package under test and its row, and the internal test helpers                                                     | the package's own                                  |
| module `redisstore` (`github.com/meysam81/go-auth/redisstore`, on `v0`) | built                   | flow, session and attempt stores on Redis 7+                                                                                                                          | `store`, `keyring`, `amr`, `session`, `attempt`                                                                       | `github.com/redis/go-redis/v9`                     |
| `examples/`                                                             | built, changes designed | a complete runnable application and a one-package passkey demo; not production code                                                                                   | anything                                                                                                              |                                                    |

"Built" is on the `v2` branch today; "changes designed" means that this document already describes more of
it than the branch holds. The imports are those of the designed package.

`internal/roundtrip` and `internal/mutant` serve the suites. `internal/verdicts` holds the list of the
errors a caller acts on: beside what its row lists, each package with a sentinel other than
`store.ErrNotFound` imports it to register its own, and a store error that carries one the method's
contract does not name is an outage, kept as text only. `store.ErrNotFound` is left out on purpose: it is
the store layer's own answer, the contract of each method says whether it is one there, and beside another
sentinel it changes nothing (§5). `internal/sqltest` is a test module;
`internal/interop` holds tests behind the `interop` build tag.

**Order of work.** A wave starts when the one before it has merged; inside a wave the packages are
independent.

| Wave | Packages                                                              | Why not earlier                                                                                                                       |
| ---- | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | `amr`, `audit`, the `store` break, the `authtest` split               | everything imports these; the `store` break lands in one change with the `webauthn`, `authtest` and example edits it needs to compile |
| 1    | `keyring`, `hash`, `httpx`; changes to `webauthn`, `oauthrs`, `hydra` | `webauthn` needs `audit`                                                                                                              |
| 2    | `token`, `attempt`, `jwtx`, `totp`, `recovery`                        | need `keyring`                                                                                                                        |
| 3    | `session`, `challenge`, `oidcrp`                                      | `oidcrp` needs `httpx`; the others build on `amr` and `keyring`                                                                       |
| 4    | `httpmw`, `redisstore`                                                | `httpmw` needs `session`; `redisstore` needs the session store settled                                                                |
| 5    | examples, parity tables, migration guide                              | need everything                                                                                                                       |

`sqlstore` is built in three increments that trail the waves by one step, so the table gives it no cell:
its ground, with the flow store and the WebAuthn stores, after the first wave (wave 0); the token,
attempt, TOTP and recovery stores after wave 2, which brings those packages; the session and challenge
stores after wave 3, which brings theirs. Every store contract therefore meets SQLite and PostgreSQL one
step after it lands, and a test that needs the SQL store lands with the increment that brings that store.
`redisstore` follows the session increment.

Releases: alphas while packages land, betas once the library is feature-complete, release candidates
after that, and `v2.0.0` after burn-in. The flow, session and attempt-counter store interfaces do not
freeze before `redisstore`, a store without transactions, has passed their suites; every other store
interface freezes once `sqlstore` has passed its suite.

The boundaries are enforced by `.golangci.yml`, not by discipline. `depguard` runs in strict mode with
one rule per package that names each package of this module it may import: a rule that allows the
module's prefix would let any package import any other. Outside the rows above and test files, no
package imports `sqlstore`, `authtest` or `redisstore`. A module outside the table needs a decision here
before the change that imports it. The Postgres and SQLite drivers live only in test modules, and the
Redis client only in `redisstore`, so none enters a consumer's `go.sum`. `jwtx` needs no external module
and no package of this module imports `github.com/golang-jwt/jwt/v5`, so it leaves the dependency
allow-list unless a test keeps it; go-webauthn still compiles it, as an indirect dependency.
`.dependency-footprint` lists what each package compiles in, so a dependency upgrade that pulls in a new
package shows up in review.

---

## 3. What v2 removes

| Removed                                                                  | Reason                                                                                                                                                                                                                                                                                                                       |
| ------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `provider/*` vendor constructors                                         | Configuration, not logic. An OpenID Connect provider needs an issuer URL; Google and Microsoft have presets, which are data; v2.0 has no GitHub one (§6.12). Apple, GitLab, Discord, Slack and LinkedIn presets may come in v2.x. The constructors were untested in v1, and one (F-30) disabled issuer verification to work. |
| `audit/wrapper.go`                                                       | 19 hand-mirrored decorators; F-22 and F-34 are the same defect twice. Replaced by events emitted from the primitives.                                                                                                                                                                                                        |
| `storage/memory.go` from the public API                                  | Shipped an in-memory identity store as public API. Became `authtest`, a conformance harness.                                                                                                                                                                                                                                 |
| `middleware/basic.go`                                                    | F-15.                                                                                                                                                                                                                                                                                                                        |
| `storage.UserStore`                                                      | The coupling that made F-01 and F-35 expressible.                                                                                                                                                                                                                                                                            |
| `basic.Authenticator`'s user CRUD                                        | The library hashes and verifies; it does not own the row.                                                                                                                                                                                                                                                                    |
| `basic.Authenticator`'s composed flows                                   | The library verifies; the application composes. Composed flows may come in v2.x. The ordering rules that are security rules are stated in the contracts of the packages they concern.                                                                                                                                        |
| `basic`'s configurable bcrypt cost and `DefaultBcryptCost`               | v2 writes argon2id; `Params` replaces them.                                                                                                                                                                                                                                                                                  |
| `MaxPasswordLength` (72) and `ErrPasswordTooLong`                        | `MaxBytes` and `RejectedError`; bcrypt is never written.                                                                                                                                                                                                                                                                     |
| `oidc.findOrCreateUser`                                                  | F-01. Replaced by returning claims.                                                                                                                                                                                                                                                                                          |
| `auth/webauthn` as written                                               | The user handle was the application's user ID (the spec wants random bytes with no meaning); sign-in was user-ID-first only, the F-29 oracle; no `excludeCredentials`; backup flags lived in an untyped map. Replaced by `webauthn`.                                                                                         |
| `jwt.ParseUnverified`                                                    | Reading unverified claims invites trusting them.                                                                                                                                                                                                                                                                             |
| `totp.GenerateCurrentCode` at run time                                   | A server never needs a current code. A test helper in `authtest` generates one.                                                                                                                                                                                                                                              |
| TOTP QR code                                                             | One profile; the application renders any QR code.                                                                                                                                                                                                                                                                            |
| Plaintext TOTP secrets, `ActivateOnGenerate`                             | Secrets are always sealed, and pending until proved.                                                                                                                                                                                                                                                                         |
| `DeleteCredential`, `GetUserCredentials`                                 | The application's own query on its own table.                                                                                                                                                                                                                                                                                |
| `session.Rotate` as a helper, session id length settings                 | Each sign-in is a new family; lengths are fixed.                                                                                                                                                                                                                                                                             |
| `ErrorHandler`, `ErrForbidden`, panicking constructors                   | The application owns its responses; constructors return errors.                                                                                                                                                                                                                                                              |
| Cookie `Domain`, `SameSite=None`, free cookie names, a zero-value writer | Each weakens the cookie the writer exists to harden.                                                                                                                                                                                                                                                                         |
| Custom bearer header name and scheme                                     | Extraction is the standard header or a cookie, in order.                                                                                                                                                                                                                                                                     |
| Audit events for user create, read, update, delete                       | The library owns no users.                                                                                                                                                                                                                                                                                                   |
| Non-blocking audit logging and its error handler                         | A logger error fails the call.                                                                                                                                                                                                                                                                                               |
| Revocation of a bare JWT                                                 | A JWT is revoked through the session it names.                                                                                                                                                                                                                                                                               |
| Per-request OpenID Connect redirect URL and scopes                       | One redirect per provider (mix-up); scopes are provider data.                                                                                                                                                                                                                                                                |
| `GetProvider`, `ListProviders`                                           | The application owns its provider resolver.                                                                                                                                                                                                                                                                                  |
| `ErrMissingEmail`                                                        | A provider that sends no address yields an empty one.                                                                                                                                                                                                                                                                        |
| Unbound `GetAuthorizationURL` and `HandleCallback`                       | The browser binding is mandatory.                                                                                                                                                                                                                                                                                            |
| `LinkPolicy`, `ErrAccountLinkRequired`                                   | The library never links.                                                                                                                                                                                                                                                                                                     |
| `ErrExpired`, `ErrTokenRevoked`, backup-code errors                      | One sentinel per failure.                                                                                                                                                                                                                                                                                                    |
| The response-too-large error                                             | An over-long body is an infrastructure error.                                                                                                                                                                                                                                                                                |
| Verifiers for v1 TOTP secrets, recovery digests and token digests        | See compatibility (§9).                                                                                                                                                                                                                                                                                                      |

The `Enrollment`/`LookupEnrollment` shape v1.1.3 added for F-35 survives as the general pattern:
enrolment state is read from the store, never inferred from which objects the caller happened to
construct.

Not in `v2.0.0`, and possible in v2.x: composed flows, proof of possession of a client-held key,
identifier normalisation, a WebAuthn attestation policy, further presets, HTTP ceremony handlers. Not
planned: SAML, an authorization server.

---

## 4. The storage contract

The library keeps two kinds of state.

- **Durable state the application keeps and administers**: WebAuthn credentials and user handles, TOTP
  secrets, recovery sheets, session families and their tokens, one-time token records, challenges and
  their counters, attempt counters and step-up marks. These are **typed**: each package declares the
  narrow interface it calls, and the application maps it onto its own tables, or uses `sqlstore` or
  `redisstore`.
- **Short-lived ceremony state only the library reads**: the WebAuthn challenge and its session data,
  the federated handshake and its hand-off code. This is **opaque**, held in one single-use
  `store.FlowStore`.

`challenge` is the one exception to ceremony state living in the flow store: a second-factor or step-up
challenge survives several attempts and counts them, so it needs compare-and-set on its state and a
counter that survives across challenges, which an opaque single-use record cannot express.

### 4.1 `FlowStore`

The contract, the two flow id spaces and `TakeFirst` are in §6.2. In short:
`Put` holds an id until the flow expires, consumed or not; `Take` consumes atomically and only a flow of
the kind it names; a flow is usable until its expiry, not at it; missing, expired, consumed and of
another kind are one answer; and a library ceremony checks the flow id grammar, refusing any id outside
it before it touches the store, then takes with its own clock. `oidcrp` derives its flow ids from the
browser binding; they have the library grammar.

A hand-off record of `oidcrp` is encrypted under a key derived from the code itself and names no ring
key.

### 4.2 Rules for typed stores

1. **Stores are passed per call, never held.** A handler-shaped component takes a function that returns
   the stores for one request. The application passes a store bound to its own transaction, so a new
   credential, the sessions it revokes, the audit row and the notice commit together. The library never
   opens, commits or assumes a transaction. Some writes must persist when the call or the request fails,
   so they are never inside a transaction the application then rolls back: the flow `Take`,
   `MarkCloneSuspected` (commit on a suspected clone), an attempt counter's hit and a step-up mark, a
   spent challenge attempt and its charge, a TOTP failure count and accepted step, the revocation a
   detected refresh reuse or a failed refresh writes, and a revocation or purge whose audit event cannot
   be recorded. A rolled-back attempt is a free guess and a rolled-back step is a replayable code. The
   session store given to a mint, refresh, re-authentication or restamp commits each method on its own,
   so those four never run inside the caller's transaction, and a store bound to one refuses their
   writes. `sqlstore` refuses, on a store bound to a transaction, the writes that §6.19, rule 9, lists.
   `Revoke`, `RevokeSubject` and `Purge` run bound, also the revoke by which a refresh ends a family, and
   so does `CountAttempt` on a pending record. `MarkCloneSuspected` runs bound too, and the caller commits
   it.
2. **Every invariant that needs atomicity is one named store method, and the library calls it itself.**
   Its contract states the guarantee, the SQL shape and what a store without transactions does instead,
   which is one script per method, and a conformance suite races it:
   - `FlowStore`: `Put`, `Take`;
   - `webauthn`: `CredentialStore.Insert` and `RecordAssertion`, `MarkCloneSuspected`,
     `HandleStore.Ensure`;
   - `token`: `Insert`, `Replace`, `Consume`, `Invalidate`, `Import`, each behind a row lock on the
     subject held to the end of the transaction;
   - `attempt`: `Counter.Hit` (one upsert), `Sweeper.Sweep` (which re-checks the close in the delete);
   - `session`: `Create`, `Activate`, `Rekey`, `Revoke`, `RevokeSubject`, `Lookup`, `Rotate`,
     `EraseSuccessors`, `Touch`, `SetAttrs`, `Purge`;
   - `challenge`: `Create` (one upsert per subject, class and session), `Spend`, `Advance`, `Consume`,
     `Charge`, `Refund`, `Discard`;
   - `totp`: `CountAttempt`, `AdvanceStep`, `Enable`, `Reseal`, `Insert` (`Importer`); `recovery`:
     `Replace`, `Spend`.

   In SQL, the first statement of a multi-statement method writes and takes its lock, and an expected
   conflict is `ON CONFLICT DO NOTHING` judged by the row count, never a driver error. On PostgreSQL
   every method that adds a row under a subject, removes a subject's rows as a set, or moves a row into a
   slot another holds, takes the subject row first: an uncommitted row is invisible to a concurrent
   removal. `challenge`'s `Spend` and `Charge` are the exception: they add to their counters without it, so
   a `Charge` can leave a counter row beside a concurrent `DeleteSubject`. `recovery`'s `Spend` takes the
   subject row too, because it commits with `challenge`'s `Advance`. Locks are taken in one order, the
   subject row first. A unit ends confirmed or its connection is discarded.

3. **A field the library needs is never answered by its zero value.** A stored record with a missing id,
   key, digest or time, a zero state or an unknown version is a store fault: the call fails closed. So is
   an attempt count below one hit, or a window that closes at or before `now`. An unanswered credential
   kind or a zero epoch refuses the whole credential state. The one difference in how a refusal is
   reported: a `webauthn` `Finish` that meets a stored record it cannot trust refuses the ceremony with
   `ErrInvalidCredentials`.
4. **Every suite round-trips every exported field**, filled with distinct non-zero values by reflection,
   so a field added in a later release fails the application's CI until its store keeps it (F-32).
5. **A published interface never gains a method.** A new capability is a new interface, and the method
   that needs it takes that interface as its parameter, so a store that lacks it does not compile. A
   package never discovers a security capability by type assertion. The one exception is `session`'s
   touch capability, asserted only when touching is configured, where its absence is an error.
6. **Not-found is a store concern.** Stores return `store.ErrNotFound` where a method's contract allows
   it; authentication functions never surface it.
7. **Times are instants kept to the microsecond.** A store may truncate or round below it and return any
   location. A record is valid until its expiry, not at it.
8. **A method that compares or records time takes `now`**, as an argument or inside the record it writes.
   A store never reads a clock, so a suite can test every boundary instant. A time-to-live in a store
   only collects garbage. **A zero `now` is refused**: such a method returns an error matching no
   sentinel and writes nothing, because every expiry comparison against the zero instant passes. Each
   suite has a subtest that passes one and a mutant store that accepts it.
9. **Reads see writes.** Stores and the application's credential reader read the writer, never a replica
   or a lagging cache. No suite can test this.
10. **Keys and ids compare as bytes**, never as text under a collation. A subject is non-empty, at most
    255 bytes of valid UTF-8 and holds no NUL byte; every method that takes one refuses another before it
    touches storage, because databases differ in what they accept (`TestSubject_UnstorableRefused`, for
    every `sqlstore` method that takes a subject, in `internal/sqltest`).
11. **Suites live in `authtest/<pkg>test`**, one per contract, `oidcrptest` included. None imports another
    or a root `authtest` package, so running one compiles only what it tests.
12. **A harness declares what its store can do**, and the suite fails when the store and the declaration
    disagree in either direction. It also names which raced methods are a single statement or script;
    every other one must run the suite's seam.
13. **A stored digest or sealed value is a `keyring` value**, which names its own version and key; its
    column is binary and compares as bytes.
14. **A durable security fact is never held in a counter, and a cap is a row of its own** taken with a
    conditional upsert, never a sum over other rows. The password step-up mark is its own store
    (`attempt.Marks`).
15. **Password writes are compare-and-swaps.** A rehash swaps on the string that was verified and changes
    nothing else. A set, change, reset, invalidation or removal swaps on the password version and raises
    the credential epoch in the same unit, and a reset predicates its write on the version read when its
    token was checked. Both are the application's writes, raced by `authtest/hashtest`.

---

## 5. Errors and enumeration

A verification failure matches exactly one verification sentinel. An infrastructure failure (a store
outage, a store answering against its contract) matches no verification sentinel, and the application answers it as a server error, never as
a failed sign-in (the `webauthn` `Finish` of §4.2 rule 3 excepted). `audit.ErrNotRecorded` may be joined
to a verification sentinel and to nothing else, and an error that matches only `audit.ErrNotRecorded` is
an infrastructure failure. A call that could not record its audit event keeps a refusal's sentinel and
typed error, leaves a removal of access written (a spend inside the caller's transaction rolls back with
it) and hands out no grant.

Error text is for logs. Where an identifier or a secret is presented, an unknown one, a subject with no
such credential and a wrong proof are one answer at the same cost, by doing the real work, never by
sleeping. `store.ErrNotFound` from a method whose contract allows it is translated; from one whose
contract does not, it passes through wrapped, as an infrastructure failure. A constructor's error matches
no sentinel.

| Package     | Sentinels                                                                               |
| ----------- | --------------------------------------------------------------------------------------- |
| `store`     | `ErrNotFound` (returned by stores, never by an authentication function), `ErrDuplicate` |
| `audit`     | `ErrNotRecorded`                                                                        |
| `keyring`   | `ErrOpen`                                                                               |
| `httpx`     | `ErrBlockedAddress`                                                                     |
| `hash`      | `ErrMismatch`, `ErrRejected`, `ErrUnsupported`                                          |
| `token`     | `ErrInvalidToken`                                                                       |
| `attempt`   | `ErrExceeded`                                                                           |
| `jwtx`      | `ErrInvalidToken`                                                                       |
| `session`   | `ErrInvalidSession`, `ErrRefused`, `ErrRetry`, `ErrConflict`, `ErrPurged`               |
| `totp`      | `ErrInvalidCode`, `ErrLocked`                                                           |
| `recovery`  | `ErrInvalidCode`                                                                        |
| `challenge` | `ErrInvalidChallenge`, `ErrLocked` (with `LockedError`), `ErrProofRequired`             |
| `webauthn`  | `ErrInvalidCredentials`, `ErrUnknownCredential`, `ErrCloneSuspected`                    |
| `oidcrp`    | `ErrRefused`, `ErrInvalidCallback`, `ErrNoEndSession`                                   |
| `oauthrs`   | `ErrInvalidToken`                                                                       |
| `hydra`     | `ErrInvalidChallenge`                                                                   |

- `hash` answers every refused `Verify` and `Equalise` with `ErrMismatch`: an unknown identifier, an
  unreadable stored string and an over-long password alike. `ErrRejected` is reachable only where a
  password is being set, and carries its reason.
- `token` answers every refused token with `ErrInvalidToken`: unknown, used, expired and malformed
  alike; when the event of the refusal cannot be recorded it also matches `audit.ErrNotRecorded`.
- `attempt`'s password guard answers with a decision, not an error. `httpmw` answers every failure to
  authenticate with one handler and an infrastructure failure with another.
- `session` answers every refused `Verify`, `VerifyFamily` and `Refresh` with `ErrInvalidSession`, and a
  refused mint, re-authentication or restamp with `ErrRefused`, whose `RefusedError` carries the
  admission code. `ErrRetry` and
  `ErrConflict` are not verification failures. `jwtx` answers every refused token with `ErrInvalidToken`.
- `oidcrp` answers a refused `Begin` with `ErrRefused` and every failed callback and hand-off with
  `ErrInvalidCallback`; a `*ProviderError` matches the latter. An unknown provider id is not
  distinguishable from any other refusal. A refusal whose event could not be recorded also matches
  `audit.ErrNotRecorded`.
- `hydra` treats a 404 as an answer about a challenge or a client only when Hydra's own error for that
  call says so.
- `keyring.ErrOpen` is not an authentication sentinel; `httpx.ErrBlockedAddress` serves logs, tests and
  the choice whether to retry, never a decision to allow.

`FinishRegistration` passes `store.ErrDuplicate` on when the credential id is already held, by any
subject. The application must not resolve it by re-binding the credential.

**v2 exports no distinguishable not-found on any path that takes an identifier.** If it did, someone
would `errors.Is` on it and rebuild the oracle in their handler.

Two answers tell a caller more, and only a caller who has already proved a credential or holds a live
session: a session refused by the application's admission carries the application's own refusal code, and a disabled second factor
or an exhausted subject budget is answered with `ErrLocked`.

**F-29 is closed by construction.** v2 has no identifier-first passkey sign-in: `BeginPasskey` takes no
identifier and answers everyone identically, and `BeginSecondFactor` runs only for a subject the caller
has already authenticated. Nothing a stranger can submit reveals whether an account exists or which
credentials it holds, short of one residual a discoverable sign-in cannot avoid: the lookup precedes the
signature check, which needs the stored key, so a stranger who already holds a user handle and a
credential ID can confirm that the pair is held (`ErrInvalidCredentials` rather than
`ErrUnknownCredential`). Random 64-byte handles make that useless without prior knowledge. A subject
imported from v1 keeps its v1 user ID as its handle (§9), which may be guessable, so for those subjects
the guarantee is weaker.

Two narrow, documented exceptions, both after a valid signature or on a path that takes no identifier:

- `ErrUnknownCredential` (discoverable sign-in only): the presented credential maps to no subject. Its
  holder learns only that this RP has forgotten it, which is what WebAuthn Level 3's
  `PublicKeyCredential.signalUnknownCredential` acts on.
- `ErrCloneSuspected`: the signature was valid and the counter of a credential judged device-bound did not
  advance past a non-zero stored one, or the credential is already marked and stays refused, and proves no
  session (see `amr`, suspension), until the application clears the mark. It is a `*CloneSuspectedError`
  carrying the subject, so the application can tell the owner even after a discoverable sign-in.

---

## 6. Packages in detail

One subsection per package. A package that is built has the text of what is on the `v2` branch today; where
another section says more of it, that change is designed, and its text arrives here with its code. A package
that is not built has one line, until the change that builds it brings its text: its surface, the rules it
enforces, the rules it asks of the application, and how it is proven. The doc comment of each package and its
conformance suite are its contract.

### 6.1 `amr`: methods, factors and credential state

The vocabulary every verifying package shares: which methods proved a sign-in, what each is worth, and
which credentials a subject holds now. It verifies nothing, stores nothing, reads nothing and keeps no
verdict.

```go
type Method string

const (
	PWD Method = "pwd" // password
	OTP Method = "otp" // time-based one-time password
	HWK Method = "hwk" // WebAuthn assertion, credential not backup-eligible
	SWK Method = "swk" // WebAuthn assertion, backup-eligible credential
	MFA Method = "mfa" // the WebAuthn assertion itself verified the user
	FED Method = "fed" // a sign-in proved by an upstream identity provider
)

type Class uint8 // Unknown (counts for nothing), Knowledge, Possession, Federated

type InputKind uint8 // NoInput, then PasswordInput=1, PasskeyInput=2, TOTPInput=3,
                     // RecoveryInput=4, FederatedInput=5, OtherInput=6

type Factor struct {
	Class             Class
	PhishingResistant bool
	Input             InputKind // the credential kind that must still be held
}

type Policy struct{ Factors map[Method]Factor }
func Standard() Policy                       // pwd, otp, hwk, swk, fed, each with its Input
func (p Policy) With(m Method, f Factor) Policy // a copy; classifying mfa is ignored

type Requirement uint8 // NoRequirement (never met), AnyFactor, MultiFactor, PhishingResistant
const Unmeetable Requirement = 255          // the floor of an incomplete state; never met
func (p Policy) Satisfies(methods []Method, r Requirement) bool

type Proof struct {
	Kind InputKind
	ID   []byte // new on every change to the credential
}
func (p Policy) Backed(methods []Method, proofs []Proof, state CredentialState) bool

type Inputs struct{ /* unexported */ }        // the answer for one kind; zero is unanswered
func Held(ids ...[]byte) Inputs
func NoneHeld() Inputs                        // offered, none held
func NotOffered() Inputs                      // the application has no such credential
func (in Inputs) Suspend(ids ...[]byte) Inputs // held, but may not prove
// Answered, Any, Contains (held and not suspended), IDs (all, sorted, unique)

type CredentialState struct {
	Epoch     uint64 // required: rises with every credential change, never falls; zero is unanswered
	Password  Inputs
	Passkeys  Inputs
	TOTP      Inputs
	Recovery  Inputs
	Federated Inputs
	Other     Inputs
}
func (s CredentialState) Complete() bool        // every kind answered and Epoch not zero
func (s CredentialState) Of(k InputKind) Inputs // NoInput and undefined kinds: unanswered
func (s CredentialState) Floor() Requirement

func PasswordVersion(v uint64) []byte // v as 8 big-endian bytes
type Fingerprint string              // keyed digest of subject and state; empty matches nothing
func Fresh(authTime time.Time, within time.Duration, now time.Time) bool
```

**Policy and requirements.** `pwd` is `Knowledge`; `otp`, `hwk` and `swk` are `Possession` (the passkey
two phishing-resistant); `fed` is `Federated`. `mfa` is a modifier and is never classified; `fed` is this
library's name, not an RFC 8176 value, and an application with its own name for it classifies that name
with the same `Factor`. A method the policy does not classify, or one of class `Unknown`, counts for
nothing. `AnyFactor` needs one classified method; `MultiFactor` needs a `Knowledge` or `Federated` method
and a `Possession` one (never two of the first two), or `mfa` beside an `hwk` or `swk` classed
`Possession`; `PhishingResistant` needs `MultiFactor` and at least one phishing-resistant method. It says
that one method of the set was bound to the origin and that the set is multi-factor, not that that method
alone verified the user. Every other value, `NoRequirement` and `Unmeetable` included, is never met. The
`mfa` pair is read as one assertion that verified the user, so only methods this application verified
itself may enter a set. Requirements are ordered: where two apply the higher is demanded, and a caller
that lowers a floor leaves `Unmeetable` as it is.

**`Backed`** asks not how strong a set is but whether every part of it still rests on a credential. It is
true only when the state is complete; every proof, used by a method or not, names an id its kind still
`Contains` (what a session records is what its next request checks); every method but `mfa` is in the
policy and its `Input` has a proof; at least one method is not `mfa`; and `mfa` stands beside a proved
`hwk` or `swk`. A method has a credential behind it or it is not a method: a step with none, such as an
emailed code used to brake recovery, never enters a set. A recovery code is a method only while its sheet
is held, so an exchange that used a code does not replace the sheet before its mint, and a session resting
on a sheet ends when the sheet is replaced or removed unless it is re-authenticated with the methods of
the fresh proof, without the code. A method whose `Input` is unset cannot mint a session.

**Inputs and floor.** `Held` with no ids answers as `NoneHeld`. An empty id makes the value unanswered.
`Suspend` adds ids held but unable to prove (an id given to both is suspended); with no ids it changes
nothing, and on an unanswered or `NotOffered` value it yields an unanswered one. Ids are copied in and
out. `NoneHeld` and `NotOffered` yield the same empty `IDs`, so offering a new kind signs nobody out.
`Floor` is `Unmeetable` for an incomplete state, `MultiFactor` when a TOTP secret or passkey is held,
suspended or not, and `AnyFactor` otherwise. Recovery codes, a federated link and an `OtherInput`
credential do not raise it; an application that treats its own credential as a second factor raises the
requirement at admission. Suspension exists because a clone-marked passkey answered as not held would
drop the floor to `AnyFactor`; suspended, it still raises the floor and proves nothing. A subject whose
only second factor cannot prove cannot sign in; the application offers a way out that does not lower the
floor on a password alone.

**The credential-state contract.** The application answers `CredentialState`; `session` and `challenge`
act on it.

1. **Answer every kind and the epoch.** A kind at its zero value or an epoch of zero is an incomplete
   state, which `session` reports as an infrastructure failure: a reader that forgot a kind must not read
   as "holds none", and a reader fault must not sign people out. For a subject id no account holds, which
   a sign-in reads so an unknown identifier costs what a wrong password costs, answer every kind
   (`NoneHeld` or `NotOffered`) and a constant non-zero epoch; an error there would answer unknown
   identifiers alone with a server error (CWE-204).
2. **Read the writer, at one instant**, never a replica or a lagging cache. Several statements need a
   transaction whose statements see one snapshot, which READ COMMITTED does not give. A read error is an
   error, never an empty state.
3. **Held means usable as this subject's credential.** A pending credential (a TOTP secret whose first code
   has not arrived) is not held: it would raise the floor with nothing able to meet it. A recovery sheet is
   held from generation until replaced or removed, spent codes included, or the last code would refuse the
   sign-in it just made.
4. **An id is new on every change to what it names.** The password's is a version that increases on every
   set, change, reset, invalidation or removal, never on a rehash, and never restarts, so keep it with the
   subject. A passkey's is what `webauthn.FingerprintInputs` builds, the credential id with its creation
   instant, because an authenticator chooses the id and may choose it again. TOTP and recovery use the
   secret and sheet ids; federated uses the application's link record id, new on every linking. A reused
   database row id is not such an id (SQLite without `AUTOINCREMENT`); where none can be given, the
   application revokes the subject's sessions on that change itself.
5. **A federated link is written before it is read.** A sign-in naming a link record commits it before the
   fingerprint is read, and one with no record has no proof and is refused.
6. **A credential in doubt is suspended, never omitted**, a clone-marked passkey for one, a conditionally
   created passkey not yet confirmed, or a second factor
   not yet converted from another system (§9). Before lifting a suspension, revoke every session of the
   subject, the requester's included, and lift only once that succeeded: suspending changes no id, so a
   session kept across the lift would work again wherever a raise of the epoch was forgotten.
7. **Revoke on every credential change.** Every add, change, invalidation and removal calls
   `session.RevokeSubject`, keeping at most the acting session; a rehash, a spent recovery code and a
   suspension are not such changes. Where credentials and sessions share a database the change and the
   revoke commit together; otherwise the application records the revoke as owed in the commit that makes
   the change, revokes, retries until acknowledged, does not report the change done before that, and runs
   an owed revoke before any further change. The revoke is what ends sessions and nothing on the request
   path writes it; the fingerprint and epoch are the fence for the moments between and for a revoke that
   is late or lost. The acting session is kept by re-authenticating it with methods that meet the new
   floor, or, where it already meets the floor and added the credential itself, kept by `session.Restamp`
   with its own methods, proofs and authentication time, raising nothing. A passkey registration proves no
   key, so a first passkey needs an assertion first.
8. **Raise the epoch with every credential change.** One counter per subject, never zero, raised in the unit that writes the change (or that records the
   revoke as owed), exactly once and by one however many credentials the unit writes, which is what lets a
   restamp see a second change: a password set, change, reset,
   invalidation or removal; an enrolment or removal of any other credential; a link or unlink; and a clone
   mark set or cleared. A ceremony sets a clone mark itself, so the application raises the epoch on a
   `*webauthn.CloneSuspectedError` with `New` set, in the transaction that commits the mark. A rehash, a
   spent code, a passkey counter and an accepted TOTP step raise nothing; the counter never falls. A set of
   credential ids returns to an earlier value when what was added is removed, so a number that only rises
   closes that, and the ids stay beside it so a forgotten raise does not pass. After a restore from backup,
   revoke every session.

**Persisted values, never changed:** `Method` strings; `InputKind`, `Requirement` and `Class` numbers
(`Unmeetable` is 255); the 8-byte `PasswordVersion`; and `Epoch`, which `session` writes into the
fingerprint as 8 big-endian bytes. New kinds are appended. A `Fingerprint` is opaque outside `session`,
which verifies it under the key it names and refuses an empty one on either side. A fingerprint is never
judged against a credential state with `==`, since a key promotion would end every session and two empty
values would be equal. `challenge` does compare two reads of one stored record with `==`.

**Audit events:** none. **Dependencies:** the standard library only.

**Out.** No assurance level is computed or claimed; nothing attests an authenticator. A provider's `amr`
claim never enters a method set; a federated sign-in is one `Federated` method. No verdict is stored: it
is derived from methods, proofs and state each time. The library cannot check that a reader's answer is
true or fresh.

**Proof.** `Satisfies` is table-tested over every subset of methods against every requirement; `Backed`,
`Floor`, `Inputs` and the zero values have a named test per condition, the floor never absorbing
`Unmeetable`; golden values pin the numbers and encodings. There is nothing to parse, so no fuzz target.
The contract's duties are tested where they are carried out, in `session`, `totp`, `recovery`,
`webauthn`, the password tests and the example application: pending and spent credentials, new ids on
every re-enrolment, relink and re-registration, the link written before it is read, an unknown identifier
answered as a wrong password, the epoch raised and a lower one refused, a removal without its revoke, an
owed revoke, and a suspension lifted only after a revoke.

### 6.2 `store`: single-use ceremony state and the shared sentinels

The one opaque store for short-lived state that only the library reads, the two sentinels every store
shares, and the grammar that keeps a client from spending an application's own flows. It never reads a
clock, never deletes a flow on its own, never interprets a payload and holds no durable credential.

```go
var (
	ErrNotFound  = errors.New("store: not found")  // missing, expired and consumed alike
	ErrDuplicate = errors.New("store: duplicate")  // the unique key the method names is held
)

type Flow struct {
	Kind      string    // which ceremony wrote it; a Take names it; it versions the payload
	Payload   []byte    // library-owned, or the application's for its own flows
	ExpiresAt time.Time // usable while now is before it
}

type FlowStore interface {
	// Put stores f under id. While a flow under id has not expired at now, consumed or not,
	// it returns ErrDuplicate and changes nothing.
	Put(ctx context.Context, id string, f Flow, now time.Time) error
	// Take fetches and consumes, atomically, the flow of this kind under id, else ErrNotFound.
	// A flow of another kind is not found and stays usable.
	Take(ctx context.Context, id, kind string, now time.Time) (Flow, error)
}

const AppFlowPrefix = "app." // starts every id an application chooses

func NewFlowID() (string, error)  // 32 random bytes, unpadded base64url
func ValidFlowID(id string) bool  // 43 characters of the base64url alphabet
func AppFlowID(name string) string
// TakeFirst takes id now and returns a FlowStore that answers one Take of id and kind with that result.
func TakeFirst(ctx context.Context, flows FlowStore, id, kind string, now time.Time) FlowStore
```

A zero `Flow` has an expiry in the past and is never returned. `Put` refuses an empty id, one that is not valid UTF-8 or holds NUL, an id longer
than 255 bytes (a store that truncated it could merge two) and an empty `Kind`; `Put` and `Take` refuse a
zero `now` before touching storage, because every expiry comparison against it passes and each expired
flow still stored would be takeable. These refusals match no sentinel.

**Two id spaces.** A library ceremony identifies its flow by an id of the library grammar, which travels
to the client and back. An application may keep flows of its own in the same store under `AppFlowID`
ids. The sets are disjoint: an `AppFlowID` value contains a `.`, which `ValidFlowID` refuses. Every
library function that takes a flow id from a client calls `ValidFlowID` before `Take` and refuses
anything else as an unknown flow, so a client naming an application's flow can neither consume it nor
learn that it exists. Library ids of different ceremonies have one shape and some travel in URLs, so
`Take` also names the kind: an id seen in one ceremony and posted to another burns nothing. A caller who
posts a live flow's id to the same ceremony still consumes it; a ceremony whose id is widely visible
checks what binds it to the browser before it takes (`oidcrp`). An application takes its own flows by an
id built from state the server holds, never from a string the client sent.

**`TakeFirst`.** A `Finish` often writes in the application's transaction, while the flow must stay
consumed when that transaction rolls back. The caller takes first, with a store outside any transaction,
and runs the ceremony inside the transaction against the returned store. When the id is not of the
library grammar or `now` is zero, no store call is made (otherwise a client could burn an application
flow by naming it); the returned store answers `ErrNotFound` for the first and an error matching no
sentinel for the second. A nil `flows` is a
programming error: the returned store answers every call with an error. Otherwise the store answers the first `Take` of the same id and kind with the
result, whatever `now` it is given, and every other `Take` with `ErrNotFound`; one caller wins. Its `Put`
writes nothing and returns an error, since nothing that finishes a ceremony begins one. It does not suit
an `oidcrp` callback, which checks the browser binding first. A registration calls it and adds its own
writes around `FinishRegistration`. An assertion may set a clone mark and then fail: the transaction
commits on `ErrCloneSuspected` so the mark survives, raises the credential epoch for a new mark, and
returns the error afterwards.

**Invariants.**

1. Take outside any transaction that may roll back, or a failed `Finish` leaves the flow reusable.
2. Purge only expired flows. Deleting a consumed flow early frees its id, which re-arms an application
   flow with a derived id.
3. Rate-limit every unauthenticated `Begin`: each writes a flow.
4. Protect the flow store like the credential store: a payload carries what the finishing ceremony
   enforces, so whoever can rewrite it can relax it.

**Atomic methods.**

- `Put`: of concurrent calls with one id exactly one stores, and the id is held until `ExpiresAt`
  whether or not consumed, so a second `Put` cannot re-arm a taken flow. Whether an expired id may be
  stored again is unspecified, and a `Put` of a flow already expired may succeed but is never taken. SQL
  is one `INSERT ... ON CONFLICT (id) DO NOTHING` judged by the row count; Redis is one script that
  deletes an expired key before rewriting it and keeps the key at least a minute past expiry.
- `Take`: at most one of concurrent callers receives the flow. Never a get followed by a delete, which
  READ COMMITTED would let two callers pass. It is one conditional `UPDATE` setting a consumed mark
  where id and kind match, the mark is unset and `expires_at > now`; Redis does the same in one script and
  never deletes the key, or a later `Put` would accept the id. Missing, expired, consumed and wrong-kind
  answer `ErrNotFound` and write nothing, since the difference is an oracle.

A store holds ids of up to 255 bytes compared as bytes, kinds of up to 64 bytes and payloads of at least
64 KiB, byte for byte, with instants kept to the microsecond.

**Persisted format.** `Kind`, `Payload`, `ExpiresAt` and a consumed mark in the store's own terms. No
version byte or key id: the `Kind` string versions the payload. A rollback or format change costs the
flows in flight, which fail once and are restarted; flows live minutes.

**Audit events:** none; the ceremonies emit. **Dependencies:** the standard library and
`internal/verdicts`.

**Out.** No list, delete or extend, and no payload encryption: the store is trusted. Typed challenge
state lives in `challenge`. **Residuals.** Expiry is judged by the caller's clock: a slow instance accepts
an expired flow for the length of its lag, and a fast one refuses early. A store that can lose an
acknowledged write gives back a consumed flow, so a captured response replays until expiry; give the flow
store the durability of the credential store.

**Proof.** `authtest/flowtest` checks round-trip, one winner under concurrency, the expiry boundaries,
held ids, that another kind leaves a flow usable, zero-`now` refusal, byte comparison and the size floors,
with instants far from the wall clock and every raced method run through the seam or declared atomic.
Its mutant stores (a get-then-delete `Take`, a `Take` that ignores expiry or kind, a `Put` that overwrites
or accepts a consumed id, a zero `now` accepted, case-folded ids, a store clock) must each fail. The
package tests cover `TakeFirst` and the id grammar, every package that takes a client's flow id tests that
an application id makes no store call, and `ValidFlowID` is fuzzed.

### 6.3 `audit`: the events the primitives emit

`audit` is the closed event vocabulary, the `Logger` every emitting primitive requires, the explicit
`Discard` and a `log/slog` adapter. It never stores, buffers, retries or enriches an event, never
sees an `http.Request`, and has no free-form field a credential could be put into.

```go
type Logger interface {
	// Log records e. It is safe for concurrent use. ctx carries the caller's values and no
	// cancellation or deadline: the logger sets its own. An error fails the emitting call.
	Log(ctx context.Context, e Event) error
}

func Discard() Logger                   // records nothing, never fails
func Require(l Logger) error            // refuses nil, a typed nil included
func Record(ctx context.Context, l Logger, e Event) error // detaches ctx; failures are ErrNotRecorded
var ErrNotRecorded = errors.New("audit: event not recorded") // not a verification sentinel

func CredentialRef(credentialID []byte) string // base64url of the first 16 bytes of SHA-256

func NewSlog(l *slog.Logger) (*Slog, error) // refuses nil and a handler not enabled at Info
func (s *Slog) Log(ctx context.Context, e Event) error
func (s *Slog) Dropped() uint64 // events the handler's level dropped

type Event interface { // implemented only here
	Kind() Kind      // stable snake_case name
	Refusal() bool   // warning level
	sealed()
}
type Kind string     // NoKind is the zero value and is never emitted
type Reason string   // a closed set; NoReason is not a cause
```

The reasons are `malformed`, `unknown`, `not_active`, `expired`, `idle`, `used`,
`credential_changed`, `mint_raced`, `not_admitted`, `factor_required`, `locked`, `replayed`, `flow`,
`binding`, `signature`, `claims`, `provider`, `input`, `subject`, `origin`, `fetch_site` and
`too_many_failures`.

Each event is an exported struct passed by value, and its kind is the snake_case of its name. The
refusals log at warning, the rest at info.

| Event                                                          | Fields                                                         |
| -------------------------------------------------------------- | -------------------------------------------------------------- |
| `SessionMinted`                                                | `Subject`, `Family`, `Replaced`, `Methods`                     |
| `SessionRefused`                                               | `Family`, `Reason`                                             |
| `SessionRefreshed`                                             | `Subject`, `Family`, `Generation`, `Replayed`                  |
| `SessionReuseDetected`, `SessionRevoked`                       | `Subject`, `Family`                                            |
| `SessionReauthenticated`                                       | `Subject`, `Family`, `Methods`                                 |
| `SubjectSessionsRevoked`, `SubjectSessionsPurged`              | `Subject`; revoked also `Kept`, `Count`                        |
| `TokenIssued`, `TokenConsumed`, `TokenRefused`                 | `Purpose`, `Subject`; refused: `Purpose`, `Reason`             |
| `AttemptsExceeded`                                             | `Budget`, `Scope`, `Decision`                                  |
| `PasswordRefused`                                              | `Decision`, `Matched`                                          |
| `PasswordSucceeded`, `StepUpMarked`, `StepUpLifted`            | none                                                           |
| `TOTPEnrolled`, `TOTPConfirmed`, `TOTPVerified`, `TOTPRemoved` | `Subject`                                                      |
| `TOTPRefused`, `TOTPDisabled`, `RecoveryRefused`               | `Subject`, `Reason`                                            |
| `RecoveryGenerated`, `RecoveryUsed`, `RecoveryRemoved`         | `Subject`; generated: `Count`; used: `Remaining`               |
| `ChallengeStarted`, `ChallengeCompleted`                       | `Subject`, `Class`, `Action`; completed also `Methods`         |
| `ChallengeRefused`                                             | `Subject`, `Class`, `Reason`                                   |
| `PasskeyRegistered`                                            | `Subject`, `CredentialRef`, `UserVerified`                     |
| `PasskeySignedIn`, `SecondFactorVerified`                      | `Subject`, `CredentialRef`, `UserVerified`, `CounterRegressed` |
| `WebAuthnRefused`                                              | `Purpose`, `Subject`, `Reason`                                 |
| `PasskeyCloneSuspected`                                        | `Subject`, `CredentialRef`, `New`                              |
| `FederationStarted`, `FederationVerified`                      | `Provider`, `Purpose`                                          |
| `FederationRefused`                                            | `Provider`, `Reason`                                           |
| `RequestRefused`                                               | `Reason`                                                       |

`CounterRegressed` says a backup-eligible credential's counter did not advance past a non-zero
stored one (WebAuthn Level 3 section 7.2): not acted on, and a signal an operator can read. The
`log/slog` adapter writes the kind as the message and as `event`, and each non-empty field under its
snake_case name (`credential_ref`, `user_verified`, `counter_regressed`, and so on), `methods` as
`[]string`, booleans and integers always. These names are a contract, because alerting is built on
them. An event names a credential by `CredentialRef` and never by its id, which would link a log line
to one person's authenticator (OWASP ASVS 16.2.5). A family id is logged as it is: no operation
accepts it as proof of anything. Password events carry no identifier, since it is an address.

#### Rules for emitters and loggers

1. The logger is a required constructor argument, checked with `Require`; no events is `Discard()`,
   by name. Optional wiring must not decide whether security events exist.
2. Events go through `Record`, and a failure fails the call. The context is detached, so a caller who
   disconnects cannot erase the event of a guess; a logger without its own deadline can therefore
   hang the call.
3. Removal of access is written first and stands. A revocation, purge, disable or one-time spend is
   written before its event, and on a store that commits on its own it is done whatever the call
   returns. A revocation, purge or disable in the caller's transaction is committed by the caller:
   `ErrNotRecorded` is no reason to roll it back. A spend that rides the caller's transaction with the
   change it authorises rolls back with it: nothing was granted or changed, so this fails closed, and
   a unit such as a password reset is never kept in part.
4. A grant is not handed out. When its event fails, the caller gets no token, secret or verified
   fact. A minted, re-authenticated or restamped family is revoked (a family being replaced stays
   live); a refresh is not activated and the presented token stays current, because a sink outage
   must not sign out everyone who refreshed; an issued token's plaintext is discarded; a started
   challenge is consumed; a consumed token, challenge or spent code stays spent as rule 3 says; a TOTP
   confirmation stands, since undoing it would leave no factor or restore a replaced secret;
   registration, `PasswordGuard.Succeeded` and `Lift` log before the write, so nothing is written;
   an assertion or a federation returns nothing.
5. A refusal stays a refusal: it matches its sentinel and typed error and also `ErrNotRecorded`, so an
   outage changes no answer and a clone report is not lost. A verification failure matches exactly
   one verification sentinel; only `ErrNotRecorded` is joined to it, and an error matching only
   `ErrNotRecorded` is an infrastructure failure. A call that answers with a value returns the zero
   value and the error.
6. A dropped level is not a failure: the adapter asks `Enabled` first and counts drops, because a
   level change must not stop every sign-in. An error from `Handle` does fail the call, and `NewSlog`
   refuses a handler that starts disabled at info.
7. Events carry no token, digest, key, signature, code, address, email, username, claim, session
   attribute or password. A slice handed to an event is an unmodified copy.
8. Request facts (address, user agent, request id) are put on `ctx` by the application and read by its
   logger.
9. The vocabulary grows in minor releases, so a logger that switches on types keeps a default arm.

Persisted formats and atomic store methods: none. Depends on the standard library, `amr` and
`internal/verdicts`.

Deliberately out: an asynchronous or batching logger (a queue makes its own loss decision), tamper
evidence and retention (the sink's). Residuals: the adapter cannot stop an email used as a subject or
attributes added with `slog.With` (`ReplaceAttr` redacts); a failing sink blocks sign-in and a
hanging one holds the request; a `CredentialRef` can be matched against stored ids by whoever holds
them; anonymous refusals are logged at the rate requests arrive, bounded by the request limit.

Proof: constructor tests refuse a typed nil; reflection asserts that every event field is a string,
`Reason`, integer, bool or `[]amr.Method` and that kinds are unique; a golden test fixes the
attribute names; and every emitting package proves that a cancelled request still records, that a
failed log keeps a removal and a refusal and hands out no grant, and that a spend inside a caller's
transaction is undone with it. Nothing here parses input, so there is no fuzz target.

### 6.4 `keyring`: one ring of keys, a subkey per use

`keyring` makes every keyed digest and every sealed value in the library, each use under a
subkey of its own, and holds the `Secret` type for values that grant access. It never reads
a file or an environment variable, never stores anything, and never exports a subkey or a
master secret.

```go
package keyring

type State uint8

const (
	StateUnset State = iota // refused by New
	Active                  // makes digests and seals; exactly one per ring
	VerifyOnly              // only verifies and opens
)

type Key struct {
	ID     string // required: 1 to 32 of letters, digits, '.', '_', '-'
	Secret Secret // required: NewSecret over at least 32 random bytes
	State  State  // required
}

// Ring holds one to four keys, is immutable and is safe for concurrent use.
type Ring struct{ /* unexported */ }

func New(keys ...Key) (*Ring, error)

// Purpose selects a subkey: 1 to 64 lowercase letters, digits, '.', '-', '_',
// starting with a letter.
type Purpose string

type Digest []byte // version, key id, HMAC-SHA-256 tag
type Sealed []byte // version, key id, nonce, XChaCha20-Poly1305 ciphertext

func (d Digest) KeyID() (string, bool)
func (d Digest) Tag() []byte
func (d Digest) Equal(o Digest) bool // constant time; false unless both well formed
func (s Sealed) KeyID() (string, bool)

func (r *Ring) Digest(p Purpose, msg []byte) (Digest, error)
// Candidates returns one digest per key, the active one first.
func (r *Ring) Candidates(p Purpose, msg []byte) ([]Digest, error)
func (r *Ring) Verify(p Purpose, msg []byte, d Digest) bool
func (r *Ring) VerifyTag(p Purpose, keyID string, msg, tag []byte) bool
func (r *Ring) ActiveID() string
func (r *Ring) Seal(p Purpose, aad, plaintext []byte) (Sealed, error)
func (r *Ring) Open(p Purpose, aad []byte, s Sealed) ([]byte, error)

var ErrOpen = errors.New("keyring: cannot open")

// Frame is the module's only canonical encoding: each part behind its 4-byte
// big-endian length.
func Frame(parts ...[]byte) []byte

// Secret prints, logs and marshals as "[redacted]" and is not comparable.
type Secret struct{ /* unexported */ }

func NewSecret(v string) Secret
func (s Secret) Reveal() string // the only way to read it
func (s Secret) IsZero() bool   // true exactly when Reveal returns ""
```

`Secret` also implements `fmt.Formatter`, `fmt.Stringer`, `fmt.GoStringer`,
`slog.LogValuer` and `json.Marshaler`; `Ring` has a `Format` method that prints ids and
states only.

#### Rules

1. **`New` refuses a ring that could not rotate or protect anything**: no key or more than
   four; a state other than `Active` or `VerifyOnly`; not exactly one `Active` key; an id
   outside its grammar or used twice; a secret under 32 bytes, used by two keys, or with
   fewer than 8 distinct byte values. The error names the key id and the rule, never the
   secret. Of an id of 32 bytes or more, the length a secret has at least, it states the
   length only: that may be a secret in the wrong field, and an error goes to a log. Two ids
   with one secret would rotate nothing. The distinct-values rule is a
   tripwire for a placeholder, not a measure of entropy: a secret comes from a
   cryptographic random source, because HKDF is not a password KDF and a typed phrase makes
   every digest and sealed value guessable from a leaked database.
2. **Everything unusable refuses.** A nil or zero `Ring`, and a purpose outside its grammar
   (the empty one included), give an error from `Digest`, `Candidates` and `Seal`, `false`
   from `Verify` and `VerifyTag`, `ErrOpen` from `Open`, and `""` from `ActiveID` on a nil
   or zero ring. No subkey is derived for a bad purpose, which keeps the derivation string
   unambiguous.
3. **`Seal` and `Open` refuse empty associated data.** A value sealed for no owner can be
   moved to any row.
4. **An absent value matches nothing.** `NewSecret("")` is absent like a zero `Secret`, so
   an empty configuration value never passes a required check. A nil or malformed `Digest`
   equals nothing, itself included, so an empty column never matches an empty value.
5. **A secret is never printed or encoded.** `Secret` reaches its value through a pointer,
   since `fmt` cannot call methods on an unexported field, and holds a non-comparable field,
   so `==` does not compile. `Ring` reaches key material only through something `fmt` never
   follows (a pointer to a pointer, or a function), because a verb that does not fit a value
   makes `fmt` follow one pointer. `Key.Secret` is a `Secret`, so a logged configuration
   stays redacted. This covers printing and encoding only: `Reveal`, a debugger and a heap
   dump see the value, and Go offers no reliable erasure.
6. **One subkey per kind and purpose.** HKDF-SHA-256, no salt, info
   `go-auth/keyring/v1/<kind>/<purpose>`, kind `mac` or `seal`. A digest for one purpose
   says nothing about another, and no MAC key is an encryption key. The tag is not
   truncated. A seal uses a random 192-bit nonce and authenticates
   `Frame(purpose, key id, aad)`; an empty plaintext is allowed.
7. **`ErrOpen` is one answer** to an unknown key id, a malformed value, another version,
   purpose, owner or key, and a flipped bit. For a value the application read from its own
   store it is a configuration or integrity fault, never a wrong credential. The AEAD does
   not commit to its key; the keys are independent random values and the key id is
   authenticated, so this opens nothing here.

#### Purposes

One purpose per use. Library purposes begin with a package name; an application's begin
with `app.`, so the two never meet.

| Purpose                                                   | Kind   | Message or associated data                              |
| --------------------------------------------------------- | ------ | ------------------------------------------------------- |
| `session.token`                                           | digest | the token string's bytes, as presented                  |
| `session.fingerprint`                                     | digest | the subject's credential inputs, framed (see `session`) |
| `session.successor`, `session.attrs`, `session.confirm`   | seal   | associated data framed by `session`                     |
| `token.<name>`                                            | digest | the token string's bytes, prefix included               |
| `attempt.limit.<name>`                                    | digest | `Frame(parts...)`; `<name>` at most 48 characters       |
| `attempt.guard.<name>.pair`, `.ident`, `.narrow`, `.wide` | digest | `Frame(parts...)`; `<name>` at most 40 characters       |
| `totp.secret`                                             | seal   | associated data framed by `totp`                        |
| `recovery.code`                                           | digest | `Frame(subject, normalised code)`                       |
| `challenge.token`                                         | digest | the hand-off token string's bytes                       |
| `jwtx.<family>`                                           | digest | the JWS signing input                                   |

#### Persisted formats

```
Digest   0x01 | n (1 byte) | key id (n bytes) | tag (32 bytes)
Sealed   0x01 | n (1 byte) | key id (n bytes) | nonce (24) | ciphertext | tag (16)
```

A parser requires the version, `n` from 1 to 32, a key id inside its grammar and, for a
digest, an exact total length. A digest is at most 66 bytes. A digest column is binary and
compares as bytes, never as text under a collation. One column therefore holds version, key
id and value, and `KeyID` finds the rows under an old key without any key.

#### Rotation, rollback and loss

1. **Two phases.** Ship the new key as `VerifyOnly` to every instance, then make it
   `Active` and the old one `VerifyOnly`. Promoting first lets an instance on the old ring
   meet a key it does not have. It cannot judge what was made under it: where the value names
   its key the packages answer an infrastructure failure, never a refusal, except `jwtx`, which
   refuses a token under a `kid` it lacks as `ErrInvalidToken`; a presented secret names none,
   so `session`, `token`, `challenge` and `recovery` refuse it like an unknown one and spend
   nothing, and a sign-out there ends nothing.
   So a key reaches every instance before any instance writes under it.
2. Rolling back from phase 2 to phase 1 is safe. Rolling back to a ring without the new key
   refuses or fails everything made under it, and `token.Import` does not see there that it
   moved a secret before (§6.6, rule 8).
3. **Dropping an old key ends everything still made under it.** A digest cannot be re-made,
   so wait out the longest lifetime that uses it. A sealed value can: `Open`, `Seal`, then
   compare-and-swap on the old bytes, for every row whose `KeyID` is not `ActiveID()`.
   Recovery sheets have no lifetime, so their owners regenerate them first. **Retiring a key
   early ends reuse detection for the tokens rotated under it**: a session that refreshes goes
   on under the new key, but its old rows are found by no digest any more, so a stolen one is
   refused and ends nothing. Wait out the longest session after the last instance promoted.
4. **A compromised key is removed at once**, with no `VerifyOnly` phase: whoever holds it
   and can write the database can forge digests. Its sealed values are treated as read.
5. Losing every key ends every session, voids tokens, budgets, recovery sheets and sealed
   authenticator secrets. Passwords and passkeys do not depend on it. Back the secret up
   with the database, and keep the two apart.
6. **One ring per deployment.** Nothing in a subkey names the deployment, so two
   environments that share a secret accept each other's digests.

A ring is immutable: a change of keys is a restart.

No store, no audit events (the ring holds no subject). Dependencies: the standard library
and `golang.org/x/crypto/chacha20poly1305`; of this module only `internal/verdicts`.

**Out:** key loading, generation and storage (the application passes bytes); a KMS or
hardware interface (the ring needs the master bytes); bulk re-sealing (the library does not
know the application's rows); asymmetric keys (`jwtx` holds its own); a deployment label in
the derivation (one ring per deployment covers it).

**Proof.** Known-answer vectors pin both formats. Named tests cover every `New` refusal,
purposes that never cross, a wrong purpose, owner or key, every bit flip and truncation, a
swapped key id, a two-phase rotation, an empty digest, secret and associated data, `Frame`
part boundaries, and printing: `Secret`, `Key` and `Ring`, bare and nested, under every
`fmt` verb, `slog` and JSON. Fuzz targets: `Open` and the two `KeyID` parsers.

### 6.5 `hash`: password hashing

`hash` turns a password into a stored string and checks a password against one, under one policy value
built at start-up: argon2id is written, bcrypt is read so that existing rows keep working. It never
stores, looks up or changes anything, never applies a lockout or counts an attempt, never rewrites a
stored string by itself, and never decides which minimum length a subject needs.

#### Surface

```go
package hash

type Argon2id struct { // cost of the strings Hash writes; all required
	MemoryKiB uint32 // 19456 to 1048576
	Time      uint32 // 2 to 10
	Threads   uint8  // 1 to 16, a constant of the deployment
}

func RecommendedArgon2id() Argon2id // m=19456 KiB, t=2, p=1

type BcryptImport struct{ /* unexported */ } // zero value refused
func NoBcrypt() BcryptImport
func ImportBcrypt(dummyCost int) BcryptImport // verifies up to cost 15; dummyCost 4 to 15

type OtherParams struct{ /* unexported */ } // other argon2id sets stored strings use; zero refused
func NoOtherParams() OtherParams
func StoredAlso(sets ...Argon2id) OtherParams // 1 to 3 sets

type Blocklist interface {
	// Blocked is asked when a password is set, never at sign-in. It must not keep or log password.
	Blocked(ctx context.Context, password []byte, words []string) (bool, error)
}

func NoBlocklist() Blocklist

type Config struct { // every field required
	Params             Argon2id
	MaxStoredMemoryKiB uint32 // Params.MemoryKiB to 1048576: a stored string asking for more is not run
	Bcrypt             BcryptImport
	Other              OtherParams
	Blocklist          Blocklist
	MaxBytes           int // 256 to 4096: longer input is refused unhashed
	Concurrency        int // at least 1: calls running a KDF at once
}

type Policy struct{ /* unexported */ } // the only way to hash or verify

func New(cfg Config) (*Policy, error)

type NewPassword struct {
	Password []byte
	MinRunes int      // required, 8 to MaxBytes: the floor for this account
	Words    []string // words of this account, handed to the Blocklist
}

type Result struct {
	NeedsRehash bool
	NewEncoded  string // set iff NeedsRehash; write by compare-and-swap on the string verified
}

func (p *Policy) Check(ctx context.Context, np NewPassword) error
func (p *Policy) Hash(ctx context.Context, np NewPassword) (string, error) // Check, then argon2id
func (p *Policy) Verify(ctx context.Context, password []byte, encoded string) (Result, error)
func (p *Policy) Equalise(ctx context.Context, password []byte) error // Verify's work, ErrMismatch
func (p *Policy) ValidateImported(encoded string) error            // runs no KDF

// RejectedError carries the reason a person must be told; it matches ErrRejected.
type RejectedError struct {
	Reason             Rejection // RejectionUnset, TooShort, TooLong, ContainsNUL, Blocklisted
	MinRunes, MaxBytes int
}

var (
	ErrMismatch    = errors.New("hash: mismatch")             // every refusal of Verify and Equalise
	ErrRejected    = errors.New("hash: password rejected")    // Check
	ErrUnsupported = errors.New("hash: unsupported encoding") // ValidateImported
)
```

`New` refuses a parameter outside its bounds, a zero `BcryptImport` or `OtherParams`, a set the parser
would refuse or whose `m`, `t`, `p` equal those of `Params` or of another set, and a nil `Blocklist`.
A nil or zero `Policy` errors and runs nothing. One `Policy` per process, because the concurrency bound
is per value. `MaxBytes` starts at 256 because 64 characters must be accepted (NIST SP 800-63B-4
3.1.1.2), which in UTF-8 can take 256 bytes.

`Verify` and `Equalise` answer every refusal with `ErrMismatch`: wrong, empty or over-long password,
unreadable stored string, none at all. A context ended while waiting for a slot or before the first run,
and a `Blocklist` error, are infrastructure failures (the context error stays findable with
`errors.Is`); a `MinRunes` out of range is a plain error. No error text holds the password or the string.

**`Check`**, first refusal winning: over `MaxBytes` bytes; holds a NUL (bcrypt and many clients treat it
as an end or a repeat); fewer than `MinRunes` code points (an invalid byte counts as one); blocklisted.
No composition rules. The blocklist compares the whole password, and `Words` is how the account's name
and address reach it. `Check` finishes before `Hash` takes a concurrency slot, so a blocklist service
outage cannot stop sign-ins. NIST asks 15 characters where the password is the only factor and 8 where
it is one of two: the application passes `MinRunes`, and on dropping a last second factor checks the
length at the next password sign-in, the only time the password is in hand.

#### Stored formats

| Written by           | Exact form                                                                                                                     |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `Hash`, `NewEncoded` | `$argon2id$v=19$m=<m>,t=<t>,p=<p>$<salt>$<tag>`: 16 random salt bytes, 32-byte tag, unpadded standard base64, no leading zeros |
| imported only        | `$2a$`, `$2b$` or `$2y$`, two-digit cost, `$`, 53 characters of `./A-Za-z0-9` (60 bytes)                                       |

`Verify` reads only these forms. argon2id: at most 255 bytes; `v=19`; `m`, `t`, `p` in that order and no
other, digits only, within their types; `p` 1 to 16, `t` 1 to 10, `m` from `8*p` to
`MaxStoredMemoryKiB`; salt 8 to 64 bytes, tag 16 to 64 bytes; strict unpadded base64 with CR and LF
refused first (Go's decoder skips them). bcrypt: cost 04 to 15, and the two unused bits of the last
character zero (bcrypt compares the tag as text, so no password matches a tag with one set). Anything
else is unreadable: no KDF runs with its parameters, the answer is that of a wrong password, and
`ValidateImported` is how an operator finds it. The tag is compared in constant time. The parser is strict because `argon2` panics on a zero
tag length, a large `m` is gigabytes for one call, and `bcrypt` accepts unknown prefixes and trailing
bytes. The verify bounds sit far below the `Params` bounds so a weak import verifies once and is
rewritten. Strings are unkeyed: no key id, no rotation.

`NeedsRehash` is true for every bcrypt match (the NUL case below excepted) and for an argon2id match
whose `m`, `t`, `p`, salt or tag length differs from what `Hash` writes, in either direction: rewriting
only upward would leave stronger rows costing more for good. An operator who wants them kept raises
`Params`.

**Rollback and parameter changes ship in two releases.** A binary that cannot read an algorithm cannot
sign those subjects in. Moving from another writer: first verify with `Policy` while still setting with
the old writer and writing no `NewEncoded`; then set with `Hash` and write rehashes. Changing
parameters or `MaxBytes`: first raise `MaxStoredMemoryKiB` and `MaxBytes` (still accepting only the old
password length); then change `Params`, list the old set in `StoredAlso` and accept longer passwords.
Going back one release is safe, two is not. A dormant account keeps its old string; a set stays listed
until no string uses it or the operator accepts that those accounts are tellable by time. Lowering
`MaxStoredMemoryKiB` below what a stored string needs, or moving to `NoBcrypt` with bcrypt strings left,
locks the owners of those strings out; `ValidateImported` over the column finds them first. Lowering
`MaxBytes` locks out longer passwords, and nothing stored shows whose.

#### Work and time

**The KDF runs a call makes depend on the stored string and the input length, never on whether the
password matches**, or a right guess is told apart by time past a sign-in ceiling and on a refused
account. One attempt has fixed places: one argon2id run at `Params`, one per `StoredAlso` set, and under
`ImportBcrypt` one bcrypt run at `dummyCost`. Each is filled once. A stored string takes its place, the
rest run dummies, except that the `Params` place hashes the real password under a fresh salt when the
stored string is elsewhere (which is also how `NewEncoded` is made). An argon2id string at no listed set
costs one run more. An empty or over-long password runs nothing, for every string alike.

- Every bcrypt run gets the first 72 bytes, and a longer password never matches a bcrypt string however
  the run ended (CVE-2025-22228 class). A writer that truncated at 72 leaves strings whose owners reset.
- Input to which bcrypt gives the key of a shorter input never matches a bcrypt string: bcrypt puts a NUL
  after its input and repeats the whole to 72 bytes, so the password, a NUL and the password again has the
  key of the password, and NUL bytes alone have the key of the empty password. One input at most matches a
  bcrypt string, and none matches the string of an empty password.
- A bcrypt match on input holding a NUL reports no rehash: `Check` would refuse to set that password.
- One concurrency slot covers a whole call, its runs one after another. A length refusal takes none. The
  context is checked after the slot and before the first run.

Equal cost covers: unknown identifier, no password, unreadable string, current argon2id, listed set,
bcrypt at `dummyCost`. It does not cover a string no place matches (other argon2id parameters or
lengths, another bcrypt cost) until it is rewritten, nor the application's own work around the call.

#### The application's two writes

The package declares no store and calls none. The password string and version sit on the subject's own
row and take two atomic writes, each judged by the affected-row count:

| Write                                     | Guarantee                                                                                                                  |
| ----------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| rehash                                    | compare-and-swap on the verified string; changes the string and nothing else                                               |
| set, change, reset, invalidation, removal | compare-and-swap on the password version, raising it by one; the subject's credential epoch (`amr`) rises in the same unit |

A store without transactions does each as one script. `authtest/hashtest` races them:

```go
type Store interface {
	Add(ctx context.Context, subject string) error // no password, version 0
	Read(ctx context.Context, subject string) (encoded string, version uint64, err error) // "" is none
	// Write sets encoded ("" removes) and raises the version, only while the version is version.
	Write(ctx context.Context, subject string, version uint64, encoded string) (bool, error)
	// Swap replaces old with new and changes nothing else; "" is never old.
	Swap(ctx context.Context, subject, old, new string) (bool, error)
}
```

#### Orders the application keeps

The numbered sign-in order with its budgets is `attempt`'s. After a match it runs: invalidation check,
account checks, `Succeeded`, rehash, second factor, mint. `Succeeded` resets budgets, so it waits until
the sign-in is not refused.

**Signing in.**

1. Read the session fingerprint first, then string and version in one read, so a change landing after the
   fingerprint refuses the mint.
2. Call `Verify`; call `Equalise` for an unknown identifier, a subject with no password, and past the
   budget's `Stop` (`Closed`), where the stored string is never compared: one answer at one cost whatever
   the counters say. `Stop` bounds guesses, not work; the request limiter and source budgets bound work.
   A `Blocked` attempt is answered before the lookup and runs neither.
3. An invalidated password is answered and counted exactly as `ErrMismatch`, at every decision: no
   `Succeeded`, sources charged, no step-up mail flagged, no rehash. Anything else confirms a leak.
4. Apply every other account refusal only after a match: before it, the refusal tells a stranger the
   account exists. An account whose address is not verified is answered as a mismatch after one too: a
   stranger may have set its password at a sign-up.
5. Write `NewEncoded` after 3, 4 and `Succeeded` and before any second factor, while the password is in
   hand. Past the sign-in ceiling write nothing: a write there happens only for a right password.
6. The rehash fails closed. Unless one row changed with no error, read string and version again, outside
   any failed transaction; continue only if the read succeeds, the version is the one verified, the
   string is unchanged or `Verify` accepts the new one, and the account checks pass. A failed write on an
   unchanged row denies nobody; a reset that raced it does. No loop.
7. The session proof is `amr.PasswordVersion(v)` of the row the sign-in continued on. The version rises
   on every set, change, reset, invalidation and removal, never on a rehash, and never restarts: a
   repeated value would revive an old fingerprint. The credential epoch rises with it, so that an earlier
   credential set never matches again when a revoke is late or lost. After a restore from backup, revoke
   every session. An application not using `session` compares the version again when it issues one.

**Setting, changing, removing.**

8. A signed-in person proves first, or a stolen session adds a way in that outlives it. With a current
   password, verify it under an `attempt.Limiter` keyed on the subject, hit before the compare and apart
   from the sign-in budgets; a holder of a second factor proves that too. Without one, a sign-in is no
   proof, however recent: the proof is a passkey assertion that verified the user (`challenge`), or the
   mailed single-use link of the reset path, which sets a first password and never creates or removes a
   factor.
9. Hash outside any transaction.
10. In one transaction: invalidate reset tokens and every token the change makes stale, write string and
    next version predicated on the `v` read before the proof, raise the epoch, end other sessions; then
    re-stamp the acting one. No row changed refuses the whole change. The predicate is the version
    because a sign-in may rehash meanwhile. Split stores: invalidate, write, revoke; the write's commit
    records the revoke as owed, which is retried until acknowledged and runs before any further change,
    and the change is not reported done before it. Every error fails the request.
11. An operator's set, change or removal follows rule 10: a surviving link or session keeps an intruder.
12. After a set, change, removal or reset, tell the subject at an address on record.

**Resetting.** It also serves an account that has no password: it sets one, and never creates or removes a
factor.

13. Reset needs a token store with `Finder`. Check the token unspent, then read `v`, before `Hash`: a bad
    token costs no KDF, and the subject gives `MinRunes` and `Words`.
14. `Hash` outside any transaction; a refused password leaves the link working.
15. In one transaction: lock the account row first, as every credential change does, so a reset and a
    change cannot deadlock; consume (one caller wins), invalidate other reset tokens, write predicated on
    `v`, raise the epoch, revoke sessions. No row changed means a change landed first: error. Any error
    undoes all.
16. Split stores: consume, invalidate, write predicated on `v`, revoke, the owed revoke recorded as in
    rule 10. Any error, or no row changed, fails the request. A crash before the write leaves dead links
    and the old password.

**Registration and import.**

17. Where an existing address is answered like a new one, both build `NewPassword` from the request alone
    and both call `Hash`, the existing one discarding the string: a floor or word from the stored account
    would name it, and `Equalise` does not cost what `Hash` does. An attempt budget stands in front.
18. An import calls `ValidateImported` on every string. `Verify` and rehash never apply `Check`.

#### Audit, dependencies

No events: the package holds no subject; the application records sign-in failures and password changes.
It imports the standard library and `golang.org/x/crypto` (`argon2`, `bcrypt`); of this module only
`internal/verdicts`.

#### Out, and residuals

Out: scrypt and PBKDF2 importers (no population needs them); a pepper or keyed pre-hash (its loss voids
every password, and pre-hashing another system's hash invites shucking); Unicode normalisation (the
bytes given are the bytes hashed; adding it later changes which bytes existing strings were made from,
so an application that normalises does so from its first password); a compromised-password service (a
`Blocklist` the application writes); exporting the salt (nothing needs it).

Residuals: the equal-cost limits above; `Concurrency` times `MaxStoredMemoryKiB` is the least memory
hostile rows can claim; waiting callers are unbounded, so requests carry deadlines and sit behind a
budget; whoever writes the stored string sets the password; a bcrypt string made from the form
password, NUL, password is matched by the single password alone, not by the longer form; a sign-in
past the ceiling does not rehash.

#### How it is proven

The package records every KDF run (algorithm, parameters, input length), and tests compare the records
across right and wrong passwords and account kinds; duration tests, run in a CI step without the race
detector, compare medians across account kinds and `Verify` against `Equalise`. Hostile parameters,
forms and base64 are refused without running, golden strings come from other implementations, and the
parser and `Check` are fuzzed. The rehash order is a compiled sample raced in the package's tests.
The mutant stores of `authtest/hashtest` (read-then-write `Swap` or `Write`, a `Swap` ignoring the old
string or raising the version, a restarting version) must fail it; `sqlstore` brings its run on SQLite
and Postgres. The rules of the application (invalidation, check order, `Closed`, fresh proof, reset
races, the decoy, the epoch) are named tests of the complete example.

### 6.6 `token`: one-time secrets

`token` issues the secrets behind password reset, address verification, invitations and
similar links, returns each plaintext once, and hands a store only their keyed digests
(F-05). It never looks up or changes an account, never sends a message and never performs
the action a token permits.

```go
package token

type Purpose string // 1 to 48 lowercase letters, digits, '.', '-', '_', letter first

type Older uint8

const (
	OlderUnset  Older = iota // refused
	RevokeOlder              // each Issue leaves one live token per subject
	KeepOlder                // tokens live beside each other
)

type Config struct {
	Ring    *keyring.Ring // required
	Audit   audit.Logger  // required
	Purpose Purpose       // required
	TTL     time.Duration // required, 1 minute to 30 days
	Older   Older         // required
	Prefix  string        // at most 32 of letters, digits, '_', '-'; "" is none
}

type Record struct {
	Digest    keyring.Digest
	Purpose   Purpose
	Subject   string
	Binding   []byte // application bytes bound to the token, at most 1 KiB
	IssuedAt  time.Time
	ExpiresAt time.Time
	UsedAt    time.Time // zero while unused
}

type Store interface {
	Insert(ctx context.Context, r Record, now time.Time) error
	Replace(ctx context.Context, r Record, now time.Time) error
	Consume(ctx context.Context, p Purpose, digests []keyring.Digest, now time.Time) (Record, error)
	Invalidate(ctx context.Context, p Purpose, subject string, now time.Time) (int, error)
}

type Importer interface {
	Import(ctx context.Context, r Record, digests []keyring.Digest, now time.Time) error
}

type Finder interface {
	Find(ctx context.Context, p Purpose, digests []keyring.Digest, now time.Time) (Record, error)
}

type Manager struct{ /* one purpose */ }

func New(cfg Config) (*Manager, error)

func (m *Manager) Issue(ctx context.Context, st Store, req IssueRequest, now time.Time) (Issued, error)
func (m *Manager) Consume(ctx context.Context, st Store, t keyring.Secret, now time.Time) (Grant, error)
func (m *Manager) Check(ctx context.Context, f Finder, t keyring.Secret, now time.Time) (Grant, error)
func (m *Manager) Invalidate(ctx context.Context, st Store, subject string, now time.Time) (int, error)
// Import moves a secret the application still holds in plaintext into the store, once.
func (m *Manager) Import(ctx context.Context, st Importer, req ImportRequest, now time.Time) error

type Grant struct {
	Subject  string
	Binding  []byte
	IssuedAt time.Time
}

var ErrInvalidToken = errors.New("token: invalid token")
```

`IssueRequest` carries a subject and a binding and `Issued` the plaintext, as a
`keyring.Secret`, with its expiry. `ImportRequest` carries the secret, subject, binding and
both instants: issued before expiry, expiry after now and at most 30 days after it.

#### Behaviour

1. **Required means required.** Every `Config` field but `Prefix` has no default; a zero
   `Older` is refused, so whether a new link kills the last one is a written choice. A nil
   or zero `Manager` refuses every call.
2. **Refused before the store is called**, with a plain error: a zero `now` (every expired
   token would pass as live, and a `used_at` of zero spends nothing), and in `Issue`,
   `Import` and `Invalidate` a subject that is empty, over 255 bytes, not valid UTF-8 or
   holding a NUL. An invalidation of nobody would report success and leave the links alive;
   PostgreSQL text refuses what SQLite accepts, and one rule keeps a database movable. An
   over-long binding is refused the same way.
3. **The token** is `Prefix` followed by 32 random bytes in unpadded base64url. The digest
   covers the whole string under `token.<Purpose>`, so a reset token is never a
   verification token, even in one table. A keyed digest permits no precomputation; a
   password KDF on a random value would only be a denial-of-service lever.
4. **A presented token** is digested only if it is 22 to 256 printable ASCII bytes other
   than the space (0x21 to 0x7E), starting with `Prefix`; anything else is
   `ErrInvalidToken` without a store call. The bound is wider than what `Issue` mints so
   that imported secrets verify; 22 is the shortest spelling of 128 bits.
5. **`Issue`** calls `Replace` or `Insert` as `Older` says, then logs, and returns the
   plaintext only if both succeed.
6. **`Consume` and `Check`** compute one digest per ring key and require the returned record
   to carry one of them, this purpose, a non-empty subject, a non-zero `IssuedAt` and an
   unexpired `ExpiresAt` (`Check` also an unused record). A record that fails is a store
   fault, never a pass. Unknown, used and expired are one answer, because the difference
   tells a stranger that a link existed. **A secret with more than one live record is
   refused the same way**: a faulty move can leave two, for two subjects, and picking one
   would let the holder into an account that may not be theirs (a confused deputy, CWE-441).
   A refused `Consume` spends them all, so none is granted later, when the others are gone;
   in a caller's transaction that lasts only if the caller commits.
7. **Events go through `audit.Record`**, which detaches the context. A grant whose event
   cannot be recorded is not handed out: the error matches `audit.ErrNotRecorded` and no
   sentinel of this package. On a store that commits on its own, a consumed token stays
   spent, and so do the links `RevokeOlder` spent. A spend that rides the caller's
   transaction rolls back with it: nothing was granted and nothing changed. A refusal stays
   a refusal, matching `ErrInvalidToken` and also `audit.ErrNotRecorded`, so a broken sink
   changes no answer. A transaction can still roll back after `token_consumed`: the event
   says the token was accepted, not that the action committed. An error of the store that
   carries a sentinel of any package but `store.ErrNotFound` is kept as text only, so a
   revocation that failed never reads as one that stands. From `Import`,
   `store.ErrDuplicate` is an answer, unless another sentinel is beside it.
8. **`Import`** applies the presented-string rule, digests under every ring key and hands all
   the digests to the store, which refuses if any is held, spent or not. A digest names its
   key, so a second run after a rotation would otherwise revive a spent secret. It logs
   nothing. **No ring key is removed while a moved secret's plaintext source can still be
   read again.** **Residual:** an instance whose ring lacks the key of the first import does
   not see it, and a second import there lets a spent secret be used once more. A key that
   reaches every instance before any instance writes under it prevents that. **The import and the end of the source are one unit of work**, a duty of the caller: it locks the old
   row, requires it still there, imports and deletes it (with two databases: delete first, then import).
   Otherwise a secret that was spent in one system works in the other. **One secret is moved in for exactly one subject**, a duty of the caller:
   the lock is per subject, so two moves of one secret at once, for two subjects and under
   two active keys, do not see each other (measured on PostgreSQL 17.12, READ COMMITTED: two
   live records). Neither is granted while both are live and the ring holds both keys; once
   only one is left to see, it is. After an `Import` a subject can have two live tokens, also
   under `RevokeOlder`, until the next `Issue`.
9. **`Check` is for an action that grants nothing and may be repeated**: showing a form,
   picking the password rule before the KDF, or setting a flag that may stay set (mail
   scanners open links first). A sign-in, session, password, address or credential change
   `Consume`s.
10. **A `Check`-gated effect is conditional on the value compared.** `Check` takes no lock,
    so the value in `Binding` can change between comparison and write, and `Invalidate`
    comes too late (CWE-367). The action writes in one statement that names the compared
    value, or reads, compares and writes in a transaction whose first statement locks the
    account row. A write that finds no row because the value changed is a refused link; a
    second opening with an unchanged value succeeds.

#### Store methods

Records are keyed by digest under a unique index. Times are kept to the microsecond; a
token is live while `used_at` is zero and `expires_at > now`. A nil and an empty `Binding`
are one value.

| Method       | Guarantee                                                                                                                                                                                                          |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `Insert`     | adds one record; `store.ErrDuplicate` on a held digest                                                                                                                                                             |
| `Replace`    | afterwards `r` is the only unused record of (purpose, subject); a duplicate changes nothing                                                                                                                        |
| `Consume`    | one winner among concurrent callers; marks every live match and returns the only one; missing, used, expired, another purpose and more than one match are `store.ErrNotFound`, and in the last case the marks stay |
| `Invalidate` | every record unused when it runs is used afterwards; returns how many had not expired                                                                                                                              |
| `Import`     | adds `r` only if none of the digests is held, used or not, else `store.ErrDuplicate`                                                                                                                               |
| `Find`       | returns the only live match, else `store.ErrNotFound`, also for more than one; writes nothing                                                                                                                      |

Every writing method is one transaction, or a savepoint inside the caller's, that **first
writes one lock row for the record's subject** and holds it to the end:

- without it two issues under READ COMMITTED leave two live tokens;
- it is a row write, not an advisory lock or `SELECT ... FOR UPDATE`: at a stricter level a
  transaction keeps its old snapshot after waiting, and a row write fails it instead;
- `Consume`, which knows digests and not the subject, takes the lock by digest before it
  touches the token row, or a reset that spends and then invalidates deadlocks against
  `Replace`. A record that an `Import` commits between that lock and the update is spent
  without the lock of its subject, and a transaction that then writes for the subject can
  still deadlock (measured on PostgreSQL 17.12): the database ends one, an infrastructure
  error that grants nothing, and the caller may repeat it;
- it is per subject, not per purpose, so invalidating several purposes takes one lock. A
  transaction that handles several subjects can still deadlock with another; the database
  ends one and it is repeated.

A database with one writer serialises these methods, and the lock statement is still first.
On Redis each method is one script and the keys of a purpose share a hash tag. Used and
expired records are garbage that the application sweeps.

A sweep deletes the expired row of a secret that was moved in with `Import` too, and that row is what
refuses the secret a second time. So `Import` is given the expiry that the secret has, never a later one:
it refuses an expiry that has passed. **Residual:** an application that gives a later expiry than the
secret's own can move a spent secret in again once the sweep has removed its row, and the secret is good a
second time. The library cannot see that; it is the application's duty.

**Persisted:** the stored digest is a `keyring.Digest` under `token.<Purpose>`, so dropping
its key voids the links in flight. The plaintext is never stored; changing `Prefix` voids
links in flight unless a second `Manager` with the old prefix still verifies them. A release
that stops writing this format cannot verify the links it issued: they are requested again.

#### Invariants an application keeps

1. **One `Manager` per purpose.** Two actions under one purpose let either link do the other.
2. The subject is what the application invalidates by (the account, or an invitation's own
   id), an opaque identifier and never an address.
3. **Issuing, completing the action and changing what it guards all invalidate**, in the
   same transaction. Otherwise a link mailed before a change still works after it.
4. **Read the delivery address after `Issue` returns, in the same transaction, and compare
   it again at the spend.** A store bound to the caller's transaction holds the subject lock
   to commit, so an address change waits and invalidates the link, or has committed and is
   read; a store that commits each method releases it inside `Issue`, and no order is safe
   there. A mailed link carries the address in `Binding`, and the effect is conditional on
   the value compared (behaviour rule 10).
5. **Password reset order:** `Check` (garbage costs no KDF, and the subject decides the
   rule); check the password against policy and hash it; then in one transaction lock the
   account row, `Consume`, write, `Invalidate` the other reset tokens and revoke the sessions. A refused
   password does not burn the link and the KDF never runs under a write lock. **Reset
   requires a store with `Finder`**: without `Check` the minimum length and banned words are
   unknown before the hash.
6. With split stores, consume first: a crash leaves a dead link, the other order a reusable
   one.
7. A link carries its token in the URL fragment and a `POST` after a user action spends it,
   so a mail scanner spends nothing and the token stays out of logs, history and `Referer`.
8. A link is built from a configured origin, never from `Host` or forwarding headers: a
   forged header would mail the owner a link that delivers their token to a stranger.
9. A request for a link is answered alike, in alike time, whether or not the address has an
   account: issue and send off the request path, because a difference in status, body or
   latency lists the accounts.
10. **Budget the sending, not the guessing**: an `attempt` budget per address in front of
    `Issue`, so a refused request spends no earlier link.
11. A queued message holding a token is a secret for as long as the token lives: a queue or
    archive that keeps bodies longer keeps them without the token.
12. A record is data about its subject. `Store` has no delete: `sqlstore.DeleteSubject`
    removes a subject's tokens, and another store deletes its own rows. Personal data in
    `Binding` is held as a keyed digest under an `app.` purpose.

`Consume` rides the caller's transaction, unlike a flow `Take`: a rolled-back action leaves
the link good. A deadlock with the application's own row locks is an infrastructure
failure; repeat the request.

**Audit events:** `token_issued` and `token_consumed` (purpose, subject), `token_refused`
(purpose, reason `malformed` or `unknown`). `Check` logs only refusals; `Import` and
`Invalidate` log nothing, because the change that caused an invalidation is the event and
the application records it. No event carries a token, digest or binding.

**Dependencies:** `keyring`, `audit`, `store` and the standard library.

**Out:** sending and routing; a verifier for another digest format (plaintext secrets move
in with `Import`, others expire); API keys and long-lived credentials (they need scopes and
revocation records); short typed codes (`challenge` and `attempt`); a Redis store.

**Residual:** whoever can write the token table can change a subject or binding. The store
is trusted as the credential store is.

**Proof.** `authtest/tokentest` races every writing method, checks isolation, exact expiry
and field round-trips, and with a caller's transaction proves the lock is held to its end.
Broken stores must fail it (a select-then-update `Consume`, a writer without the subject
lock, a purpose- or subject-blind method, one that picks one of two live records of a secret
and others). PostgreSQL tests cover deadlock, strict isolation and two moves of one secret at
once, package tests the refusals and audit failures, examples the application's
order, and a fuzz target the presented string.

Built today: the package and `tokentest`. The tests on SQLite and PostgreSQL are in the SQL test module,
`internal/sqltest`: `TestTokenStore_PassesSuite`, `TestTokenStore_ResetAgainstReplace_NoDeadlock`,
`TestTokenStore_StrictIsolationNeverLeavesTwoLive` and `TestTokenStore_OneSecretForTwoSubjects_GrantsNeither`.
`DeleteSubject` is in `sqlstore`, and the tests of the application's order are in the complete example.

### 6.7 `attempt`: budgets for failed attempts

`attempt` counts attempts in fixed windows under keys that name nobody, and holds the hit order of
password sign-in in one type. It never compares a credential, never sends mail and never keeps a
production count in process memory.

```go
type Count struct{ N int; ResetAt time.Time } // zero: no window open
func (c Count) Exceeds(limit int) bool       // above: gates after a Hit
func (c Count) Reached(limit int) bool       // at or above: gates after a Peek

type Counter interface {
	// Hit opens a window closing at now+window with count one when none is open at now, else adds
	// one and keeps the close. One atomic step per key; returns the count including this hit.
	Hit(ctx context.Context, key string, window time.Duration, now time.Time) (Count, error)
	Reset(ctx context.Context, key string) error // unknown key is not an error
}
type Peeker interface {
	Peek(ctx context.Context, key string, now time.Time) (Count, error) // zero when none open
}
type PeekingCounter interface{ Counter; Peeker }
type Sweeper interface { // deletes at most limit windows closed at or before before
	Sweep(ctx context.Context, before time.Time, limit int) (int, error)
}
type Marks interface { // durable; no window, sweep or eviction removes a mark
	Mark(ctx context.Context, key string, now time.Time) error // idempotent
	Marked(ctx context.Context, keys []string) (bool, error)   // any of keys
	Unmark(ctx context.Context, keys []string) error
}

type Limit struct{ Max int; Window time.Duration } // Max 1 to 1,000,000; Window 1s to 31 days
type Config struct {                               // every field required
	Ring  *keyring.Ring
	Audit audit.Logger
	Name  string // [a-z0-9._-], at most 48, one per budget
	Limit Limit
}
func New(cfg Config) (*Limiter, error)
func (l *Limiter) Key(parts ...string) (Key, error) // Key is opaque; zero or foreign is refused
func (l *Limiter) Hit(ctx context.Context, c Counter, k Key, now time.Time) (Count, error)
func (l *Limiter) Peek(ctx context.Context, p Peeker, k Key, now time.Time) (Count, error)
func (l *Limiter) Reset(ctx context.Context, c Counter, k Key) error
var ErrExceeded = errors.New("attempt: budget exceeded")

const NoStop = -1
type Thresholds struct {
	Friction int           // at least 1
	Ceiling  int           // above Friction, at most 100
	Stop     int           // above Ceiling, at most 1,000,000, or NoStop
	Window   time.Duration // 1 hour to 90 days
}
type PasswordConfig struct { // every field required
	Ring *keyring.Ring; Audit audit.Logger
	Name         string     // as Config.Name, at most 40
	Pair         Limit      // identifier and narrow network
	Identifier   Thresholds // identifier alone
	SourceNarrow Limit      // IPv4 address or IPv6 /64, failures only
	SourceWide   Limit      // IPv6 /48, failures only
}
type Networks struct{ Narrow, Wide netip.Prefix } // Wide invalid for IPv4
func Network(a netip.Addr) Networks              // unmaps and drops the zone
func (n Networks) Strings() (narrow, wide string) // an invalid prefix is ""

type Decision uint8 // zero refuses: DecisionUnset, Proceed, Friction, Ceiling, Closed, Blocked
type Gate struct{ Decision Decision; RetryAt time.Time } // RetryAt only when Blocked

func NewPasswordGuard(cfg PasswordConfig) (*PasswordGuard, error)
func (g *PasswordGuard) Begin(ctx context.Context, c PeekingCounter, m Marks, identifier string, client netip.Addr, now time.Time) (Gate, error)
func (g *PasswordGuard) ChargeSources(ctx context.Context, c Counter, client netip.Addr, d Decision, matched bool, now time.Time) error
func (g *PasswordGuard) Succeeded(ctx context.Context, c Counter, identifier string, client netip.Addr) error
func (g *PasswordGuard) Lift(ctx context.Context, c Counter, m Marks, identifier string, client netip.Addr) error
```

A nil or zero `Limiter` or guard, a zero or foreign key, an empty identifier, an invalid client (in
`Begin`, `ChargeSources`, `Succeeded`), a zero gate and `DecisionUnset` all refuse; in `Lift` an
invalid client resets no pair. The guard takes the address and buckets it itself, so a caller cannot
leave out the /48 and give an attacker a budget per /64. A `Hit` answered with fewer than one hit or
a close at or before `now`, a `Peek` with a non-zero count breaking either, and any store error are
infrastructure failures: password sign-in is then unavailable, never unthrottled. A store error that
carries a sentinel of any package but `store.ErrNotFound` is kept as text only, so a `Lift` that
failed never reads as one that stands. The upper bounds
keep a typing error from turning a budget off. `ChargeSources` refuses `DecisionUnset`, `Blocked` and
a match at `Closed`, where nothing was compared. A match at `Proceed` or `Friction` is one that the
application refused after its own account checks and answers as a mismatch; it is charged like one. It records `PasswordRefused` and never returns
`ErrExceeded`. `Succeeded` records `PasswordSucceeded` and resets the pair and identifier counts, not
a mark or a source. `Lift` records `StepUpLifted`, removes the mark and resets the
identifier and pair counts, each under every ring key and in that order: a failure part way returns
the error and the call is safe to repeat. `Begin` answers a decision, not an error, and on any error
the gate is zero.

#### `Begin`

1. Refuse an empty identifier or invalid address; bucket with `Network`.
2. `Peek` the narrow network, and the wide one for IPv6. Either reached: `Blocked` with the latest
   close, nothing spent.
3. `Hit` the pair. Above `Pair.Max`: `Blocked`, and the identifier is not hit, so one source adds at
   most `Pair.Max` per pair window to an account.
4. Ask `Marks` whether the identifier is marked, under every ring key.
5. `Hit` the identifier; `n` is the count.
6. `Closed` if `Stop` is set and `n > Stop`; else `Ceiling` if marked or `n > Ceiling`; else
   `Friction` if `n > Friction`; else `Proceed`.
7. If marked or `n > Ceiling`, `Mark` under the active key, recording `StepUpMarked` when step 4 found no
   mark. `Mark` does not say whether the mark was new, so calls that run at the same time each record one.
   A failure is an error: no decision without the mark.

Sources are peeked so a successful sign-in does not charge a shared network; pair and identifier are
hit so parallel requests cannot pass them. The store holds the same rows for an identifier that names
an account and one that names nobody, so no answer says which it was; this is why the mark is kept by
identifier and not as a column on the account.

#### Password sign-in: the order an application keeps

No flow is composed, so these rules are the contract of the primitives involved; each belongs in an
application test.

1. Normalise the identifier with the account lookup's function, so two spellings share a budget.
2. Resolve the client address (`httpmw.ClientAddr.Addr`); failure is a server error.
3. `Begin`, on stores no transaction of the request can roll back. A request limiter in front bounds
   a burst.
4. `Blocked`: answer "too many attempts" with `RetryAt`, without looking the account up.
5. Look the account up. For an account and for none alike, read the session fingerprint, then in one
   read the password digest, version and invalidation. The fingerprint first, so a change during the
   sign-in refuses the mint; one read, so an old string is never paired with a new version. An unknown
   identifier is read under a fixed subject id no account holds, which the credential reader answers
   with every kind answered and a constant non-zero epoch: a zero epoch is unanswered, so unknown
   identifiers alone would get a server error (CWE-204). The same store calls on both paths keep
   timing and faults from saying which accounts exist.
6. Compare: `Verify` with a digest, `Equalise` with none and at `Closed`. An infrastructure error is a
   server error. An invalidated password is from here on a mismatch in answer, counts and queue row.
7. `Proceed` or `Friction`, no match: `ChargeSources(matched=false)`, "wrong identifier or password".
8. `Proceed` or `Friction`, match: account checks, `Succeeded`, the rehash write (which fails closed),
   second factor, mint. A refused account gets its refusal with no `Succeeded` and no rewrite. The
   checks come only after a match, so a refusal tells a stranger nothing, unless the stranger set the
   password, as at a sign-up. So an account whose address is not verified is answered as a mismatch:
   `ChargeSources(matched=true)`, the words of step 7, and its verification link is mailed again. That
   letter takes from the budget of the address alone, which whoever knows the address can spend first: the
   owner gets no verification link for as long as they go on. A budget of the network that asks would say to the
   stranger, in the mail they get themselves, which answer was given. The writes of the letter show to a
   stopwatch.
9. `Ceiling` or `Closed`: the same work and one answer (status, body, headers, cookies) for every
   input. `ChargeSources`; set a random value in a `__Host-` cookie; write one queue row with its
   SHA-256, the subject (the fixed one if none), the fingerprint, the password version, the compare
   instant and a "send" flag set only for a match. Nothing else is written: a write made only for a
   right password is visible to a stopwatch.
10. A worker, off the answer path, drops unflagged rows; for the rest it applies the account checks,
    spends the step-up mail budget, then issues a `token` of its own purpose (at most 10 minutes,
    `RevokeOlder`, bound to the row's digest, fingerprint, version and compare instant) and mails it
    in a link fragment. The budget is spent first, so a refused send voids no earlier token.
11. Redemption is a `POST` behind the strict origin guard: `Check`; compare the binding's digest with
    the cookie's SHA-256 in constant time and refuse a mismatch like a bad token without spending it;
    `Consume`; re-read the password row (the binding's version, not invalidated) and the account
    checks, else refuse and lift nothing; `Lift` for every identifier; second factor and mint with the
    binding's fingerprint and version, the compare instant being when the password was proved
    (`AuthTime` when no later proof is made). The click time would let a delayed link look fresh.
12. A completed password reset calls `Lift` for every identifier. Passkey sign-in and recovery are
    never closed by a password budget.

The mailed secret is a 256-bit token and not a short code: a short code needs a guess budget that a
stranger can spend to lock the owner out. The cookie binds it to the browser that typed the password,
so a password holder cannot have the owner's click lift the step-up for them. It is never a recovery
code, factor or session method; NIST SP 800-63B-4 does not accept email as an out-of-band
authenticator, so it is a brake and nothing more.

#### Other budgets

- A step-up inside a session (before a credential change): a `Limiter` keyed on the subject, hit
  before the password is compared and before a possession factor is verified where one is asked for.
  Never `PasswordGuard`, so a stolen session cannot shut the owner's sign-in.
- Mail: one `Limiter` per kind, keyed on the recipient and hit before sending, and one on the source;
  over budget sends nothing and answers like a send. The step-up mail has its own budget, spent only
  after a right password.
- Requests: a `Limiter` keyed on the network and `httpmw.CleanPath`.
- Second factors keep their budget in the `challenge` row, since a success there refunds an attempt
  and a `Counter` has no decrement.

#### Atomic store methods and formats

- `Hit`: one upsert (one script on Redis); N concurrent hits count N.
- `Reset`, `Unmark`: one statement. `Mark`: idempotent insert.
- `Peek`, `Marked`: read committed values only.
- `Sweep`: never deletes an open window. SQLite runs the plain delete by a limited subquery, which
  repeats the close condition. PostgreSQL takes its rows with `FOR UPDATE SKIP LOCKED` in a materialized
  common table expression and leaves one that somebody holds for the next run: the plain form waits for
  each row while it holds others, holds up every `Hit` on those, and can deadlock with a transaction that
  takes two keys or with a second sweep in another order (measured on 15.20, 17.12 and 19.0). Redis needs
  no `Sweep`: a TTL collects.

Tables are `goauth_attempts(k, n, reset_at)` and `goauth_attempt_marks(k, marked_at)`, keys compared
as bytes, at most 256. A replica is not a store of this package. A Redis holding counters must not
evict under memory pressure; `Marks` on Redis also needs persistence and is not in the Redis module.
`Hit` and `Mark` are durable before they return and never part of a transaction the attempt can roll
back.

A key is `v1.` and the unpadded base64url of the `keyring.Digest`, under the budget's purpose, of
`keyring.Frame(parts...)`. A `Limiter` uses `attempt.limit.<name>`; the guard uses
`attempt.guard.<name>.pair`, `.ident`, `.narrow`, `.wide`, and a mark is stored under the `.ident`
key, so a limiter cannot reach the guard's rows. A promoted ring key resets every counter once and
doubles each budget while it rolls out; a mark is read under every key and rewritten under the active
one at the next attempt. Rows name no identifier or address while the ring stays secret. An
application sweeps with `before` at `now` less its clock skew, since `Hit` makes a row per key before
anything is validated. A `before` that is ahead takes exactly what is due at that instant, so failures in
the windows that close in between are forgotten early: the sweep runs where the clock is disciplined. A
mark costs an attacker more than `Ceiling` attempts and stays until `Lift`; deleting old marks lifts those
step-ups.

#### Invariants

1. A guessable secret is gated by `Hit` before the compare, never `Peek`, which parallel requests all
   pass.
2. A window opens at its first hit and never slides, so a refusal's end is known and more hits cannot
   extend it.
3. Only a key naming the account that just succeeded is reset; a source never, or an attacker's own
   account would refill the budget spent on others.
4. A `Blocked` or `Closed` attempt is never compared with the stored password.
5. A mark is written before the decision that needs it; only `Lift` removes one. A `Lift` beside a
   `Begin` can be undone at the cost of one more step-up; removing a ring key orphans its marks.
6. A counter or mark error refuses the request.
7. Hits and marks are committed before the compare and never rolled back with the request, which
   would allow unlimited guessing (CWE-307).

#### Audit, dependencies, residuals

`AttemptsExceeded` is emitted by a `Limiter` on every `ErrExceeded` (budget name only, never the key;
the sentinel still matches when the event fails) and by the guard on `Blocked` (`pair` or `source`),
`Ceiling` and `Closed` (`identifier`). `PasswordRefused` (an invalidated password is not matched;
`Matched` says someone holds the password: at the ceiling, and at `Proceed` and `Friction` of an account
that is refused as a mismatch), `PasswordSucceeded`, `StepUpMarked` and
`StepUpLifted` as above. Depends on the standard library, `keyring` and `audit`.

Deliberately out: refunds, decrements and sliding windows; an in-memory production counter (a count
per process multiplies the budget by the instances and forgets it on restart); CAPTCHA, delay and
notification (the application's answer to `Friction`; one that only asks after comparing has added
notice, not a gate).

Residuals: a fixed window admits up to twice its limit across a boundary. `Stop` bounds guesses, not
work: the request limiter and source budgets bound work. An attacker at or under `Ceiling` per window
is never marked and can continue indefinitely; NIST SP 800-63B-4 3.2.2's 100 consecutive failures
are not counted across windows. With `Stop` an attacker who keeps the count high denies the owner the
step-up mail until the window closes; with `NoStop` comparisons are unbounded and safety rests on the
uniform answer. Source budgets are peeked, so a burst from one source passes until the first failure
is charged. An attacker sharing the victim's network can exhaust the pair for one window. The step-up
link works only in the browser that attempted (an owner whose mail opens elsewhere copies the link or
resets the password); a password holder can void the owner's pending link as
often as the mail budget allows, and anyone who knows an address can spend its reset budget. An
account with two identifiers has two budgets and marks. A password-less or unknown identifier reads
fewer rows. Clock skew between instances shortens windows.

Proof: the `attempttest` suite runs `Counter`, `Peeker`, `Sweeper` and `Marks`, including N
connections counting exactly 1 to N and durability visible on a second connection. Mutant stores (a
read-modify-write `Hit` forced by a barrier, a sliding window, early reopen, a spending `Peek`, a
prefix `Reset`, a `Sweep` of open windows or marks, case-folded keys, first-key-only `Marked`) must
fail it, and the SQL reference store runs a two-connection sweep test on PostgreSQL. Package tests
are named for the attack; key framing has a fuzz target. The runnable example carries the sign-in
order tests (same answer for unknown, invalidated and wrong; equal writes past the ceiling; rolled
back requests keep hits; refused accounts not rewritten; redemption binding).

### 6.8 `httpx`: outbound clients

`httpx` builds the clients for requests to servers that someone names: one that connects
only to public addresses, decided at connect time, and one that connects only to a single
host and port the deployment configures. It never follows a redirect, never uses a proxy
and never offers a way to skip TLS verification.

```go
package httpx

type Config struct {
	Timeout          time.Duration  // required, more than 0, at most 60s
	MaxResponseBytes int64          // required, 1 to 32 MiB
	RootCAs          *x509.CertPool // nil = the system roots
}

type PinnedConfig struct {
	Config
	Address string // required, host:port in ASCII
}

type Client struct{ /* the dial rule cannot be removed */ }

func New(cfg Config) (*Client, error)             // https, public unicast only
func NewPinned(cfg PinnedConfig) (*Client, error) // dials Address and nothing else

func (c *Client) HTTP() *http.Client // for code that takes one; every rule applies
func (c *Client) Do(req *http.Request) (*http.Response, error) // reads the body in full

func PublicAddr(a netip.Addr) bool
// DialControl is a net.Dialer Control hook for an application with its own transport.
func DialControl(network, address string, c syscall.RawConn) error
// ParseHTTPSURL accepts an absolute https URL with a host, no user info, no empty query, no fragment.
func ParseHTTPSURL(raw string) (*url.URL, error)

var ErrBlockedAddress = errors.New("httpx: blocked address")
```

An out-of-range bound, or an `Address` without a host and a port from 1 to 65535, is a
constructor error. A nil or zero `Client` refuses: `Do` errors and `HTTP` returns a client
whose every request fails.

#### Rules of both clients

1. **The transport is built from an empty `http.Transport`**, not cloned from the default,
   so a program that changed the default (another TLS dialer, `InsecureSkipVerify`, a
   proxy) changes nothing here.
2. **No proxy**, the environment's included: the address check would vet the proxy, which
   then reaches the target on the client's behalf.
3. **No redirect is followed**; a 3xx is the response. A redirect would send a token or
   client secret to a host nobody configured. Through `HTTP()` a 3xx whose `Location` does
   not parse is an error and not a response: `net/http` parses the header before it asks the
   redirect rule (measured with Go 1.26.12 and 1.27.5). On a 307 or 308 `net/http` also calls
   the request's `GetBody` before it asks that rule, and an error of `GetBody` comes in place
   of the response.
4. TLS 1.2 or later, verified. `Timeout` covers the whole exchange, body included.
5. `Do` returns the body in memory; a status outside 2xx is not an error; a body over the
   cap is an error and no response. Its error names method, scheme and host, never path,
   query or user info. Through `Do` and `HTTP()` alike, an error of the request body and the
   cause that ended the context come from the caller: one that carries a sentinel of this
   module, `store.ErrNotFound` apart, is kept as text only, so a shared context that ended because one request was
   refused does not make another read as refused. The one exception is the `GetBody` error of
   rule 3: through `HTTP()` it keeps the sentinel it carries.
6. **Connection bounds are fixed**, because `net/http` dials on a context that outlives the
   request, so `Timeout` alone lets a stalled handshake keep a socket for ever: dial and
   TLS handshake the smaller of `Timeout` and 10s; idle timeout 90s; 100 idle connections,
   8 per host; response headers 64 KiB; `Expect` continue 1s. HTTP/2 stays on. There a
   request that times out ends its stream, not the connection (measured with Go 1.26.12 and
   1.27.5). A connection that has been silent for 15 seconds is pinged; when no answer
   arrives within 10 seconds it is closed and not reused.
   `MaxConnsPerHost` is unlimited, since a fixed cap would queue calls behind a number
   nobody chose. The caller limits how often a stranger can make it call.
7. **The rules live in an unexported round tripper** used by `Do` and `HTTP()`. It refuses a
   disallowed scheme before sending, refuses a request that follows a redirect, strips
   `Accept-Encoding` so the cap counts decompressed bytes, and fails the read past the cap.
   The exception is a request with a `Range` header: the transport does not ask for gzip then,
   the body arrives as the server sent it, and the cap counts those bytes.
   `HTTP()` returns a fresh client with `Timeout` set whose transport is never an
   `*http.Transport`, so no type assertion reaches the dialer or TLS settings. A caller that
   replaces `CheckRedirect` still sends nothing to the new location.

#### The public client and `PublicAddr`

`New` sends `https` only. **The address rule runs in the dialer's `Control` hook**, per
candidate address, after resolution and before connect: a check on the URL or a lookup
before the dial loses to DNS rebinding. Refusing one candidate leaves the next.
`ErrBlockedAddress` serves logs, tests and the choice whether to retry; nothing is allowed
because it is absent. A pooled connection was checked when dialled and serves only the same
host and port.

`PublicAddr` is a deny-list for IPv4 and an allow-list for IPv6, from the IANA
special-purpose registries. The zero address and a zoned one are refused; an IPv4-mapped
address is judged as IPv4.

- IPv4 refused: `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`,
  `192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`,
  `203.0.113/24`, `224/4`, `240/4`, and `168.63.129.16` (a cloud host service on a
  public-range address).
- In `64:ff9b::/96` the last 32 bits are judged as IPv4.
- Otherwise IPv6 must be inside `2000::/3` and outside `2001::/23`, `2001:db8::/32` and
  `3fff::/20`. Everything else is refused without a list that goes stale.
- The IPv4 address embedded in a 6to4 or ISATAP form must **also** pass. It never replaces
  the IPv6 check, or a private address whose last bits spell a public IPv4 passes.

#### The pinned client, and applications with their own client

A pinned client dials `Address` (compared ignoring case) and nothing else, with no
public-address rule: it reaches a private identity provider or authorization server, and a
mock on loopback. It accepts `https`, and `http` only when the connected address is
loopback, private or in `100.64.0.0/10`, since a bearer token in clear over a public network
is readable. Other cleartext is refused at connect with `ErrBlockedAddress`, and the two
schemes use separate transports, so a connection checked for one never serves the other.
`Address` is what the transport dials:
the ASCII host, IPv6 in brackets, the port written out.

`DialControl` refuses what `PublicAddr` refuses, an unparsable or zoned address and a
network other than TCP. It works only if it is the `Control` of the dialer used as
`DialContext`, with `ControlContext`, `Dial`, `DialTLS`, `DialTLSContext` and `Proxy` all
nil. Scheme rule and body cap are then the application's.

`ParseHTTPSURL` accepts a query and refuses an opaque form, an empty host, a bad or empty
port, user info, an empty query (what is added to a URL that ends in a question mark becomes
its query) and any `#`. It refuses every host that is neither an IP literal nor made
only of ASCII letters, digits, hyphens and dots, because a host name is written into pages,
headers and commands; an internationalised name is passed in its ASCII form. The zone of an
IPv6 address holds only ASCII letters, digits, dots, underscores and hyphens, and anything
else is refused: `net/url` takes nearly any other text there and decodes it into the host
(measured with Go 1.26.12 and 1.27.5). Its error is one fixed message, because `net/url`
errors quote their input.

#### Invariants an application keeps

1. **A URL whose host comes from a user, a tenant or a discovery document goes through
   `New`.** The one exception is a provider the deployment configures on a private network,
   which gets its own `NewPinned` client; one chosen by a request or tenant never does.
2. `Address` comes from deployment configuration, never a request or stored record: a
   pinned client trusts whatever that name resolves to.
3. `ParseHTTPSURL` is not an address check. It refuses a URL that must not be stored or
   handed to a browser; the dial decides where a request goes.

No store, persisted format or audit event. **Dependencies:** the standard library and
`internal/verdicts`.

**Out:** switches that disable the address check, follow redirects or skip TLS
verification; an extra deny-list or resolver setting (additive later); retries, rate limits,
metrics and logging (wrap `HTTP()`).

**Residuals:** a network that translates its own IPv6 prefix to IPv4 cannot be recognised
from the address; an application's own public addresses are reachable from it; errors from
`HTTP()` are the standard library's and include the full URL, so a caller with secrets in a
URL redacts before logging.

**Proof.** Named attack tests dial private, loopback and metadata addresses against a live
listener, rebind a name between lookup and dial, send cleartext, set proxy variables, change
the default transport, redirect with 301, 302, 303, 307 and 308, exceed body and header
caps, stall a handshake and dial past a pinned address. A table covers each refused block and embedded
form. Two unexported seams (resolver, post-check hook) keep the tests off the network. Fuzz
targets: `ParseHTTPSURL` and `PublicAddr` (an accepted address is never non-public, nor is
any IPv4 address it embeds).

### 6.9 `jwtx`: typed JSON Web Tokens

`jwtx` mints and verifies JSON Web Tokens, one typed issuer and verifier per
token family, with the algorithm bound to the key, the claims `iss`, `aud`,
`sub`, `jti`, `iat`, `exp` and `gav` required, `sid`, `nbf`, `auth_time` and
`amr` optional, and a required maximum lifetime (RFC 8725). It never reads an
unverified token, never fetches a key, never encrypts and never decides whether
a session is live.

#### Shape

```go
type Algorithm uint8 // HS256, ES256, EdDSA, RS256; zero is refused, "none" does not exist

type Key struct {
	ID        string
	Algorithm Algorithm        // not HS256
	State     keyring.State
	Signer    crypto.Signer    // required when active
	Public    crypto.PublicKey
}

func NewKeySet(keys ...Key) (*KeySet, error) // immutable, at most one signing key
func RingKeys(ring *keyring.Ring, family string) (*KeySet, error) // HS256 under a ring subkey

type Config struct {
	Family   string        // header typ is "<family>+jwt": 1 to 32 of a-z, 0-9, '.', '-'
	Issuer   string        // always written and compared
	Audience string        // always written and required
	Lifetime time.Duration // whole seconds, 1s to 24h
	Keys     *KeySet
	Leeway   time.Duration // 0 to 60s
}

type Claims[T any] struct {
	Subject, ID, SessionID                   string // sub, jti, sid
	IssuedAt, ExpiresAt, NotBefore, AuthTime time.Time
	Methods                                  []amr.Method
	Custom                                   T // flattened into the payload
}

func NewIssuer[T any](cfg Config) (*Issuer[T], error)
func (i *Issuer[T]) Issue(c Claims[T], now time.Time) (keyring.Secret, Claims[T], error)
func NewVerifier[T any](cfg Config) (*Verifier[T], error)
func (v *Verifier[T]) Verify(token keyring.Secret, now time.Time) (Claims[T], error)
func (v *Verifier[T]) MaxLifetime() time.Duration

var ErrInvalidToken = errors.New("jwtx: invalid token") // every refusal alike
```

Constructors refuse a missing field or bound, a `RingKeys` set of another
family, a `T` that is not a struct or names a reserved claim in any letter case
(`iss aud sub jti sid iat exp nbf auth_time amr gav`), a `json` tag
anywhere in `T` that versions of Go could read differently (a name is ASCII
letters, digits, `_`, `-` and `.`, or none; the options are `omitempty`,
`omitzero` and `string`; so `embed`, with which Go 1.27 writes the members of a
field into the payload and Go 1.26 does not, is refused; a type that writes and
reads its own JSON may have any tag, since nothing reads it), and key sets that are
empty, repeat an id, hold two active keys or a wrong key type, RSA under 2048 bits
or with a modulus or exponent `crypto/rsa` verifies nothing under, a non-P-256 or
off-curve ECDSA key, an Ed25519 key that is short or of small order (anyone can sign under
one, and zeroed bytes are one) or a mismatched signer, and a nil or zero issuer or
verifier errors. An Ed25519 key that is no point of the curve is accepted, and
nothing verifies under it. `Issue` mints an empty `ID`, sets `IssuedAt`, defaults
`ExpiresAt` to `now + Lifetime` and refuses an empty subject, a reserved name in
`T`'s output, an expiry outside `(now, now + Lifetime]` or equal to `iat` after
truncation, a `T` that does not decode again, a signer's answer that has not the
form of a signature, and a token over 8192 bytes. The claims it returns are the
ones `Verify` reads. A panic while decoding `T` is a refusal.

#### Verification order

1. At most 8192 bytes, three non-empty segments, only base64url bytes checked
   before decoding (Go's decoder skips CR and LF), strict unpadded decoding.
2. The header holds exactly `alg`, `kid`, `typ`; `crit`, `jwk`, `jku`, `x5u` or
   anything else refuses.
3. `kid` names a key; `alg` equals that key's; `typ` is the family's. No key is
   chosen by `alg`.
4. The signature verifies.
5. Claims by exact name: `iss` equal; `aud` a string and equal; `sub`, `jti`
   non-empty; `gav` 1; `iat`, `exp` present; `exp > iat`;
   `exp - iat <= Lifetime`; `iat <= now + Leeway`; `now < exp + Leeway`;
   `nbf <= now + Leeway`.
6. Decode into `Claims[T]`; `T`'s own fields follow `encoding/json`, which
   ignores case, and only this package's issuer signs them.

No header parameter name and no claim name appears twice. What is inside a claim's
value, a name given twice in an object included, belongs to `T`.

`Leeway` covers clock difference between hosts: set it at least that large; it
extends every token's life by the same amount. A session token's claims do not
stand for the session: ask `VerifyFamily`.

#### Persisted format, dependencies, events

Compact JWS. Header `alg`, `kid`, `typ`; `gav` = 1 is the format version;
`aud` a string; times in whole seconds; ECDSA signatures are 64-byte `R || S`. A signature can
have variants, so token bytes are not an identifier: use `jti`. A retired key
stays verify-only until the longest lifetime plus the leeway has passed (a
rollback to a set without the new `kid` refuses the new tokens); a `gav` change is accepted beside
the old one for one lifetime. No stores, no audit events: a token that `Verify`
refuses records no event, in `httpmw`, `session` or anywhere else.
Dependencies: standard library, `keyring`, `amr`; `Issue` signs through
`crypto.Signer`, so a key may live in a key management service.

#### Out

JWE, JWKS fetching or publishing and embedded keys (issuer and verifiers share
configuration); a revocation list (the session record's job); further
algorithms; other issuers' tokens (`oidcrp` verifies ID tokens).

#### How it is proven

Each refusal above is a named attack test (`none`, key confusion, cross-family
use, audience and issuer, missing claims, encoding variants, extra headers,
boundary instants, weak and mismatched keys), the published examples of RFC 7515
and RFC 8037 are known answers, the standard library checks issued signatures
on its own, and `Verify` is fuzzed over arbitrary bytes, signed and unsigned. An
interoperability test verifies issued tokens with another JOSE library.

### 6.10 `session`: the server-side session record

`session` keeps one server-side record per sign-in, which is the source of truth
for whether that sign-in still holds: it mints, verifies, rotates,
re-authenticates, restamps, revokes, lists and erases sessions. It never creates
or looks up a user, never verifies a credential, never writes a cookie and never
treats a session's attributes as authorization.

A **family** is one sign-in on one browser or client. The family row owns all
mutable state and its id, which survives rotation, is the `sid` of an access
token. **Token rows** are its children and hold a keyed digest of each token. An
application with one long-lived cookie implements `Store` and never implements
rotation.

#### Shape

```go
// Store is the core. Every method is atomic and linearizable against the writer.
type Store interface {
	Create(ctx context.Context, r Record, t TokenRow, now time.Time) error
	Activate(ctx context.Context, a Activation, now time.Time) (bool, error)
	Get(ctx context.Context, family string) (Record, error)
	Lookup(ctx context.Context, digests []keyring.Digest) (Record, TokenRow, error)
	Rekey(ctx context.Context, k Rekey, now time.Time) (bool, error)
	Revoke(ctx context.Context, subject, family string, now time.Time) (bool, error)
	RevokeSubject(ctx context.Context, subject, except string, now time.Time) (int, error)
}

// Capabilities, each demanded in the signature that needs it.
type Rotator interface {
	Rotate(ctx context.Context, r Rotation, now time.Time) (RotateResult, error)
	EraseSuccessors(ctx context.Context, rotatedBefore time.Time) (int, error)
}
type RotatingStore interface {
	Store
	Rotator
}
type Toucher interface {
	Touch(ctx context.Context, family string, seen time.Time) error
}
type Lister interface {
	List(ctx context.Context, subject string, now time.Time) ([]Record, error)
}
type Purger interface {
	Purge(ctx context.Context, subject string, now time.Time) error
}
type AttrsWriter interface {
	SetAttrs(ctx context.Context, family string, rev uint64, sealed keyring.Sealed, version uint16, now time.Time) (bool, error)
}

// What the application answers.
type CredentialReader interface {
	CredentialState(ctx context.Context, subject string) (amr.CredentialState, error)
}
type Admitter interface {
	Admit(ctx context.Context, r AdmitRequest) (Admission, error)
}
type Admission struct {
	Verdict           Verdict         // zero refuses
	Code              string          // the application's refusal code
	Require           amr.Requirement // raises the floor; zero keeps it
	FederatedStandsIn bool            // named waiver of a held factor
}

type Config struct { // every field required
	Ring       *keyring.Ring
	Audit      audit.Logger
	Policy     amr.Policy
	Lifetime   time.Duration // absolute: 1 minute to 366 days; does not bound an adopted session, which brings its own ExpiresAt
	Idle       time.Duration // 1 minute to Lifetime
	Deadline   time.Duration // 100ms to 30s, for one mint, refresh, re-authentication or restamp
	TouchEvery time.Duration // above 0 and at most Idle/2, or NoTouch
	Revocation Revocation    // LiveSessions(lag 0..60s) or Stateless(1s..15m)
	Rotation   RotationPolicy // NoRotation() or Rotating(grace, skew, maxRotations):
	// grace NoGrace or 1s to 10s, skew 0 to 5s, 1 to 1000000 rotations
	Reads      ReadConsistency // ReadYourWrites
}

func New(cfg Config) (*Manager, error)

func (m *Manager) Fingerprint(ctx context.Context, cr CredentialReader, subject string) (amr.Fingerprint, error)
func (m *Manager) Mint(ctx context.Context, st Store, cr CredentialReader, ad Admitter, req MintRequest, now time.Time) (Issued, error)
func (m *Manager) Verify(ctx context.Context, st Store, cr CredentialReader, token keyring.Secret, now time.Time) (Session, error)
func (m *Manager) VerifyFamily(ctx context.Context, st Store, cr CredentialReader, family, subject string, now time.Time) (Session, error)
func (m *Manager) Refresh(ctx context.Context, st RotatingStore, cr CredentialReader, ad Admitter, token keyring.Secret, now time.Time) (Issued, error)
func (m *Manager) Reauthenticate(ctx context.Context, st Store, cr CredentialReader, ad Admitter, req ReauthRequest, now time.Time) (Issued, error)
func (m *Manager) Restamp(ctx context.Context, st Store, cr CredentialReader, ad Admitter, req RestampRequest, now time.Time) (Issued, error)
func (m *Manager) ConfirmTicket(ctx context.Context, st Store, cr CredentialReader, req RestampRequest, now time.Time) (keyring.Sealed, error)
const ConfirmWindow = 15 * time.Minute // how long a ticket is accepted
func (m *Manager) End(ctx context.Context, st Store, token keyring.Secret, now time.Time) error
func (m *Manager) Revoke(ctx context.Context, st Store, subject, family string, now time.Time) error
func (m *Manager) RevokeSubject(ctx context.Context, st Store, subject, except string, now time.Time) (int, error)
func (m *Manager) SetAttrs(ctx context.Context, w AttrsWriter, s Session, a Attrs, now time.Time) error
func (m *Manager) List(ctx context.Context, l Lister, subject string, now time.Time) ([]Info, error)
func (m *Manager) Purge(ctx context.Context, p Purger, subject string, now time.Time) error
func (m *Manager) Sweep(ctx context.Context, r Rotator, now time.Time) (int, error)
func (m *Manager) Adopt(ctx context.Context, st Store, req AdoptRequest, now time.Time) (bool, error) // a session of another system, once
func (m *Manager) Revocation() Revocation

// Session is a verified family as the application may see it.
type Session struct {
	Family     string
	Subject    string
	Methods    []amr.Method
	Proofs     []amr.Proof // the credentials the sign-in and later steps proved
	AuthTime   time.Time
	CreatedAt  time.Time
	ExpiresAt  time.Time
	IdleAt     time.Time // the earlier of ExpiresAt and the instant it ends unused
	Generation uint64
	Attrs      Attrs
	FederatedStandIn bool // Record.FederatedStandIn
}

// Issued carries a token that left the process only after activation.
type Issued struct {
	Token    keyring.Secret
	Session  Session
	Replaced string // the family ended by Mint, "" if none
}

// Info is one row of a device list.
type Info struct {
	Family     string
	Methods    []amr.Method
	AuthTime   time.Time
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	FederatedStandIn bool // Record.FederatedStandIn
}

type MintRequest struct {
	Subject  string          // 1 to 255 bytes, opaque
	Methods  []amr.Method
	Proofs   []amr.Proof     // the exact credentials proved
	Since    amr.Fingerprint // read before any credential of the subject
	AuthTime time.Time
	Phase    Phase           // SignIn, SecondFactor or Recovery
	Fresh    bool
	Replaces string          // a family of the same subject to end
	Attrs    Attrs
}
type ReauthRequest struct {
	Family, Subject string
	Methods         []amr.Method // the whole set afterwards; with Ticket, only what this request proved
	Proofs          []amr.Proof  // the same
	Since           amr.Fingerprint // empty with Ticket
	AuthTime        time.Time       // zero with Ticket
	UserVerified    amr.Proof       // the passkey that verified the user in this request, one of Proofs; or zero
	Token           keyring.Secret  // with Ticket, only for the confirming request of a first passkey
	Ticket          keyring.Sealed  // from ConfirmTicket
}
type AdoptRequest struct {
	Token    keyring.Secret  // what the client holds, from a cryptographic random source
	Subject  string
	Methods  []amr.Method
	Proofs   []amr.Proof
	Since    amr.Fingerprint // read before Proofs
	AuthTime, CreatedAt, ExpiresAt time.Time // of the session; ExpiresAt the same on every run
}
type RestampRequest struct {
	Family, Subject string
	Before          amr.CredentialState // read before the first credential write of the unit
	Added           []amr.Proof         // every credential that write added; an empty value is refused
}

var (
	ErrInvalidSession = errors.New("session: invalid session") // refused verify and refresh
	ErrRefused        = errors.New("session: refused")         // RefusedError carries code and reason
	ErrRetry          = errors.New("session: retry")           // keep the credential, try again
	ErrConflict       = errors.New("session: conflict")        // SetAttrs lost a compare-and-set
	ErrPurged         = errors.New("session: subject purged")  // from Store.Create
)

// RefusedError matches ErrRefused and carries why.
type RefusedError struct {
	Code   string       // Admission.Code
	Reason audit.Reason // not_active, not_admitted, factor_required, credential_changed, mint_raced or unknown
}
```

Nothing has a default. `New` refuses a nil ring or logger, a policy with no
factors, a bound outside its range and a zero mode. A nil or zero `Manager`
errors on every method that returns an error; its `Revocation` is the zero value,
which `httpmw` refuses. A zero `Phase`, `Verdict` or `RotateOutcome` refuses; a
stored zero `State` or `TokenState` is a store fault. A request lacking a required field is a programming error with no store call (`Since` is empty, and
required to be, only with a `Ticket`); an empty `Added` is refused (`credential_changed`), also with no store call. `Verify` demands `Toucher` on every call unless
`NoTouch`; `Refresh` and `Sweep` error under `NoRotation`. `Admit` and reader
errors are infrastructure failures, never a refusal, a pass or "holds nothing";
the reader reads the writer. A mint for a purged subject is refused. `Attrs` prints, logs
and marshals its version and length, never its data, except under the verbs `%p`
and `%w`: `fmt` calls no method for those and prints the fields, and `go vet`
reports both.

#### Records, rotation and policy values

The stored records are persisted formats and the policy values are security settings, so both are declared
here in full.

```go
// State of a family.
type State uint8

const (
	StateUnset   State = iota // never valid; a stored one is a store fault
	StatePending              // written, not yet activated: invalid, unlisted, swept by revokes
	StateActive
	StateRevoked
)

// TokenState of one token row.
type TokenState uint8

const (
	TokenUnset   TokenState = iota // never valid; a stored one is a store fault
	TokenCurrent                   // the head token of a family
	TokenPending                   // written by a mint or a rotation that has not finished
	TokenRotated                   // presented again it replays or ends the family
)

// Record is one family: all mutable state of one sign-in.
type Record struct {
	Family       string
	Subject      string
	State        State
	Generation   uint64 // of the head token, from 1
	Methods      []amr.Method
	Proofs       []amr.Proof
	Fingerprint  amr.Fingerprint
	// FederatedStandIn records that the family was minted under the federated
	// waiver. Create writes it; no other method changes it.
	FederatedStandIn bool
	AuthTime     time.Time
	CreatedAt    time.Time
	ActivateBy   time.Time // the instant of Mint or Adopt + Config.Deadline; a pending family cannot be activated at or after it
	LastSeenAt   time.Time
	ExpiresAt    time.Time // absolute; never extended
	RevokedAt    time.Time
	Attrs        keyring.Sealed // zeroed by revoke and purge
	AttrsVersion uint16
	AttrsRev     uint64
}

// TokenRow is one token of a family, stored as a digest.
type TokenRow struct {
	Digest     keyring.Digest
	Family     string
	Generation uint64
	State      TokenState
	CreatedAt  time.Time
	RotatedAt  time.Time
	Successor  keyring.Sealed // the sealed next token; read only inside the grace window
}

// Activation commits a pending mint or a pending rotation, named by its token digest.
type Activation struct {
	Family      string
	Digest      keyring.Digest  // the pending token
	Fingerprint amr.Fingerprint // non-empty on a rotation: restamp the family
}

// Rekey replaces the head token of a live family after a proof or a restamp.
type Rekey struct {
	Family           string
	Subject          string
	Generation       uint64   // applies only while this is the head
	Next             TokenRow // TokenCurrent, Generation + 1
	Methods          []amr.Method
	Proofs           []amr.Proof
	Fingerprint      amr.Fingerprint
	AuthTime         time.Time
	DropRotatedSince time.Time // rotated rows with RotatedAt at or after it are deleted
}

// RotateOutcome of a Rotate; the zero value refuses.
type RotateOutcome uint8

const (
	RotateUnknown       RotateOutcome = iota // no such token in the family: refuse, no side effect
	RotateRotated                            // successor written pending; the presented token is still current
	RotateReplayed                           // inside the window: return the same successor
	RotateReuseDetected                      // the store has revoked the family in this step
	RotateRetry                              // another rotation of this token is in flight
	RotateRefused                            // family revoked, pending or expired, or the token never left the process
)

// Rotation asks to rotate the token Presented.
type Rotation struct {
	Family     string
	Presented  keyring.Digest
	Next       TokenRow       // TokenPending, Generation = presented + 1
	Successor  keyring.Sealed // nil when there is no grace
	Grace      time.Duration  // 0: a rotated token is always reuse
	Skew       time.Duration  // clock difference tolerated between instances, at both ends of the window
	PendingFor time.Duration  // Config.Deadline: a younger pending successor answers RotateRetry
}

// RotateResult: every field but Outcome is set on a replay only.
type RotateResult struct {
	Outcome         RotateOutcome
	Successor       keyring.Sealed // from the presented row
	SuccessorDigest keyring.Digest // the digest of the head token
	Generation      uint64         // of the head token
}

// Phase says which mint is asking; the zero value is refused.
type Phase uint8

const (
	PhaseUnset Phase = iota
	PhaseSignIn
	PhaseSecondFactor
	PhaseRefresh
	PhaseRecovery
	PhaseReauthentication
)

// AdmitRequest is what the account check sees.
type AdmitRequest struct {
	Subject string
	Methods []amr.Method
	State   amr.CredentialState
	Phase   Phase
	Fresh   bool // this sign-in provisioned or linked the account
	Proofs  []amr.Proof // the set being minted, refreshed or re-authenticated
	// FederatedStandIn is the family's record at PhaseRefresh and
	// PhaseReauthentication, and false at a sign-in phase.
	FederatedStandIn bool
}

// Verdict of an admission; the zero value refuses.
type Verdict uint8

const (
	VerdictRefuse Verdict = iota
	VerdictAdmit
)

// Attrs is application context sealed on the family row; never authorization.
type Attrs struct {
	Version uint16 // the application's schema version
	Data    []byte // at most 4096 bytes
	Rev     uint64 // read it back to SetAttrs
}

// AdmitAll declares, by name, that the application has no account state that refuses a session.
func AdmitAll() Admitter

// Revocation is how soon an ended session stops working; the zero value is refused.
type Revocation struct{ /* unexported */ }

// RevocationMode names the two modes.
type RevocationMode uint8

const (
	RevocationUnset RevocationMode = iota
	RevocationLive
	RevocationStateless
)

// LiveSessions reads the family on every request. lag (0 to 60s) is the longest
// a store handed to Verify may answer from a cache of its own.
func LiveSessions(lag time.Duration) Revocation

// Stateless trusts an access token until it expires, at most maxAccess (1s to 15m).
func Stateless(maxAccess time.Duration) Revocation

// Mode returns the mode.
func (r Revocation) Mode() RevocationMode

// Bound is the lag or the longest access token.
func (r Revocation) Bound() time.Duration

// RotationPolicy says whether refresh exists; the zero value is refused.
type RotationPolicy struct{ /* unexported */ }

// NoRotation declares one long-lived token per sign-in.
func NoRotation() RotationPolicy

// NoGrace declares that a rotated token is reuse from the first instant.
const NoGrace time.Duration = -1

// Rotating sets the grace window (NoGrace, or 1s to 10s), the clock skew
// tolerated between instances (0 to 5s) and the most rotations one family may
// make (1 to 1000000); the refresh after the last one ends the family. A
// re-authentication or a restamp counts as a rotation.
func Rotating(grace, skew time.Duration, maxRotations int) RotationPolicy

// NoTouch declares that a request never writes: idle time runs from creation
// or from the last completed rotation.
const NoTouch time.Duration = -1

// ReadConsistency is the application's statement about its stores and credential reader.
type ReadConsistency uint8

const (
	ReadsUnset     ReadConsistency = iota // refused
	ReadYourWrites                        // every read behind a mint, refresh, re-authentication or restamp sees every committed write
)
```

#### Credential fingerprint

The fingerprint is the keyed digest of everything that can sign a subject in.
It is stamped on every family and compared at mint, at refresh and on every
request, so a credential change that the application's revoke missed still
refuses the session at its next check. The revoke is what ends sessions; the
fingerprint and its epoch are the fence while that revoke is late or lost.

- The message is `Frame(subject, epoch, part...)`: the epoch as 8 big-endian
  bytes, then one part per input kind held, in ascending kind, each
  `Frame(kind, id...)` with ids in byte order, suspended ids included. A kind
  with nothing held or not offered adds no part, so offering a new kind signs
  nobody out. The nesting keeps the encoding one-to-one.
- Fingerprints are never compared as strings; the message is recomputed and
  verified under the key the stored value names, or every key promotion would
  end every session. A key the ring does not hold is an infrastructure failure,
  never a refusal, so a half-rolled key ends nothing. That holds for every value
  that names its key: the stamp, a request's `Since`, the sealed attributes, the
  sealed successor and the confirmation ticket. Nothing is written or recorded
  for it. A token names no key, so by itself it is unknown there and refused; in a
  confirming request one that is not found, beside a ticket under a key the ring
  lacks, is a fault, and one that is found is judged. The rule stops at access
  tokens: one signed under a ring key the instance lacks has a `kid` it does not
  know, and `jwtx` refuses it, so the request is `Unauthorized` and not
  `Unavailable`. That ends no session. A session that has ended or is past a limit is refused all the same, and
  where only the attributes cannot be read, `Verify`, `VerifyFamily` and `Refresh` still
  refuse one whose credentials changed, while `Reauthenticate`, `Restamp` and
  `ConfirmTicket` answer a fault. A token that was rotated away still ends its session.
- The application raises the epoch in the same unit as every credential change:
  set, change, reset, invalidation, removal, enrolment, linking, a clone mark
  set or cleared. It only rises. Zero, like an unanswered kind, is an
  infrastructure failure. Without it, adding and removing a credential would
  restore an earlier fingerprint and revive a refused session whose revoke was
  lost.
- Ids are new on every change and change otherwise never. A password version
  changes on set, change, reset, invalidation and removal, never on a rehash.
  A sign counter, a TOTP time step and a spent recovery code change nothing.
- A suspended credential stays in the message. Setting or lifting a suspension,
  a clone mark among them, raises the epoch, so every session of the subject is
  refused, and sessions the suspended credential proved fail their proof check
  too. A TOTP secret disabled after too many
  failures is held, not suspended: sessions it proved continue and only new use
  is refused.

So any credential change ends every other session of the subject, and the acting
one unless it is re-authenticated or restamped. After restoring a credential
store from backup the application revokes every session, because the restore
brings back an old epoch.

`Since` is the fingerprint read as soon as the subject is known and before any
of its credentials is read: before the digest for a password, carried from the
first step for a second step, after the subject is resolved for a discoverable
passkey or a federated identity (where the proofs-held check closes the gap),
and after the application's own change in the same request.

#### One deadline, one check

`Mint`, `Refresh`, `Reauthenticate` and `Restamp` run under one `Deadline`,
measured by the manager as well as carried in the context, so a slow account
check cannot stretch it; past it is an infrastructure failure. `Activate` receives `now` plus the elapsed time and is
never called late, so an old pending row cannot be activated and the grace
window starts when the successor becomes current. Undoing writes run without the
caller's cancellation. What a hung-up client leaves cannot be used: a pending
family or a pending successor may remain. Instants are truncated to microseconds.

Every reading of the credential state is judged in this order, stopping at the
first failure:

1. every proof is held and not suspended;
2. `Policy.Backed(methods, proofs, state)`;
3. its fingerprint verifies against the reference (`Since`, the stored stamp, or
   for a restamp the first reading); an empty reference verifies nothing;
4. where asked, `Admit` answers admit;
5. the methods meet the higher of the floor and `Require`. A named waiver with a
   `Federated` method lowers the floor only, never `Require`.

The order matters: a changed credential is judged before the floor, so a refresh
that finds both refuses without revoking. A stamp written by a step comes from a
reading that just passed item 3, never a later one. The application answers `FederatedStandsIn`, at every
phase, only while the provider's setting allows the stand-in at the moment `Admit` is asked;
`AdmitRequest.Proofs` names the link, and so the provider. At a sign-in phase it also needs the decision
made at the provider callback, never the method set, or a held factor would be skipped; the callback's
decision alone would let a code redeemed after a withdrawal mint a waived session. A mint that used the
waiver
records it on the family (`Record.FederatedStandIn`), `AdmitRequest` hands it
back, and at refresh and re-authentication the waiver applies only to a family
that carries it: the application may withdraw it and never add it. `AdmitRequest.Proofs` names the link
the family rests on, so the answer can differ by provider, and `Session` and `Info` carry
`FederatedStandIn`.

#### Mint order

1. The request is complete; `Replaces` is read and kept unless it is revoked or
   expired, and only if it is the subject's own; an idle or pending one is kept.
2. Read the state; items 1 to 3.
3. `Admit`; items 4 and 5.
4. `Create` the family and token pending, `ActivateBy = now + Deadline`.
5. Read and `Admit` again, whole check against `Since`, the waiver judged from this second answer; on
   failure revoke the new family. A change committed before this read is seen by it.
6. `Activate`; false revokes the new family. A subject-wide revoke after step 4
   sweeps the pending family, so this fails. One before step 4 finds no family: only
   the credential change or the block it goes with, read in step 5, stops this mint.
7. Record `session_minted`; if it cannot be, revoke the new family and leave the
   replaced one live.
8. Revoke the replaced family, subject-scoped; on failure revoke the new one.
9. Return the token. It never leaves before activation.

The store given to a mint, refresh, re-authentication or restamp commits each
method on its own, on every engine: the account check may do I/O, and under READ
COMMITTED an uncommitted family is invisible to a concurrent revoke. A bound
store therefore refuses `Create`, `Activate`, `Rekey`, `Rotate` and
`EraseSuccessors`; revocations run either way and commit with the change that
caused them.

#### Per request

`Verify`: token grammar (22 to 128 base64url, else no store call); `Lookup` over
one digest per ring key, the returned row matching in constant time and naming
the family; row and record well formed; token current; family active; before
`ExpiresAt` and `LastSeenAt + Idle`;
fingerprint key known and fingerprint verified against the state read now; every
proof held; `Touch` when due. `VerifyFamily` does the same without the token row
and requires family and subject to match. A malformed record (a missing id,
generation, method, proof, fingerprint or time, a zero or unknown state) is a
store fault: an infrastructure failure, never a refusal or a pass, and nothing is
revoked. A well-formed one that is not the one presented (another digest, family
or subject) answers as not found. Both hold wherever a record is read by what a
caller presented, `Replaces` included; either is a store fault in the answer of
`List`. `End` needs only the ids. A refusal writes nothing. A rotated token is
refused here; only `Refresh` judges reuse. A failed `Touch` fails the call. A
session is valid until each limit, not at it, and a clock that moved back
neither refuses a session nor moves its recorded visit back.
`Admit` and the floor are not applied per request: the floor moves only with
what the fingerprint covers, and blocking an account revokes its sessions.

#### Refresh and rotation

A refresh is a mint. A rotation is complete only at `Activate`; until then the
presented token stays current, so a crash or failure between costs the client
nothing. After the same lookup and record checks (record well formed, family live, stamp key known;
a pending token refused):

- **Presented token current.** Past `maxRotations`, revoke. Read the state,
  items 1 to 3 against the stored stamp: failure refuses and writes nothing.
  `Admit` with items 4 and 5: refusal revokes the family, an error writes
  nothing. Make and seal the successor, `Rotate` (a token another request
  rotated meanwhile is judged as rotated, below). Read and `Admit` again, whole
  check. Record `session_refreshed` (if it cannot be, the pending successor is
  left to be replaced and nothing is revoked). `Activate` within the deadline,
  restamping under the active key; a false answer is retry while the family is
  active. Activation makes the new head current, rotates the old one, erases
  older sealed successors, raises the generation and the last-seen instant.
- **Presented token rotated.** `Rotate` decides under the family lock. A reuse
  has revoked the family. A replay opens the sealed successor, verifies it
  against the head digest, applies the whole check once, records and returns the
  same successor, writing nothing; a successor that does not match the head is a
  store fault (infrastructure), so is one under a key the ring lacks, and one that its
  key does not open is retry and never revokes.

The state machine, first matching row:

| Family                            | Token row | Condition                                                           | Outcome  | Writes                                                        |
| --------------------------------- | --------- | ------------------------------------------------------------------- | -------- | ------------------------------------------------------------- |
| not active, or `now >= ExpiresAt` | any       | -                                                                   | refused  | none                                                          |
| active                            | none      | -                                                                   | unknown  | none                                                          |
| active                            | pending   | -                                                                   | refused  | none                                                          |
| active                            | current   | pending successor, `now < CreatedAt + PendingFor`                   | retry    | none                                                          |
| active                            | current   | otherwise                                                           | rotated  | delete any pending row; insert next; set the sealed successor |
| active                            | rotated   | no grace                                                            | reuse    | revoke family                                                 |
| active                            | rotated   | `now < RotatedAt - PendingFor - Skew`                               | refused  | none                                                          |
| active                            | rotated   | `now < RotatedAt + Grace + Skew`, head minus one, successor present | replayed | none                                                          |
| active                            | rotated   | same, successor absent                                              | refused  | none                                                          |
| active                            | rotated   | anything else                                                       | reuse    | revoke family                                                 |

The third-from-last bound covers a request that started before the successor
became current; anything earlier is a wrong clock. An absent successor inside
the window was erased early and is no evidence of theft. Inside the window every
replay returns the same successor; a successor that has itself been rotated is
reuse. `Skew` widens the window for a thief by the same amount. While a first
rotation is pending, a concurrent refresh gets `ErrRetry`
for at most the deadline. Every rotated digest is kept, so detection lasts as
long as the family; `maxRotations` bounds the rows, so whoever rotates in a loop
loses the session. A grace window departs from RFC 9700 section 4.14.2;
`NoGrace` is the strict reading and requires a client to serialise refreshes.
The window must exceed the client's timeout plus one retry; a client retries
after a short, growing pause with the credential it holds then. A thief holding only a rotated token gets the successor inside the window and is detected when one side
rotates and the other presents the older token. A replay runs the same checks as a refresh: a credential
failure refuses and writes nothing, an admission or floor failure revokes the family, and only a replay
that passes writes nothing and returns the successor. An outcome that has no name is a store fault: it
says nothing about the token, so it neither refuses nor ends anything.

#### Re-authentication and restamp

Both change the token of a live family and keep its id (OWASP ASVS 7.2.4).

`Reauthenticate` needs a proof made in this request; a sign-in the session already records is none,
however recent.
`Methods` and `Proofs` are the session's own less those removed or replaced plus
what this request proved, never a list built from current state, which would
prove nothing. `AuthTime` moves only when this request verified a credential held
before the change, or a stolen session could restart, with each change, every window measured from it.

The modifier leaves with its assertion. `mfa` says that one assertion verified the user, and a session
does not record which of its passkeys made it. So `mfa` stays in `Methods` in two cases only: `UserVerified`
names a passkey, one of `Proofs`, that gave it in this request, or the record has `mfa`, records at least
one passkey, and every passkey it records is still among the proofs. Otherwise it is dropped, and the
methods that are left are judged as
always. A session with two passkeys that loses one therefore loses `mfa` too, whichever it was, until a
request names an assertion that verified the user. A record without `mfa` lends none, because another request
of the session may have dropped it: a request that was built before that, or is made again after `ErrRetry`,
does not bring it back. The name is the application's word: that the assertion was made now, and verified the
user, cannot be checked. A name that is no passkey, or is not among the request's own `Proofs`, is ignored
and is no error, because a request may be stepped up with the passkey it removes. It never adds a method. A
refresh, a restamp and a confirming request keep every proof of the record, and an `mfa` it has with them; a
confirming request gains `mfa` by the name of its own passkey, not by one that the record brings.

1. `Get`: active, inside limits, the subject's own. The stored stamp is not
   compared, the application's change just moved it. With `Token`, it must also be the family's current
   token, and `Ticket` must open for this subject and family, name the record's generation, be younger than
   `ConfirmWindow` (15 minutes) and name an added passkey that this request proved; methods and proofs are
   then the record's plus the request's, `AuthTime` the record's and `Since` the ticket's. One of `Token`
   and `Ticket` without the other, or a `Ticket` with a `Since` or `AuthTime`, is a programming error.
2. Read the state; whole check against `Since`; nothing written on refusal.
3. `Rekey` on the generation of step 1. Lost: refused if the family ended, else
   retry. An error leaves unknown whether the new token was written, and nobody
   holds it, so it revokes the family. If that revoke fails too, the error says
   that the family may still be live and carries both causes. Every revoke of
   steps 3 to 6 runs without the caller's cancellation and under a new deadline.
4. Read again, whole check; any failure revokes the family, whose new token was
   never delivered.
5. Record; if it cannot be, revoke the family.
6. Return within the deadline, else revoke.

`Restamp` keeps a session across a credential it has just added with no new
proof. It runs the same steps but takes methods, proofs and `AuthTime` from the
record, so it cannot change what the session proves. Step 2 first requires that
the stored stamp verifies against `Before`, and that the state now differs from
`Before` only by `Added` (not empty, each added id new, none removed, no suspension changed on an earlier id, the epoch exactly one higher;
an added id may be suspended, as a conditionally created passkey is, and proves nothing): a stamp stale for any other reason is
refused. `Before` is read before the first credential write of the unit, `Added` holds every credential the unit
added, a generated sheet included, and a unit raises the epoch exactly once, so any other change since
that read leaves the epoch two higher and is refused. Without the exact count a change that leaves ids
and suspensions as they were, its revoke lost, would be covered. A credential that raises
the floor above the session's methods is refused with nothing written.

`ExpiresAt` never moves. The old head is deleted, as are rotated rows still in
the window, so a slow tab cannot end the session just stepped up; older rotated
rows are still detected. A browser serialises refresh with both calls.

A subject's **first passkey** raises the floor, and a `none` registration proves
nothing, so the application asserts the key in a confirming request or ends the
session. That request cannot pass the session middleware, so the registration request calls `ConfirmTicket` after
its commit: the stored stamp must verify against `Before` and the state differ only by `Added`, as in
`Restamp`, with a passkey among `Added`; it seals the generation, the fingerprint of that reading and
`Added` under `session.confirm` and writes nothing. The confirming request passes that ticket, the
assertion's method and proof and the cookie as `Token`; `Since` is the ticket's fingerprint and methods,
proofs and `AuthTime` are the record's. The two checks refuse a family already stale before the write
and a change between the commit and the ticket, and `Since` any change after it. A fingerprint read
after the commit would cover a change that landed just before the read.

#### Revoking, listing, erasing, attributes, modes

`End` is logout: any token of the family, in any state, with no limit,
fingerprint or admission check, so a stale cookie or a running refresh cannot
keep a session alive; unknown tokens answer nil. A token carries no key id, so
an instance whose ring lacks the key a session was written under cannot find it:
`End` answers nil there and the session lives until another instance ends it or
it expires. A swept, purged or invented cookie looks the same, and a sign-out
is no error for one. The order of a rotation prevents it: a key reaches every
instance before any instance writes under it. A token re-authentication
replaced names nothing, so a holder of a verified access token also calls
`Revoke`. `Revoke` is subject-scoped, so
a family id from a log ends nobody else's session, and answers alike for
another's and an unknown id. `RevokeSubject` keeps a family id, never a token.
Removals write first and record after; one that cannot be recorded stands, and
the caller commits it, also inside its own transaction. `Revoke` and `End`
record only when they ended something. `List` returns live families without
attributes or digests. `Purge` leaves a tombstone so a racing mint cannot bring
a session back. Expired
and revoked rows are the application's housekeeping; tombstones, a live family's
rotated rows and an adopted family before its `ExpiresAt` are never removed.

Attributes (at most 4096 bytes) are context, never authorization: sealed on the
family row, zeroed by revoke and purge, never listed, never carried to a new
sign-in; a value its key does not open refuses the session, and one under a key the
ring lacks is an infrastructure failure.

`Adopt` moves a session of another system in, once. It looks the token up under
every key of the ring, then creates the family under an id that is a hash of the
token and needs no key. So a backfill can run any number of times: a session that
was ended, erased or re-keyed here is never adopted again, after a promotion, after
the first key was retired, and when instances with different rings run at once, since
the id is the primary key of the families. It answers false for one that was moved
before, for an expired one, for a purged subject and for one that a revoke ended
during the call. After an error a rerun answers false once the family was written: a
person whose session was left half-way signs in again. A store forgets a family once
`ExpiresAt` has passed, and `Adopt` refuses to move one from then on, which is why
that instant is the same on every run. The id tells whoever reads it nothing about a
token of 128 random bits; it is no digest to look a token up by, and a token from a
weaker source must not be adopted. Until every session was moved the application ends
one in the other system as well, on a sign-out, a revoke and a change of a credential:
`End` and `RevokeSubject` find none that was not moved, and the next run would move it.
It ends it there first and here second. A session can also end in both systems during its
move. So the application reads the fingerprint before the old row, and after a move that
reported true or an error it reads the row again and ends the session here when the row is
gone. In the other order `End` can come before the move and find nothing, and the second
reading still finds the row. `Adopt` checks neither strength nor admission, and `Verify`
never asks for admission: the application moves no session a sign-in would refuse, that of a
blocked or unverified account included. **Residual:** a run that dies between `Adopt` and
the second reading, or whose `End` fails there, leaves a session that was signed out in
between, and no later run looks at it. Where the old store can hold a row locked, the
application avoids it: it holds the old row locked from its reading until `Adopt` has
returned. A sign-out then waits, deletes the row and ends the session in both systems, and
no second reading is needed.

`LiveSessions` reads the family per request; an application's cache in front of
the per-request store states its bound as `lag`, evicts on revoke, never extends
on error and is never used by the minting calls. Access-token holders read
methods and authentication time from the record when they have it. `Stateless(max)` trusts an
access token until `exp`, so an ended session works for at most `max` plus the
verifier's leeway; a verifier with a longer lifetime is refused at start. In
both modes the library does not tie `exp` to the session: set `Claims.ExpiresAt`
to the earlier of `now` plus the issuer's `Lifetime` and `Session.ExpiresAt`.

#### Atomic store methods

Every method that changes a family first updates its row, which takes the lock;
the lock order is subject, then family.

- `Create`: family and token together or not; never beside a tombstone. It answers
  `ErrPurged` for a purged subject and `store.ErrDuplicate` for a held family id or
  digest.
- `Get`, `Lookup`: one snapshot; `Lookup` compares digests as bytes. `List`: one
  snapshot of a subject's live families, attributes left out. In Redis it is two
  reads: a family that begins between them can be missing, so the list can be
  empty when that family replaces the only one.
- `Activate`: one winner; never on a revoked or late family.
- `Rekey`: compare-and-set on the generation.
- `Revoke`: subject-scoped, one decision on the family row.
- `RevokeSubject`: every family created before the call, rotations in flight
  included; holds the subject lock so a create cannot slip inside a caller's
  transaction.
- `Rotate`: one decision under the family lock.
- `EraseSuccessors`: one family at a time, under its lock.
- `Touch`: only forward. `SetAttrs`: compare-and-set on the revision.
- `Purge`: one unit, families locked before tokens are deleted, so a rotation
  cannot leave a row behind.

A store without transactions does each method as one atomic script under the same conditions; its Purge
may take two, when no session of the subject is usable after the first and a repeat completes it.

The Redis layout is `redisstore`'s. Whatever the layout, what a revoke must
write does not grow with rotations, so a rotating holder cannot starve it. How long it waits for its turn is
up to the database: on SQLite one holder on a second connection can keep it waiting for seconds (§6.19).

#### Persisted formats

| Value               | Form                                                                                                                       | Rotation                                                                                                          |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| token               | 32 random bytes, base64url; never stored                                                                                   | -                                                                                                                 |
| token digest        | `keyring.Digest` of the string, purpose `session.token`                                                                    | a removed key refuses                                                                                             |
| family id           | 16 random bytes, base64url; adopted: of SHA-256 over `Frame("go-auth/session/adopted/v1", token)`                          | -                                                                                                                 |
| fingerprint         | base64url `keyring.Digest`, purpose `session.fingerprint`                                                                  | a removed key ends no family: a check of the stamp faults, and a token whose own digest names that key is unknown |
| sealed successor    | purpose `session.successor`, bound to family and both digests                                                              | unopenable: retry; no key: a fault                                                                                |
| sealed attributes   | purpose `session.attrs`, bound to subject, family, version                                                                 | a removed key fails the session                                                                                   |
| record              | methods, proofs (kind and id), the stand-in flag, microsecond instants                                                     | input kinds are never renumbered                                                                                  |
| confirmation ticket | `keyring.Sealed`, `session.confirm`, AD `Frame(subject, family)`; version 1, generation, expiry, fingerprint, added proofs | lives at most 15 minutes                                                                                          |

The digest is over the token string, so existing tokens of 22 to 128 base64url
characters can be adopted (`Adopt`). Deploy a key verify-only everywhere before making it
active; retire it only after every session that began or was refreshed under it has
expired. A session that goes on under a newer key is no reason to go sooner: the
tokens it rotated under the old one end no session once that key is gone.

#### What the application keeps to

1. Read `Since` before the credential.
2. Stores and reader behind the four minting calls and `ConfirmTicket` read their own writes.
3. Give those calls stores outside any transaction.
4. Revoke the subject's other sessions on every credential change and raise the
   epoch with it. In one database they commit together; otherwise record the
   revoke as owed in the change's commit, retry until acknowledged, do not report
   the change done before, and run it before any further change.
5. Set `Replaces` to the request's own family; end another subject's with `End`.
6. Clear a clone mark only after revoking every session, and raise the epoch.
7. Block an account, then revoke, in one transaction where possible: `Admit` is not asked per request.
   Withdrawing a federated stand-in (setting, connection, link) turns the setting off first, then runs
   `RevokeSubject` for every linked subject, so that the mint's second `Admit` or the revoke catches
   every mint in flight. The off is committed before any revoke that does not commit with it, and `Admit`
   reads the setting from the writer, never a replica or a cache. `List` is no route for it: it returns
   active families only, so a pending one
   escapes. A refresh answering false only catches what was missed, and without rotation there is none.
8. Write the cookie only from `Issued`; clear it only at logout, or a slow tab
   deletes what a fast one wrote.
9. Log out with `End`.
10. Re-authentication gets surviving proofs plus new ones (with a ticket, only the new ones) and moves
    `AuthTime`
    only for a credential held before. It names the passkey that verified the user in this request
    (`UserVerified`), if one did: a session gains `mfa` only so, and keeps it only so once one of its
    passkeys is gone. A restamp gets a `Before` read before the write.
11. `Sweep` at least once a minute: the last rotated row holds the live token
    sealed until the next rotation or sweep. A run its deadline cuts off is repeated;
    each goes on where the last one stopped. Instances sharing a store share one
    rotation policy.
12. One `Manager` per session store.

#### Audit events, dependencies

`session_minted`, `session_refused` (every refusal, with a reason),
`session_refreshed`, `session_reuse_detected`, `session_reauthenticated` (also a
restamp), `session_revoked`, `subject_sessions_revoked`,
`subject_sessions_purged`. No event carries a token, digest, attribute or
credential material. A replay rate per family and every reuse detection are
worth an alert. A refusal that cannot be recorded keeps its sentinel and
also matches `audit.ErrNotRecorded`; a grant that cannot be recorded is not
handed out and a removal stands, both returning only `ErrNotRecorded`. An error of a store or a callback
that carries a sentinel of any package but `store.ErrNotFound` is kept as text only, so an outage matches
none of them. From `Create`, `ErrPurged` is an answer, and to `Adopt` so is `store.ErrDuplicate`, unless
another sentinel is beside it.

Dependencies: standard library, `keyring`, `audit`, `store`, `amr`.

#### Out, and residuals

- No sender-constrained tokens or device binding: a stolen cookie works until
  the session ends or reuse is detected.
- No concurrent-session limit (build it from `List` and `Revoke`; a subject-wide revoke
  works through every session the subject has, so an application should have one), no built-in
  cache, no re-sealing on demand, no second lifetime profile (use a second
  `Manager` and store).
- The attribute revision is not authenticated: whoever writes the database can
  put back an older sealed value of the same family. Stored digests are compared
  as stored bytes, never against a fresh digest under the active key.
- A response lost after a re-authentication or restamp, or for longer than the
  grace window after a refresh, signs the user out.
- When the revoke after a failed `Rekey`, or after a failure behind it, fails
  too, the family may stay live, under its old token or under its new stamp and
  one nobody holds, until a revoke, a credential change or a limit ends it.
- An application that does not raise the epoch can revive a refused session if
  a revoke is lost. `Restamp` cannot tell which session added a credential, nor
  `Reauthenticate` when a proof was made.
- A subject-wide revoke does not stop a sign-in whose family is written after it,
  one that was already under way included; blocking is `Admit`'s answer. Redis replication can lose a revoke on failover, which the
  fingerprint does not cover for a logout.

#### How it is proven

`sessiontest` runs on the in-memory store, SQLite, Postgres and Redis, forcing
interleavings through the harness seam (rotate and activate against revoke,
purge, re-key and each other; re-key against another re-key and the revoke of
its family; create inside and outside a caller's
transaction), including revocation against a holder rotating without pause.
Mutant stores that must fail cover each condition of the state machine, the
tombstone, subject scoping and locking, lock order, digest comparison and
successor erasure. Every numbered step of mint, per request, refresh,
re-authentication and restamp has a test that fails when the step is removed,
including credential changes between the two readings and a revoke left out with the epoch held fixed.
The confirmation ticket, the exact epoch step, the replay refused by admission and the withdrawn
stand-in each have their own attack test (`TestReauth_ByTokenRefusesStampStaleBeforeTheWrite`,
`TestReauth_RekeyErrorRevivesNoStaleFamily_CWE613`, `TestReauth_RekeyErrorAndTheCallerIsGone_CWE613`,
`TestReauth_RekeyErrorAndTheRevokeFails`,
`TestReauth_ByTokenRefusesChangeBetweenCommitAndRecord`, `TestReauth_ByTokenWithoutTicketRefused`,
`TestReauth_ByTokenRefusesCallerAuthTime`, `TestReauth_TicketBoundToFamilyGenerationProofAndWindow`,
`TestReauth_MFADoesNotOutliveItsAssertion_CWE287`, `TestReauth_ANameThatBacksNothing_CWE287`,
`TestReauth_AStaleRequestDoesNotRestoreTheMark_CWE287`,
`TestReauth_ACallMadeAgainDoesNotRestoreTheMark_CWE287`,
`TestReauth_AConfirmingRequestNamesItsOwnPasskey_CWE287`,
`TestRestamp_RefusesEpochRaisedTwice`, `TestRestamp_SuspendedAddedProvesNothing`, `TestReplay_AdmitRefusalRevokes`,
`TestRefresh_StandInWithdrawnForOneProvider`, `TestFederated_StandInWithdrawalRevokes`,
`TestFederated_StandInWithdrawnBetweenCallbackAndRedeem`). Fuzz targets: the token grammar, the
fingerprint encoding, the ticket, a sequence of calls, and `mfa` over a sequence of re-authentications.

Built today: the suite and its in-memory store. The runs on SQLite and PostgreSQL are in the SQL
test module, `internal/sqltest` (`TestSessionStore_PassesSuite`), those on Redis in the module `redisstore`, in a test of the same name.

### 6.11 `httpmw`: credentials around the application's handlers

`httpmw` writes and reads one hardened cookie, refuses cross-origin state changes, resolves the
client address under a stated proxy policy and authenticates a request from a session token or a JWT
access token. It serves no route, never creates a session, never writes a cookie on a request it
authenticates and decides no authorization.

```go
type SameSite uint8 // zero refused; Strict, Lax; None does not exist
type CookieConfig struct{ Name string; SameSite SameSite } // both required
func NewCookie(cfg CookieConfig) (*Cookie, error)         // "__Host-" name; forces Secure, HttpOnly, Path=/
func NewLoopbackCookie(cfg CookieConfig) (*Cookie, error) // development: no "__", no Secure, loopback Host only
func (c *Cookie) Set(w http.ResponseWriter, r *http.Request, value keyring.Secret, expires, now time.Time) error
func (c *Cookie) Clear(w http.ResponseWriter, r *http.Request) error
func (c *Cookie) Read(r *http.Request) (keyring.Secret, bool)

type GuardConfig struct { // every field required
	Trusted []string
	Audit   audit.Logger
	Refuse  func(w http.ResponseWriter, r *http.Request, reason audit.Reason, logErr error)
}
func NewOriginGuard(cfg GuardConfig) (func(http.Handler) http.Handler, error)
func NewStrictOriginGuard(cfg GuardConfig) (func(http.Handler) http.Handler, error)

func Direct() ProxyPolicy
func TrustedProxies(header string, nets ...netip.Prefix) ProxyPolicy
func NewClientAddr(p ProxyPolicy) (*ClientAddr, error) // refuses the zero policy
func (c *ClientAddr) Addr(r *http.Request) (netip.Addr, error) // never invalid with a nil error
func CleanPath(r *http.Request) string // path.Clean, no trailing slash, lower case

type Extractor func(r *http.Request) (value keyring.Secret, present bool) // zero Secret: unusable
func Bearer() Extractor
func FromCookie(c *Cookie) Extractor
type Stores func(r *http.Request) (session.Store, session.CredentialReader, error)

type SessionConfig struct {
	Extractors   []Extractor
	Manager      *session.Manager
	Stores       Stores
	Unauthorized http.Handler
	Unavailable  func(w http.ResponseWriter, r *http.Request, err error)
	Now          func() time.Time // nil is time.Now
}
func NewSessionMiddleware(cfg SessionConfig) (func(http.Handler) http.Handler, error)
func SessionFrom(ctx context.Context) (session.Session, bool)

type AccessConfig[T any] struct { // as SessionConfig, plus
	Verifier *jwtx.Verifier[T]    // the Manager must revoke by LiveSessions
	// ...
}
func NewAccessMiddleware[T any](cfg AccessConfig[T]) (func(http.Handler) http.Handler, error)
type StatelessConfig[T any] struct { /* no Stores; Manager must be Stateless */ }
func NewStatelessAccessMiddleware[T any](cfg StatelessConfig[T]) (func(http.Handler) http.Handler, error)
func ClaimsFrom[T any](ctx context.Context) (jwtx.Claims[T], bool)
```

Every config field but `Now` is required; a nil or typed-nil dependency, an empty extractor list or a
nil extractor is refused at construction. The stateless constructor also refuses a verifier whose
`MaxLifetime` exceeds the manager's bound.

#### The cookie

`__Host-` makes the browser require `Secure`, `Path=/` and no `Domain`, so neither a sibling subdomain
nor plain HTTP can plant or overwrite it. `SameSite` is a required choice; `None` would send the
cookie cross-site. The value is 1 to 3072 characters of `A-Za-z0-9-_.` (opaque tokens and compact
JWS). Two cookies of the name read as present and unusable, since which is genuine cannot be known; so
does a value in quotes, which `net/http` strips, because one value has one spelling. The length of the
name is not limited: a browser may refuse a cookie whose name and value together exceed 4096 bytes, as
Chrome 158.0.8127.88 does. `net/http` drops values with control, non-ASCII or stray quote bytes, which
then read as absent. `Set` writes `Max-Age` rounded up; `Clear` writes `Max-Age=0` and a past
`Expires`. The loopback profile checks `Host`, ignoring the port; elsewhere `Set` and `Clear` fail and
`Read` is false. Behind a proxy on the same machine every visitor's `Host` can be loopback, so it
never serves production. An application that develops over plain HTTP on another host name is not
served.

The package scans the `Cookie` header itself, so that nothing is copied for a cookie it refuses, and a
differential fuzz target holds it to what `net/http` finds, up to one limit. In a request with more
than 3000 cookie pairs every cookie reads as absent, and no pair is looked at. The pairs are counted
as `net/http` counts them, over all `Cookie` lines and the empty ones too, and 3000 is its default in
Go 1.26.12 (`GODEBUG` `httpcookiemaxnum`). The number is fixed: a deployment that raises the limit of
`net/http` is still bound by 3000 here.

#### The origin guards

Both check every method but `GET`, `HEAD`, `OPTIONS`, so no state change sits on a safe method and a
WebSocket upgrade checks its own `Origin`. A trusted origin is written as a browser writes it
(`https://host[:port]`, or `http://` for `localhost`, `127.0.0.1`, `[::1]`; lower case, no path, no
default port; `*` and `null` refused; list non-empty; no `localhost` in real deployments). More than
one `Origin` or `Sec-Fetch-Site` header is refused, because the standard library reads only the first.
The lenient guard passes `same-origin` or `none`, else needs a trusted `Origin`; without
`Sec-Fetch-Site` a request with no `Origin` passes and an `Origin` must be trusted or name the
request's host (scheme ignored: send HSTS, or use the strict guard). The strict guard, for endpoints
only the application's own pages call, requires an `Origin` byte-equal to a trusted one and a
`Sec-Fetch-Site`, if present, of `same-origin` or `same-site`.

The lenient guard decides by its own rules and does not call `net/http.CrossOriginProtection`. It
passes nothing that one refuses (Go 1.26.12 and 1.27.5, held by a differential fuzz target), and
refuses five kinds of request that it passes: no `Host` with an `Origin` that has none either, such as
`null`; an `Origin` that names the request's host and is not exactly `http://` or `https://` and that
host; a present and empty `Origin` or `Sec-Fetch-Site`; a second header of either name; an `Origin`
that repeats a `Host` which is none, such as `a:0`.

A refusal stands even if its event fails, and `Refuse` gets the logging error; it writes the response,
and one that writes nothing leaves an empty 200 with the handler still not called. A second header of
either name is the reason of that header. Otherwise the lenient guard's reason is `fetch_site` when
`Sec-Fetch-Site` was present, else `origin`; the strict guard's is `origin` for
the `Origin` rule and `fetch_site` otherwise. A guard stands before every unsafe cookie-reachable
route, sign-in and sign-out included, or a cross-site form signs a visitor into the attacker's
account.

#### The client address

1. Parse the peer from `RemoteAddr`, unmap and unzone before any comparison; unparsable is an error,
   and so is an address without a port: `net/http` writes the address and the port of a TCP peer, so a
   bare one comes from code that replaced `RemoteAddr`, often with a header the client sent.
2. Under `Direct`, or with the peer in no trusted network, answer the peer without reading the header.
3. Else join all header lines and walk from the right, ignoring empty elements (`ip`, `ip:port`,
   `[ipv6]`, `[ipv6]:port`); the first address outside the trusted networks is the client, and nothing
   to its left is parsed, since no trusted party vouches for it.
4. A reached element that does not parse or is longer than 128 bytes, or an empty list, is an error;
   all trusted gives the leftmost.

The header must be one trusted proxies set or append to, or forward only from a source they restrict
to the party that sets it; a passed-through header is the client's claim. A trusted-network request
without it is an error, as is a peer without an IP (a Unix socket): that deployment is not served.
`Forwarded`, empty header names or network lists, invalid or IPv4-mapped prefixes and zero-bit
prefixes are refused: a zero-bit prefix hands every client its address. Budgets bucket with
`attempt.Network` (/64 and /48 for IPv6). `CleanPath` exists so spellings of one route share a budget;
an application with two mount prefixes folds them, and one with matched patterns keys on the pattern.
A network list too narrow makes every client the proxy, so one client can spend everyone's budget;
too wide lets a client inside it choose its address. Clients behind one carrier-grade NAT share a
bucket, and a /48 many subscribers share needs a higher limit.

#### Authentication

Extractors are tried in order and the first that reports present decides: a broken bearer header
beside a valid cookie is refused, or one layer could treat the request as bearer while another
authenticates the cookie. `Bearer` is present when any `Authorization` header has the scheme, and
unusable with several headers or a value that is not one `token68` of at most 8192 characters; blanks
before the scheme are no part of the value (the HTTP/2 server of `net/http` hands them on as sent), so
such a header decides as any other; no query or body token is read. The session middleware extracts,
calls `Stores`, `Manager.Verify`; `session.ErrInvalidSession`, absent or unusable is `Unauthorized`,
any other error `Unavailable`. The access middleware verifies the JWT, refuses a claim set without
`sid`, and calls `Manager.VerifyFamily(sid, sub)`, then puts claims and session on the context;
authorize on `SessionFrom(ctx).Methods`, never the token's `amr`, which is as old as the token. The
stateless middleware reads no store, so a revoked family's tokens work until `exp` plus leeway. A
token of another family is refused by the typed verifier. An outage is never "not signed in" and never
authenticated. A `Now` that answers the zero time is a programming error and authenticates nobody:
where the token is judged, the session and access middleware answer `Unavailable`, and the stateless
one, whose configuration has no such answer, `Unauthorized`.

#### Invariants

1. Guards wrap authentication, which wraps the handler.
2. No state change on a safe method.
3. The middleware never mints, refreshes or clears: sign-in mints a new family, so a planted value is
   never promoted, and a request whose token just rotated elsewhere must not clear its successor.
4. One unauthorized answer for every cause; where bearer is accepted it carries
   `WWW-Authenticate: Bearer` (RFC 6750 section 3).
5. The application marks a response that sets a credential `Cache-Control: no-store`.

Persisted formats and stores: none of its own (the stores are `session`'s; the cookie value and bearer
header are opaque here). Audit: `RequestRefused` with `origin` or `fetch_site`, no header value;
a refused access token (signature, claims, missing `sid`) records no event, and the refusals `session`
makes are recorded there. Depends on the standard library, `keyring`, `audit`,
`amr`, `session`, `jwtx`; no router, no WebAuthn library.

Deliberately out: CSRF tokens, CORS and Content-Type rules (`SameSite` plus the guard answer CSRF);
`Forwarded` (RFC 7239) and hop-count proxy policies (a hop count believes whoever connects); error
handler, forbidden response and role checks (authorization is the application's). Residuals: no
sender-constrained tokens, so a holder of a cookie or bearer token is its subject until it ends; an
access token issued before a re-authentication lasts until it expires or its family is revoked.

Proof: package tests named for the attack (cookie tossing, login CSRF, forged forwarded entries,
broken bearer beside a cookie, refresh token as access, store outage), and fuzz targets for the
trusted-origin parser, the header walk, the guards over request headers and both extractors.

### 6.12 `oidcrp`: relying party

`oidcrp` runs the relying-party handshake of OpenID Connect and of a plain
OAuth 2.0 profile and returns what the provider proved. It never looks up,
creates or links an account, never turns a provider's statement into a session
method, never refreshes a provider's tokens and serves no HTTP route. The full
contract is the package documentation and its suite.

#### Shape

```go
type Protocol uint8           // ProtocolUnset refuses; OIDC, OAuth2
type ProviderSource uint8     // SourceUnset refuses; Configured, RequestChosen (picked by request input)
type IssuerRule uint8         // IssuerUnset refuses; ExactIssuer, TenantTemplate ({tenantid})
type EmailProof uint8         // unset refuses; NeverProven, ClaimEmailVerified, ClaimDomainOwnerVerified, PrimaryVerifiedEmail
type ResponseIssuerRule uint8 // unset refuses; ResponseIssuerRequired, ResponseIssuerIfAdvertised
type DomainAuthority uint8    // unset refuses; NoDomainAuthority, HostedDomainClaim, MemberOfIssuingTenant
type ClientAuth uint8         // unset refuses; ClientSecretBasic, ClientSecretPost, ClientAuthDiscovered

// Provider is data: ID, Source, Protocol, Issuer, IssuerAliases, IssuerRule, DiscoveryURL,
// ClientID, ClientSecret, ClientAuth, RedirectURI, SharedRedirect,
// SharedRedirectWithoutIssuer, Scopes, Algorithms, Endpoints (OAuth2), EmailProof,
// Authority, ProviderDomains, ResponseIssuer, ConsumerDomains, RefusedTenants,
// GrantErrors, ExternalEntry, ReturnTokens, Claims (allow-list).
func (p Provider) Validate() error // also run by Static, Begin, Complete and LogoutURL

func GenericOIDC(issuer string) Provider
func Google() Provider
func Microsoft() Provider // work and school accounts
// GitHub() is designed below and is not part of version 2.0.

type ProviderResolver interface {
	// Resolve returns store.ErrNotFound for an unknown id.
	Resolve(ctx context.Context, id string) (Provider, error)
}
func Static(providers ...Provider) (ProviderResolver, error)

// Config, every field required: HTTP *httpx.Client, Audit audit.Logger, Cookie CookieMode
// (HostCookie or LoopbackCookie), FlowTTL (1-15 min), HandoffTTL (10 s-2 min),
// MetadataTTL (1 min-24 h), ClockSkew (1 s-5 min).
func New(cfg Config) (*Client, error)

func (c *Client) Begin(ctx context.Context, flows store.FlowStore, pr ProviderResolver, req BeginRequest, now time.Time) (Begun, error)
func (c *Client) Complete(ctx context.Context, flows store.FlowStore, pr ProviderResolver, cb Callback, now time.Time) (Result, error)
func (c *Client) Handoff(ctx context.Context, flows store.FlowStore, res Result, payload []byte, now time.Time) (keyring.Secret, error)
func (c *Client) Redeem(ctx context.Context, flows store.FlowStore, code keyring.Secret, r *http.Request, now time.Time) (payload []byte, clear *http.Cookie, err error)
func (c *Client) LogoutURL(ctx context.Context, p Provider, idToken keyring.Secret, postLogoutURI string, now time.Time) (string, error)
func SafeReturnPath(s string) bool

// BeginRequest: ProviderID, Intent (SameOriginPost, ExternalEntry), Purpose (SignIn, Link),
// Subject and Session (Link only), ReturnTo, LoginHint, AppData (at most 2 KiB).
// Callback: Request, Route (provider id of the matched redirect URI, "" on a shared one),
// Subject and Session of a live session presented with the request.
// Begun: RedirectURL, Binding (the cookie that binds the flow to the browser).
// Result: Verified, Purpose, Subject, Session, ReturnTo, AppData, Tokens, Clear.
// Tokens: Access, Refresh, IDToken, AccessExpiresAt, RefreshExpiresAt.
// Endpoints: Authorization, Token, User, Emails (empty only with NeverProven).

type Verified struct {
	ProviderID, Issuer, Subject, Tenant            string // Issuer concrete; Subject never empty
	Email, UnprovenEmail, UnprovenEmailSource      string // Email only when proven
	EmailDenied                                    bool
	AuthorityDomain                                string
	AuthTime                                       time.Time
	Upstream                                       Upstream // provider's amr and acr: information only
	Claims                                         json.RawMessage
}

var ErrRefused, ErrInvalidCallback, ErrNoEndSession error
// *ProviderError matches ErrInvalidCallback: a bound, unspent flow got a provider error.
// ProviderError: Code, Purpose, AppData (returned from the BeginRequest), Clear (expires the
// binding cookie; send it).
```

Every zero value refuses: client, result, callback and every enum. `Handoff`
takes at most 8 KiB and only a `Result` that `Complete` returned; `LoginHint` is
at most 254 bytes and never stored. A nil store or resolver is an error before
anything is read, spent or sent. Provider `Tokens` are returned only with
`ReturnTokens`, their expiries counted from `now` and zero when not stated.

#### Provider rules

`Validate` refuses, beyond the required fields:

- an issuer, discovery URL or endpoint that is not absolute https with a host and
  no user info, fragment or empty query; an issuer with a query, since the discovery
  path is appended to it; a redirect URI that is neither absolute https like the
  others nor http on a loopback host;
- an alias that is empty, over 255 bytes, not UTF-8 or holds a space or control character.
  Aliases are compared byte for byte and never fetched;
- `TenantTemplate` without `{tenantid}` exactly once, without `DiscoveryURL`,
  with aliases, or with `RequestChosen`: a tenant's row is one exact issuer;
- `DiscoveryURL` without `TenantTemplate` or off the issuer's origin, or a row
  could claim any issuer and sign with its own keys (OIDC Discovery 4.3);
- `RequestChosen` with any domain authority: whoever chose the connection
  controls its claims;
- `MemberOfIssuingTenant` without `ConsumerDomains`, or with an entry that is no
  ASCII domain name; letter case and one final dot make no difference;
- a list that no rule of the same provider reads, whatever is in it: whoever wrote it
  believes that it does something, and a deny list would deny nobody. `RefusedTenants`
  and `Algorithms` are only for `OIDC`, `IssuerAliases` only for `OIDC` and
  `ExactIssuer`, `ConsumerDomains` only for `MemberOfIssuingTenant`, `ProviderDomains`
  only for `HostedDomainClaim`. The error names the list;
- a list entry that can match nothing: the rule of the list would be off for that
  entry and nothing would say so. An entry of `RefusedTenants` is letters, digits and
  `-` under every issuer rule (the grammar of a tenant; letter case makes no
  difference). An entry of `ProviderDomains` is a lowercase ASCII domain name without
  a final dot. An
  entry of `GrantErrors` has the characters of RFC 6749 5.2 and no space at either
  end. The error names the list and the place of the entry, such as
  `RefusedTenants[0]`, and never its value;
- an algorithm outside RS256/384/512, PS256/384/512, ES256/384/512, EdDSA;
- `OIDC` without the `openid` scope or without `Algorithms`, or with `Endpoints` or
  `PrimaryVerifiedEmail`;
- `OAuth2` with a tenant template, `ClientAuthDiscovered`, a claim-based email
  proof, any authority, or a missing authorization, token or user endpoint; without
  an emails endpoint unless the proof is `NeverProven`; with authorization or token
  endpoint off the issuer's origin; and, when `RequestChosen`, user or emails endpoint
  off it. Nothing signed binds that profile's issuer, so its endpoints must;
- `SharedRedirect` without `RequestChosen`; `ExternalEntry` with it;
  `SharedRedirectWithoutIssuer` without `SharedRedirect` or with
  `ResponseIssuerRequired`.

An origin is scheme, host without letter case, and port (443 by default).

`Static` also refuses a duplicate id and one redirect URI on two providers unless
both set `SharedRedirect`; a resolver over rows keeps URIs distinct itself.

#### Presets

A preset is a value, not a constructor with logic. The application adds `ID`,
`Source`, `ClientID`, `ClientSecret` and `RedirectURI` and may change any field.

**The GitHub preset is not part of version 2.0.** It needs the observed responses of
real GitHub apps first, and it has no date. What this section says about it is its
design, taken from GitHub's documentation and not tried against GitHub.

| Field           | `GenericOIDC(issuer)` | `Google()`                             | `Microsoft()`                                                                           | `GitHub()`, not in 2.0           |
| --------------- | --------------------- | -------------------------------------- | --------------------------------------------------------------------------------------- | -------------------------------- |
| Protocol        | OIDC                  | OIDC                                   | OIDC                                                                                    | OAuth2                           |
| Issuer          | the argument          | `https://accounts.google.com`          | `https://login.microsoftonline.com/{tenantid}/v2.0`                                     | `https://github.com/login/oauth` |
| IssuerAliases   |                       | `accounts.google.com`                  |                                                                                         |                                  |
| IssuerRule      | exact                 | exact                                  | tenant template                                                                         | exact                            |
| DiscoveryURL    | derived               | derived                                | `https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration` |                                  |
| ClientAuth      | basic                 | post                                   | post                                                                                    | post                             |
| Scopes          | openid email profile  | openid email profile                   | openid profile email                                                                    | `user:email`                     |
| Algorithms      | RS256 PS256 ES256     | RS256                                  | RS256                                                                                   |                                  |
| EmailProof      | email_verified        | email_verified                         | domain owner verified                                                                   | primary verified email           |
| Authority       | none                  | hosted domain                          | member of issuing tenant                                                                | none                             |
| ProviderDomains |                       | `gmail.com`                            |                                                                                         |                                  |
| ResponseIssuer  | if advertised         | required                               | if advertised                                                                           | required                         |
| ConsumerDomains |                       |                                        | see below                                                                               |                                  |
| RefusedTenants  |                       |                                        | `9188040d-6c67-4c5b-b112-36a304b66dad` (personal accounts)                              |                                  |
| GrantErrors     |                       |                                        |                                                                                         | `bad_verification_code`          |
| Claims          | name                  | hd name given_name family_name picture | oid name preferred_username                                                             | login name avatar_url            |

`Microsoft()` sets `ConsumerDomains` to `gmail.com`, `googlemail.com`,
`outlook.com`, `hotmail.com`, `live.com` and `msn.com`: consumer mail domains of
the Google and personal Microsoft accounts for which `xms_edov` is also true
(each is in the public list at
<https://github.com/Kikobeats/free-email-domains>). The list is not complete and
an application may extend it.

`ExternalEntry` and `ReturnTokens` are off in every preset. GitHub's endpoints are
`https://github.com/login/oauth/authorize`,
`https://github.com/login/oauth/access_token`, `https://api.github.com/user` and
`https://api.github.com/user/emails?per_page=100`; its issuer and its `iss`
support are what its authorization server metadata
(`https://github.com/.well-known/oauth-authorization-server/login/oauth`)
publishes. A Microsoft registration must add the optional ID token claims
`email`, `xms_edov` and `acct`; without them no address is proven and no domain
has authority. The single-tenant Microsoft case is `GenericOIDC` with the
tenant's issuer and the Microsoft preset's `EmailProof`, `Authority` and
`ConsumerDomains`, fixed by the application.

GitHub's `ResponseIssuer` rests on its published metadata. The preset does not
ship in a release until a callback with `iss` has been observed from an OAuth App
and from a GitHub App, both on success and on a denied authorization. If either
omits it, the preset ships with `ResponseIssuerIfAdvertised`, which still
compares an `iss` that is present.

Changing `Issuer` on the OAuth 2.0 profile changes the key of every identity
already stored under it.

The vendor statements behind the rows:

- Google: <https://developers.google.com/identity/openid-connect/openid-connect>
  (claims, both issuer forms, `hd`) and
  <https://developers.google.com/identity/gsi/web/guides/verify-google-id-token>
  (when an address is authoritative).
- Microsoft: <https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens>
  (issuer template, signing-key issuer),
  <https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference>
  (`xms_edov`, `acct`),
  <https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference>
  (`tid`, the personal-account tenant, `email`) and
  <https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc>.
- GitHub: <https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps>,
  <https://docs.github.com/en/rest/users/users> (the durable `id`) and
  <https://docs.github.com/en/rest/users/emails>.

#### Binding and order of operations

Flows use `store.FlowStore` (`Put`, `Take` with kind), passed per call, outside
the application's transaction: a rolled-back failure must not leave a flow
spendable.

- The `state` is the flow id, `base64url(SHA-256("go-auth/oidcrp/state/v1" 0x00 cookie))`
  of a 32-byte random cookie value. A callback without the matching cookie is
  refused before the store is touched, so someone who saw a `state` can neither
  finish nor burn the flow. At most 64 cookie values are examined.
- The cookie is `__Host-oidcrp-<state prefix>` (tabs do not collide); an external
  entry has one per provider, so repeated visits do not pile up. The loopback
  mode serves only loopback redirect URIs and hosts. It lives `FlowTTL` plus
  `HandoffTTL`.
- A hand-off code is `state.random`; the record id is derived from both and the
  payload is encrypted under a key derived from the random part. A code redeems
  only in the browser that began the flow, and the stored record is unreadable
  without the code.

`Begin`: (1) refuse unset intent or purpose, an unknown or invalid provider or one
answering with another id, `ExternalEntry` without the opt-in, with
`RequestChosen` or with `Link`, a `Link` without subject and session or a sign-in
with either, a subject or a session that is not UTF-8 of at most 255 bytes without
NUL, and out-of-bounds values; nothing is written. (2) Read discovery.
(3) Draw binding, PKCE verifier and nonce; write the flow. (4) Record, and return
cookie and URL (`response_type=code`, S256 challenge, nonce for OIDC, login
hint if given; no other application value goes outbound).

`Complete`; every refusal is `ErrInvalidCallback`:

1. GET only, and `state`, `code`, `error`, `iss` at most once each. `form_post`
   is refused: a `SameSite=Lax` cookie does not return on it.
2. `state` has the library grammar, so an application's flow cannot be burned.
3. The binding holds. Nothing above touched a store.
4. `Take` the flow by kind.
5. Resolve the provider by the id in the record, never by request input, refuse
   another id, validate it. Without `SharedRedirect` the route must be that
   provider (RFC 9700 4.4.2.2).
6. The provider's routing fields (issuer, aliases, rules, URLs, client id,
   redirect URI) hash to the record's digest: a connection re-pointed mid-flow
   is refused.
7. For `Link`, subject and session equal the record's; a forgotten comparison
   cannot attach an identity to the wrong account.
8. `iss` (RFC 9207), on success and error alike, before anything else is
   believed: when present it matches the issuer exactly, or the template with a
   tenant segment of letters, digits and `-`; it must be present under "required", when
   advertised, and for a shared URI without `SharedRedirectWithoutIssuer`, since
   only `iss` then says which server answered. The connection that must demand it
   is the one the flow began at, which in a mix-up is the attacker's.
9. An error without a code is a `*ProviderError`; both or neither refuse.
10. Exchange the code once, with PKCE and the one client-auth method. A second
    method would present a single-use code twice.
11. Check the token (below) or the user endpoint.
12. Record and return.

ID token (`go-oidc` verifies signature and algorithm, with its own claim checks switched off: v3.22.0 allows five minutes on `nbf` and none on `exp`, never judges `iat`, accepts the scheme-less spelling of Google's issuer without being asked, and refuses a templated issuer; every claim check is this
package's, with `ClockSkew` as the only tolerance and `IssuerAliases` as the only other spellings, so each has a test; no `id_token` refuses):

1. One signature, an allowed `alg`, a fitting key whose `use`, if present, is
   `sig`; with a `kid` only that id. When more than 4 keys fit, the token is refused
   before any signature is checked, so it is checked against at most 4 keys of a
   set. A set is read again at most once for one sign-in, so one refused sign-in
   costs at most 8 checks. Each check costs memory in proportion to the token, a
   rotation overlaps two or three keys with distinct ids, and a provider whose set
   has several keys must send a `kid` (OIDC Core 10.1).
2. Under a template, `tid` is well formed and the signing key's `issuer` equals
   the token's `iss`.
3. `iss` is the issuer, an alias or the filled template, and equals the response
   `iss` after aliases. Under a template an `iss` that does not fit it finds no key,
   so the refusal is recorded as `signature`.
4. `aud` contains the client id; `azp`, when it is a non-empty string, equals it.
   Any other `azp` counts as missing, and one is required with several audiences. Other
   audiences are accepted when `azp` matches, a stated departure from OIDC Core 3.1.3.7
   step 3.
5. `exp` required, `now < exp + skew`.
6. `iat` required, not in the future and not before the flow began, within skew.
7. `nbf`, if present, not in the future beyond skew.
8. `nonce` matches, in constant time.
9. `sub` present, at most 255 bytes, printable, not blank.
10. `tid` not refused.

OAuth 2.0: the user `id` is read as the digits written (`[1-9][0-9]*`, or a
string as in check 9), never through a float. 5xx, 429 and rate-limit 403 are
infrastructure failures; other answers without a usable id refuse. The emails
endpoint's primary verified entry is the address; a primary entry not verified is
unproven, and denied when `verified` is `false`; 404 or a non-rate-limit 403 yields
no address.

`Verified`: `Email` only when the proof is met (JSON `true` or `"true"`, also
`"1"` for `xms_edov`); otherwise the address is `UnprovenEmail`, and
`preferred_username` may supply one as unproven. `EmailDenied` is set only by an
explicit false. An address is one `@` with both parts, at most 254 bytes, no
space or control character. `Issuer` is the provider's own for an alias and for
OAuth 2.0. `AuthorityDomain` is the lowercased domain
of a proven address: for a hosted domain with `hd` or a provider domain; for an
issuing tenant only when `acct` is 0, `idp` is absent or equals `iss` and the
domain is not a consumer domain, because `xms_edov` is also true for guest and
consumer accounts.

Token errors `invalid_grant` and listed grant errors refuse; everything else,
including a rejected client secret, is an infrastructure failure. No error text
holds a body, code or token. An error of a store or a resolver that carries a
sentinel of any package is kept as text only, so an outage never reads as an
answer. A provider at an address `httpx` refuses keeps `httpx.ErrBlockedAddress`,
which serves logs and the choice whether to retry.

#### Discovery, keys, return paths

- The package fetches discovery itself (`go-oidc` refuses a templated issuer).
  The document's `issuer` equals the configured one byte for byte, compared on
  every use because providers share cached documents (one trailing slash is
  trimmed only to derive the URL). All endpoints are https. An object of more than
  1024 members or a list of more than 1024 entries (128 keys), in any answer of a
  provider, is refused without reading the rest.
- Documents and keys are cached per URL for `MetadataTTL` (the longest a
  withdrawn key stays trusted, while the clock does not step back), failures not
  cached. The cache is bounded by count and by bytes: at most 1024 documents of
  16 MiB together, weighed by what they hold, and at most 256 KiB for each provider
  that asked for them. A heavier document is used and not kept. A provider over its
  share loses its own; when the whole is full the provider that holds the most gives
  way; a document two providers use leaves with neither of them alone. A document
  remembers eight providers: when more share it, the others are neither charged for it nor
  protected, and it can leave while they use it, which costs them one more fetch. What is too
  old leaves with a later call that reads or stores a document; reads sweep at most once
  a minute.
- An unfitting key set is refetched at most once a minute per provider and URL, so
  one connection cannot spend another's refetch. The minute goes by the instants the
  callers pass (see the residuals). The instants of these requests are kept
  in a table of 4096 entries, each with a provider id of at most 64 bytes and a URL of at
  most 2048 and with no other bound in bytes, of which one provider has at most 4: one is enough while the
  URL of its key set stays, the others are for a URL that moves. A provider over its share
  is the only one that waits. A refetch that is due and finds no room is an infrastructure
  failure and no refusal, and an entry older than a minute takes no room. While the last request for the set
  failed, whichever connection made it, a token whose key the newest set lacks is an
  infrastructure failure and no refusal, until a set was read again; no request more is
  made for it. That is asked at the moment the sign-in wants another set, also when
  another sign-in has read one meanwhile and when the set is too heavy to be held. `go-oidc`'s remote
  key set, which never ages a key, is not used.
- All fetches go through `Config.HTTP` (no redirects, capped bodies). A private
  identity provider gets its own client with a pinned `httpx`, which must never
  serve a `RequestChosen` provider.
- `SafeReturnPath` accepts a same-origin absolute path of at most 2048 bytes and
  refuses `//`, `\`, control bytes, a scheme or host, and dot segments, plain or
  encoded: browsers rewrite each into another origin. The path as `net/url` writes
  it back is judged by the same two rules.
- `LogoutURL` answers `ErrNoEndSession` without an end-session endpoint.

#### Persisted formats

`oidcrp.flow.v1` (lives `FlowTTL`): JSON of provider, provider digest, purpose,
subject, session, return path, app data, verifier, nonce and begin time.
Verifier and nonce are in clear; the flow store is trusted like the credential
store, and app data is no place for a credential. `oidcrp.handoff.v1` (lives
`HandoffTTL`): `nonce || ciphertext || tag`, AES-256-GCM under HKDF-SHA-256 of the
code's random part, the record id as associated data. No ring key, so no key
id. A changed layout takes a new kind; flows in flight then fail once.

#### Rules the application keeps

1. A `SameOriginPost` begin sits behind the origin guard. `ExternalEntry` is an
   accepted exposure: a victim can be signed in to an attacker's account.
2. `Link` follows a step-up made with the application's own factors (`challenge`, order 7); how recent a
   sign-in is proves nothing. An account that signs in only through a provider and holds no user-verifying
   passkey first sets a password through a mailed link. The callback fills subject and session from a
   verified session, whose cookie must reach it.
3. One redirect URI per provider. `SharedRedirect` only for connections already
   on one URI. `SharedRedirectWithoutIssuer` is set by the operator, one
   connection at a time, never at that connection administrator's request, and
   cleared when its issuer changes.
4. Identity is (provider id, issuer, subject), never an address. A collision with
   a verified account is refused, not linked. A tenant connection's `Email` acts
   only inside domains the tenant has proven.
5. An outcome that travels to another request goes through `Handoff`; `Redeem`
   sits behind the origin guard.
6. A federated sign-in passes admission and the factor floor, then `session.Mint`.
7. `Begin` is rate limited: it writes a flow and may fetch discovery.

#### Audit, dependencies

`federation_started`, `federation_verified`, `federation_refused` (provider id,
purpose or reason). Written with `audit.Record`: an unrecorded `Begin` or
`Complete` hands out nothing; a refusal keeps its sentinel and also matches
`audit.ErrNotRecorded`; a taken flow stays spent. Dependencies: `go-oidc/v3`
(pinned), `go-jose/v4`, `x/oauth2` only through `go-oidc` (this package never calls
it), standard crypto, and `keyring`, `audit`, `store`, `httpx`, `internal/verdicts`.

#### Out, and residuals

Out: other presets (Apple needs `form_post`, a `SameSite=None` cookie and a signed
client secret); `private_key_jwt`, client-secret JWT, mTLS, PAR, DPoP,
back-channel logout, dynamic registration; `prompt` and `max_age` (providers
cannot be relied on to honour them, so no step-up depends on a provider; adding
them later breaks nothing); arbitrary outbound parameters and per-request scopes
or redirect URIs; UserInfo.

Residuals:

- A connection marked `SharedRedirectWithoutIssuer` can mix itself up with another
  provider on that URI that sends no `iss`, and its administrator then signs in as
  the victim there; PKCE and the client secret do not help, because he authors the
  authorization request. Per-connection URIs close it.
- A federated sign-in shows a provider session, not a new proof by the person, so it proves no step-up.
- A tenant provider asserts what it likes about its own users.
- The consumer-domain list is incomplete.
- Someone who saw a `state` can spend the flow through the victim's browser with
  an error redirect.
- `ExternalEntry` relies on the provider not being signed in from another site,
  and a repeated entry link replaces the flow in flight.
- A proven address was verified once; a domain may since have changed hands.
- The OAuth 2.0 profile has no signed statement or nonce.
- A flow taken and then failed by infrastructure is spent.
- The age of a document is a distance between two instants of the caller. When the clock
  steps back once after a fetch, a withdrawn key stays trusted for up to three times
  `MetadataTTL`: for one lifetime before the step, and for two after it, while the clock
  passes the instant of the fetch again (measured: 2 min 57 s at a lifetime of 1 min).
- The minute between two refetches is such a distance too. A step back of less than a minute
  makes it last for up to two, and as long a refetch that finds no room stays an
  infrastructure failure. A step of less than two minutes can make it last for up to three.
  A longer one ends it for the next call, unless none comes before the clock is within a
  minute of that refetch again.
- `Complete` is given its `now` before it asks anybody. That of a sign-in which has lasted for
  a minute is that old when it wants the key set again, so it refetches although another
  sign-in just did, and so does the next one after it: a provider that delays its own answers
  has a key set, also that of another provider which it names, read as often as such sign-ins
  are made. In the same way a `now` that is `MetadataTTL` or more from that of a cached document
  has the document read again. What comes before the refetch is at most three requests, each
  within the `Timeout` of `Config.HTTP` (at most 60 s), and the flow store and the resolver,
  which only the context and the application bound.
- 1024 providers that each name four key-set URLs within a minute fill the table of
  refetches, for as long as they ask again each minute. Meanwhile a sign-in of another
  provider whose key is not in the held set is an infrastructure failure. The application limits how many sign-ins
  begin.

#### How it is proven

Every check has a test that fails without it, most of them attacks played by
`oidcrptest`: login CSRF, mix-up (per-connection and shared redirect URIs, with
and without `iss`, the residual recorded as succeeding), code injection, replay
under forced interleavings, every token claim and discovery attack, the authority
and address cases, and the audit-failure cases. Fuzz targets cover the callback
query, `SafeReturnPath`, discovery, key set, claims, user and email bodies, the
hand-off code and payload decoders. The `store.FlowStore` suite and its mutant
stores apply. A real Ory Hydra checks interoperability in CI.

Built today: everything above but the `GitHub()` preset, which version 2.0 does not have.

### 6.13 `challenge`: the second step and step-up

`totp` and `recovery` each verify one kind of credential. `challenge` holds the exchange between a first
proof and the proof still owed, counts the guesses and decides whether what was proved is enough. None of
them signs anybody in: each returns facts, and the application mints the session.

Common to all three: the constructor is `New(cfg Config)`; every `Config` field is required and a missing
one is an error that matches no sentinel; every method on a nil or zero-value manager returns an error;
stores are passed per call; every method that records or compares a time takes `now`, truncated to the
microsecond; a thing is valid until its expiry, not at it.

`challenge` keeps a typed record of an exchange that needs one more proof: the second factor of a sign-in,
a proof for one action of a live session, or a recovery exchange. It spends an attempt before anything is
compared, budgets attempts per subject and class, and applies one rule to decide that the proofs are
enough. It never verifies a credential, never sends a message, never mints a session and never keeps a
session "elevated": a completed challenge authorises the request that completed it and nothing later.

It is a typed store and not a flow record, because a flow is taken once and a challenge survives several
attempts, counts them and moves forward by compare-and-set.

#### Surface

```go
// Class separates budgets and supersession; the zero value is refused.
type Class uint8

const (
	ClassUnset      Class = iota
	SignIn                // second factor after a local first proof
	FederatedSignIn       // second factor after an upstream identity provider
	StepUp                // a proof for one action of a live session
	Recovery              // an exchange that has spent a recovery code; only Advance makes one
)

// String returns the audit name: sign_in, federated_sign_in, step_up, recovery. It is empty for
// ClassUnset and for a number that is no class.
func (c Class) String() string

// Record is one open challenge.
type Record struct {
	ID            string
	Token         keyring.Digest // digest of the current hand-off token
	Subject       string
	Class         Class
	Action        string // step-up only: the one action it authorises
	Session       string // step-up only: the session family it belongs to
	Stage         string // the application's step name, empty until Start or a step sets one
	Methods       []amr.Method
	Proofs        []amr.Proof
	Since         amr.Fingerprint
	Facts         []byte // the application's, at most 2 KiB
	Attempts      int
	CreatedAt     time.Time
	ExpiresAt     time.Time
	HardExpiresAt time.Time // no step moves ExpiresAt past it
}

// Binding returns "challenge:" plus the record id: the purpose string for a ceremony that
// proves this challenge and no other.
func (r Record) Binding() string

// Counter names one budget. Session is empty except for the per-session step-up counter.
type Counter struct {
	Subject string
	Class   Class
	Session string
}

// Charge asks to take one attempt from a counter that allows Limit per Window.
type Charge struct {
	Counter Counter
	Limit   int
	Window  time.Duration
}

// Receipt is an attempt taken from one window, the only thing that can give it back.
type Receipt struct {
	Counter    Counter
	WindowEnds time.Time
}

// Outcome of a spend; the zero value refuses.
type Outcome uint8

const (
	OutcomeRefused   Outcome = iota // unknown, expired or superseded token
	OutcomeSpent                    // one attempt taken from everything asked
	OutcomeExhausted                // the challenge has no attempt left
	OutcomeLocked                   // a counter is full
)

// SpendRequest takes one attempt from a challenge and from every charge, or from none.
type SpendRequest struct {
	ID           string
	Token        keyring.Digest
	PerChallenge int
	Charges      []Charge // applied in this order
}

// SpendResult of Spend or Charge. Receipts is set on OutcomeSpent, RetryAt on OutcomeLocked.
type SpendResult struct {
	Outcome  Outcome
	Record   Record
	Receipts []Receipt
	RetryAt  time.Time
}

// Advance rewrites a live challenge and rotates its token.
type Advance struct {
	ID            string
	Subject       string // of the record
	Session       string // of the record
	Class         Class  // the class afterwards
	Token         keyring.Digest // applies only while this is the current digest
	Next          keyring.Digest
	Stage         string
	Methods       []amr.Method // the whole set afterwards
	Proofs        []amr.Proof  // the whole set afterwards
	Facts         []byte       // the whole value afterwards
	ExpiresAt     time.Time
	ResetAttempts bool
	Refund        []Receipt
}

// Step moves a challenge on without completing it.
type Step struct {
	Proven *Proven // nil when the step proved no method of the policy
	Stage  string  // empty keeps the stage
	Facts  []byte  // nil keeps the facts
}

// Store keeps challenges and attempt counters. Create, Spend, Charge and Refund are committed when
// they return, so a store bound to a caller's transaction refuses them.
type Store interface {
	Create(ctx context.Context, r Record, now time.Time) error
	Find(ctx context.Context, tokens []keyring.Digest, now time.Time) (Record, error)
	Spend(ctx context.Context, r SpendRequest, now time.Time) (SpendResult, error)
	Advance(ctx context.Context, a Advance, now time.Time) (bool, error)
	Consume(ctx context.Context, id string, token keyring.Digest, refund []Receipt, now time.Time) (bool, error)
	Charge(ctx context.Context, charges []Charge, now time.Time) (SpendResult, error)
	Refund(ctx context.Context, receipts []Receipt, now time.Time) error
	Discard(ctx context.Context, subject string, now time.Time) error
}

type Budget struct {
	PerChallenge int           // attempts on one challenge, 1 to 10
	PerSubject   int           // per subject and window, PerChallenge to 100
	PerSession   int           // StepUp: per session and window, 1 to PerSubject-1; zero elsewhere
	Window       time.Duration // 1 minute to 24 hours
}

// Unused declares by name that a class is never opened. New refuses the zero Budget.
func Unused() Budget

type Config struct {
	Ring     *keyring.Ring // hand-off token digests, purpose "challenge.token"
	Audit    audit.Logger
	Policy   amr.Policy
	TTL      time.Duration // life of a new challenge, 1 to 15 minutes
	StageTTL time.Duration // life after each step, 1 to 15 minutes
	HardTTL  time.Duration // life in total: at least TTL and StageTTL, at most 1 hour
	SignIn, FederatedSignIn, StepUp, Recovery Budget
}

func New(cfg Config) (*Manager, error)

// Proven is what one verified credential proved, in the request that hands it over.
type Proven struct {
	Methods []amr.Method
	Proof   amr.Proof
}

// StartRequest opens a challenge.
type StartRequest struct {
	Subject string
	Class   Class
	Action  string          // required for StepUp, empty otherwise
	Session string          // required for StepUp, empty otherwise
	Proven  []Proven        // required except for StepUp
	Since   amr.Fingerprint // required except for StepUp: read before the first proof
	Stage   string          // empty for an ordinary second step
	Facts   []byte
}

// Handoff is what the client returns with its next proof.
type Handoff struct {
	Token     keyring.Secret
	ID        string
	ExpiresAt time.Time
}

// Expect states what an endpoint serves; the zero value refuses everything.
type Expect struct{ /* unexported */ }
func ExpectSignIn() Expect                      // SignIn, FederatedSignIn; in Peek and OpenRecovery also Recovery
func ExpectStepUp(action, session string) Expect // only StepUp for this action and session
func (e Expect) At(stage string) Expect          // without it only a challenge with no stage

// Record returns a copy of the challenge the attempt was spent on.
func (a Attempt) Record() Record

func (m *Manager) Start(ctx context.Context, st Store, req StartRequest, now time.Time) (Handoff, error)
func (m *Manager) Peek(ctx context.Context, st Store, token keyring.Secret, e Expect, now time.Time) (Record, error) // spends nothing
func (m *Manager) Open(ctx context.Context, st Store, token keyring.Secret, e Expect, now time.Time) (Attempt, error)
func (m *Manager) OpenRecovery(ctx context.Context, st Store, token keyring.Secret, e Expect, now time.Time) (Attempt, error)
// Recheck refuses an exchange that is no longer live (the attempt's digest still current and
// unexpired) or whose recorded proofs state no longer backs. A step that writes a credential calls it first.
func (m *Manager) Recheck(ctx context.Context, st Store, state amr.CredentialState, a Attempt, now time.Time) error
func (m *Manager) Advance(ctx context.Context, st Store, a Attempt, s Step, now time.Time) (Handoff, error) // rotates the token
// Complete consumes the challenge if the rule is met with p added. A nil p adds nothing and is
// accepted only for a challenge at a stage.
func (m *Manager) Complete(ctx context.Context, st Store, state amr.CredentialState, a Attempt, p *Proven, now time.Time) (Completion, error)
func (m *Manager) SpendOneShot(ctx context.Context, st Store, req OneShotRequest, now time.Time) (OneShot, error)
func (m *Manager) CompleteOneShot(ctx context.Context, st Store, state amr.CredentialState, o OneShot, proven []Proven, now time.Time) (Completion, error)
func (m *Manager) Satisfied(state amr.CredentialState, methods []amr.Method, proofs []amr.Proof) bool
func (m *Manager) Discard(ctx context.Context, st Store, subject string, now time.Time) error

// OneShotRequest (Subject, Session, Action, Since) is a step-up whose proof arrives with the action.
func (r OneShotRequest) Binding() string // "step-up:" + base64url SHA-256 of Frame(session, action)

var (
	ErrInvalidChallenge error // bad, stale, expired, consumed, unexpected or exhausted alike
	ErrLocked           error // a full budget; reachable only after a first proof (LockedError: Subject, Class, RetryAt)
	ErrProofRequired    error // the rule is not met: ask for the missing factor
)
```

`Completion` carries subject, class, action, session, methods, proofs, `Since` and facts.

#### Budgets

`Open` and `OpenRecovery` read the record before they spend. A counter is named (subject, class, session)
and takes the `Window` of the budget whose limit it applies.

| Call           | Accepts                                 | Counters charged, in order                                                         | `PerChallenge` of  |
| -------------- | --------------------------------------- | ---------------------------------------------------------------------------------- | ------------------ |
| `Open`         | `SignIn`, `FederatedSignIn`             | (subject, the record's class): its `PerSubject`                                    | the record's class |
| `Open`         | `StepUp`                                | (subject, `StepUp`, session): `PerSession`; then (subject, `StepUp`): `PerSubject` | `StepUp`           |
| `OpenRecovery` | `SignIn`, `FederatedSignIn`, `Recovery` | (subject, `Recovery`): `Recovery.PerSubject`                                       | `Recovery`         |
| `SpendOneShot` | no record                               | as `Open` on `StepUp`                                                              | none               |

`Open` answers a `Recovery` record with `ErrInvalidChallenge`. `OpenRecovery` with `Recovery` unused, and
`SpendOneShot` with `StepUp` unused, are programming errors.

**The recovery slot.** An `Advance` that records a proof of kind `amr.RecoveryInput` on a sign-in
challenge moves the record to class `Recovery`, replacing any older one of the subject, so that a later
sign-in does not destroy an exchange whose code is already spent. Only a spent code reaches the slot:
`Start` refuses the class, and a step that proves nothing does not move a record. `Completion.Class` is
then `Recovery`.

**One-shot use.** A `OneShot` and its copies share one used mark, set before the refund, so it completes
once and gives back one attempt. A completion ending in `ErrProofRequired` does not use it up.

**After `ErrProofRequired`** nothing is written, the attempt stays spent, the token stays current and the
same `Attempt` may be advanced. A proof needing a second request is `Complete`, `Advance` with
`Step.Proven`, `Open`, `Complete`; an accepted one-time code is recorded by that `Advance` and never
presented again.

#### The rule

`Satisfied` is true only when `methods` is not empty, `state.Complete()`, `Policy.Backed(methods, proofs,
state)` (every recorded proof still held and not suspended) and `Policy.Satisfies(methods,
state.Floor())`. `Recheck` applies the first three to the record. So a holder of a second factor needs a
first factor and a possession factor, or one WebAuthn assertion that verified the user; a security key
that only tested presence, without a password, is one factor and is refused. A subject with no second
factor needs any one factor. A recovery method counts as possession only if the application classified it
so, with `Input: amr.RecoveryInput`.

#### Refused as programming errors

Each would open a hole silently, so none returns a sentinel: an empty `Subject`; an unset class,
`Recovery`, or an unused class at `Start`; a missing `Since` outside `StepUp`; an empty `Subject`,
`Session` or `Action` at `SpendOneShot` (they would merge counters or authorise no action); a
`RecoveryInput` proof on a sign-in attempt not from `OpenRecovery` (it would spend the sign-in budget on recovery
codes); a `RecoveryInput` proof at `Start` (it would never meet the `Recovery` budget); any other proof on an
attempt from `OpenRecovery` while the challenge is a sign-in, so until a recovery code is spent (one factor
could be guessed on two budgets); `Action` or `Session` present on a sign-in class or absent on `StepUp`;
`SignIn` with a `Federated` method or `FederatedSignIn` without one (it would drain the other path's
budget); a `Federated` method on a `StepUp`, `CompleteOneShot` included (a step-up uses the application's
own factors); a `Proven`
with no method, no proof id, or a method the policy does not classify with the proof's kind (`mfa` only
beside `hwk` or `swk`); `Facts` over 2 KiB, `Action` over 128 bytes, `Stage` over 64; a step that changes
nothing; an incomplete credential state.

#### Errors

`Peek`, `Open` and `OpenRecovery` answer a malformed, unknown or expired token, a class, action, session or
stage the `Expect` does not accept, a live record of a class this process declares `Unused()` (another
release beside it may write one), and an exhausted challenge, all with `ErrInvalidChallenge`. A full
counter is `*LockedError`. A lost compare-and-set is `ErrInvalidChallenge`; a method already recorded
(other than `mfa`) is `ErrProofRequired`, since a second code from one sheet is not a second proof. A store
failure matches no sentinel, and one that carries a sentinel of any package but `store.ErrNotFound` is kept
as text only; a logger failure matches
`audit.ErrNotRecorded`, beside the refusal's own sentinel when the call would have refused.

A store that answers against its contract is a failure of the same kind and grants nothing. After a spend
the record must be the one found, in everything that decides what an attempt is good for; it must count
this attempt, above the count that was found; and it must be within the limit of the budget the call
spends. Otherwise an answer that shows nothing counted would leave a one-time code open to guessing. A
record with a proof of a kind this release does not know is such an answer wherever it is read.

#### Atomic store methods

| Method    | Guarantee                                                                                                                                                                        |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Create`  | one open challenge per (subject, class, session); the new one replaces the old in one upsert                                                                                     |
| `Find`    | returns the unexpired record whose current digest matches, else not-found; writes nothing                                                                                        |
| `Spend`   | the challenge attempt and every charge, or nothing; never over a limit however many callers race                                                                                 |
| `Advance` | applies only on the current digest, subject and session, live, within `HardExpiresAt`; clears the new slot, writes and refunds as one unit, or changes nothing and answers false |
| `Consume` | ends the challenge once, with its refunds                                                                                                                                        |
| `Charge`  | `Spend` without a challenge                                                                                                                                                      |
| `Refund`  | one attempt per receipt, only inside the window it came from, never below zero                                                                                                   |
| `Discard` | deletes the subject's open challenges; counters stay                                                                                                                             |

- **A cap is a row of its own,** taken by one conditional upsert. A sum over sibling challenge rows lets
  two `READ COMMITTED` transactions both pass.
- A window is fixed: it starts at the first attempt after the previous one ended and is not extended.
  `RetryAt` is the latest full window's end. A budget is reported locked only for a challenge that could
  otherwise have been tried.
- `Create`, `Advance` and `Discard` take the store's per-subject lock, so two moves into one slot run in
  turn. `recovery.Spend` takes the same lock first, so the transaction of order 11 cannot deadlock. On a
  caller's transaction `Advance` is a savepoint, so a false answer leaves the transaction as it was.
- Every write but `Consume`, `Advance` and `Discard` is committed when it returns: an attempt that rolls
  back with a failed request is an uncounted guess. The application passes `Start`, `Open`, `OpenRecovery`,
  `SpendOneShot` and `CompleteOneShot` a store outside its request transaction. `Consume`, and with it
  `Complete`, may ride the transaction that performs the action.
- `Create` writes every column, to an empty value too, and an empty field of an `Advance` replaces the old
  value like any other. A column that kept its old value would let a new token stand for another action or
  stage, or keep a fact the application cleared.
- A store without transactions meets each method with one script.

#### Persisted formats

The hand-off token is 32 random bytes, 43 base64url characters, with no claim. Only its `keyring.Digest`
(purpose `challenge.token`) is stored, so version and key id travel with it. It is opaque and not signed:
the record is the source of truth. The challenge id is 16 random bytes; instants are microseconds; stored
class numbers are 1 `SignIn`, 2 `FederatedSignIn`, 3 `StepUp`, 4 `Recovery`, never reused. Every
`Advance` replaces the digest. Dropping a ring key, a rollback or a schema change costs the challenges in
flight one failed attempt and a new sign-in.

#### Order of operations

1. **Read the credential fingerprint as soon as the subject is known, before any of its credentials,** and
   pass it as `Since`, so that a change during the exchange refuses the mint.
2. **After a first proof decide with the state:** mint at once when `Satisfied` is true or the
   application's admission waives the floor for this federated sign-in; otherwise `Start`. A state that
   cannot be read is a server error and neither happens. An admission that asks more than the floor checks
   it with `amr.Policy.Satisfies` before `Complete`. The class is `FederatedSignIn` when a method is
   `Federated`.
3. **Every `Proven` was verified for the challenge's subject.** `Proven` names none, so the library cannot
   check.
4. **`Open` before comparing anything,** so that no guess is free. A mismatch with `Expect` costs no
   attempt.
5. **A sign-in endpoint passes `ExpectSignIn()`; a step-up endpoint `ExpectStepUp(action, family)`** with
   the action it is about to perform and its own session's family, so a proof does not authorise another.
6. **A passkey as second factor:** `Peek`, `webauthn.BeginSecondFactor` with `record.Binding()`; then
   `Open`, `FinishSecondFactor` for that purpose and subject, `Complete` with `Verified.Methods` and
   `Verified.Proof` unchanged. A one-shot step-up uses `request.Binding()`. Neither string is written by
   hand, and the application never builds a passkey proof.
7. **A step-up settles its first step before it verifies a one-time code,** because `totp` counts every
   wrong code toward a permanent disable and a stolen session must not disable the owner's authenticator. It
   uses the application's own factors: a sign-in, however recent, is never a proof, and no method or proof
   of the acting session is passed in as a `Proven`. One user-verified passkey assertion may answer the
   whole step-up.
   - With a password: hit an `attempt.Limiter` keyed on the subject, then compare, and call `totp.Verify` or
     a recovery method only on a match, behind a subject-keyed limiter too. A step-up never uses
     `attempt.PasswordGuard` or a sign-in budget, so a stolen session cannot shut the owner out of signing
     in.
   - Without a password: a factor alone (a code, a recovery code, a presence-only key) is refused before
     anything is spent or verified. The person first sets a password through a mailed single-use link
     (`token`, the reset path), which sets a password and never creates or removes a factor, then steps up
     as above.
8. **Read the state after the proof and pass it to `Complete`,** so a credential changed since `Start`
   refuses the exchange.
9. **A step that writes a credential checks first, because a refused completion does not undo the write** (a
   pending enrolment is a write). With one database: one transaction that first locks the application's row
   for the subject, as every credential change does, before the session store's lock; then `Recheck`, write,
   `Complete` if last, roll back on refusal (`totp.Confirm` there commits on `ErrInvalidCode` and
   `ErrLocked`). With split stores: `Recheck` immediately before the write; if `Complete` then refuses,
   delete a just-registered passkey (it would sign in alone), keep a just-confirmed secret (removing it
   lowers the floor for whoever holds the password) and tell the owner.
10. **Stages guard multi-step exchanges.** The first `Advance` sets a stage and later endpoints name it
    with `At`, so the ordinary endpoint cannot complete an exchange that owes a step. Only the last stage's
    endpoint calls `Complete`; the recorded methods may already meet the rule earlier.
11. **A recovery code is spent and recorded together:** `recovery.Spend` and its `Advance` in one
    transaction where the stores share a database, else a sign-in between them burns the code.
12. **A step that proves a method** gives back its attempt and resets the challenge's own count; a step
    with no `Proven` does neither, so repeating it is bounded.
13. **Mint after `Complete`:** the other order lets one proof mint twice. A fault after a proof was spent (a
    recovery code, a mailed link, a hand-off code, a flow) therefore costs that proof and gives no session,
    and the person starts again with another.
14. **A step-up authorises the request that completes it.** The completion goes to
    `session.Reauthenticate` when the token is renewed, and always after a credential change that keeps the
    acting session. If a passkey verified the user in it, the request names that passkey (`UserVerified`), or
    the session does not gain `mfa`.
15. **Before spending, answer from the state an account that cannot finish:** no password and no
    user-verifying passkey offered is "unavailable", with or without a second factor, and is offered the
    mailed link that sets a password. A held second factor that cannot be proved (every entry suspended, no
    unused recovery code) is "unavailable" with or without a password. With no verified address there is no
    mailed link: verify one first, or an operator helps. No attempt is spent.
16. **Call `Discard` on every password change or reset, sheet replacement and factor removal** made outside
    the exchange, and on a change such as the address a mailed code went to, because `Discard` also stops
    steps that would write before reaching `Complete`. An exchange that changes a credential named in its
    proofs cannot complete: `Recheck`, write, `Discard`, send the person to sign in.

A recovery exchange is stages over the sign-in token: a recovery code (`OpenRecovery`, `Check`, queue the
mail, `Spend`, `Advance`), an emailed code as the application's brake (never a method), then a new
authenticator (`Recheck`, write, `Complete`).

#### Audit, dependencies, limits

Events: `challenge_started`, `challenge_completed`, `challenge_refused` (reasons `malformed`, `unknown`,
`input`, `used`, `locked`, `factor_required`, `credential_changed`; at warning). They go through
`audit.Record`. A refusal whose event cannot be recorded keeps its sentinel and also matches
`ErrNotRecorded`. A start or completion that cannot be recorded fails: `Start` consumes its record, a
completion returns nothing, and the challenge stays consumed unless `Consume` rode the caller's
transaction.

Dependencies: the standard library, `keyring`, `audit`, `store`, `amr`. It does not import `jwtx`.

Out: an email or SMS factor (a mailed code is a stage, never a method); "remember this device" (a second
long-lived credential with its own theft model); a signed hand-off token; ordering of stages.

Residuals: a password holder can fill the `SignIn` budget each window and keep the owner from the second
step, or the `Recovery` budget through recovery, and can supersede an open sign-in challenge; passkey
sign-in stays open and `LockedError` names the subject so the owner can be told. No method clears a
counter, not even after a password reset, so a short `Window` bounds the wait. A session holder can fill
that session's step-up counter and, with several stolen sessions, the subject's ceiling. A fixed window
admits twice the limit across a boundary.

#### How it is proven

Named attack tests cover spend-before-compare, the parallel budget cap (RFC 4226 section 7.3), each row of
the budget table, action and session binding, the recovery slot, `Recheck` on discarded, superseded,
expired and changed exchanges, and the staged-recovery orders, the last against a small application written
in the package's tests; the example application carries the handler orders. `authtest/challengetest`
round-trips every field and races seven methods, `Create`, `Spend`, `Advance`, `Consume`, `Charge`,
`Refund` and `Discard`, with forced interleavings, and its mutant stores (a cap summed over rows, a counter read then
written, `Advance` unconditioned, applied for another subject or session, or leaving two records, among
others) must fail it. The library holds no
database driver, so the SQL of the contract runs on a model of row locks at `READ COMMITTED` that is held
to what PostgreSQL 17.12 answered for the same pairs of statements. Fuzz: `FuzzHandoffToken`,
`FuzzExchange_NeverOverBudget` (beside a plain model), `FuzzStoredRecord_FailsClosed` and
`FuzzRule_NeverGrantsUnbacked`.

Built today: the package and `challengetest`. The runs on SQLite and PostgreSQL are in the SQL test module,
`internal/sqltest`: `TestChallengeStore_PassesSuite`. The handler orders are tested in the complete example.

### 6.14 `totp`: RFC 6238 with a durable replay guard

`totp` enrols an authenticator app and verifies its codes: a secret is pending until a code proves
possession, each time step is accepted once, and consecutive failures disable the secret. It draws no QR
code, stores nothing but sealed secrets and never decides who may enrol or remove one.

#### Surface

```go
type State uint8

const (
	StateUnset State = iota // refused
	Pending                 // not usable until a code proves possession
	Enabled
	Disabled // too many consecutive failures: still held; enrol again
)

// Record is one secret of one subject.
type Record struct {
	Subject     string
	ID          string // new for every enrolment: the fingerprint input
	Secret      keyring.Sealed
	State       State
	LastStep    uint64 // the highest time step accepted
	Failures    int    // consecutive attempts not yet cleared by a success
	CreatedAt   time.Time
	ConfirmedAt time.Time // zero while pending
	ExpiresAt   time.Time // pending only
}
// The sealed secret authenticates pending against confirmed; Disabled, Failures and LastStep are
// plain fields the store is trusted with.

// Store holds per subject at most one pending and one current (enabled or disabled) record.
// CountAttempt and AdvanceStep are committed when they return; a store bound to a caller's
// transaction refuses AdvanceStep, and CountAttempt on an enabled record.
type Store interface {
	PutPending(ctx context.Context, r Record, now time.Time) error
	Pending(ctx context.Context, subject string, now time.Time) (Record, error)
	Current(ctx context.Context, subject string) (Record, error)
	CountAttempt(ctx context.Context, subject, id string, max int, now time.Time) (failures int, counted bool, err error)
	AdvanceStep(ctx context.Context, subject, id string, step uint64, now time.Time) (bool, error)
	Enable(ctx context.Context, subject, id string, secret keyring.Sealed, step uint64, now time.Time) (bool, error)
	Reseal(ctx context.Context, subject, id string, old, sealed keyring.Sealed, now time.Time) (bool, error)
	Delete(ctx context.Context, subject string, now time.Time) error
}

// Importer is the capability of a store that can take a secret enrolled elsewhere. Insert writes
// only when the subject has no current record, else store.ErrDuplicate.
type Importer interface {
	Insert(ctx context.Context, r Record, now time.Time) error
}

type Config struct {
	Ring        *keyring.Ring
	Audit       audit.Logger
	Issuer      string        // 1 to 64 bytes, no colon
	PendingTTL  time.Duration // 1 to 30 minutes
	MaxFailures int           // 5 to 100 consecutive
}

func New(cfg Config) (*Manager, error)
func (m *Manager) Enrol(ctx context.Context, st Store, subject, account string, now time.Time) (Enrolment, error)
func (m *Manager) Confirm(ctx context.Context, st Store, subject, code string, now time.Time) (Verified, error)
func (m *Manager) Verify(ctx context.Context, st Store, subject, code string, now time.Time) (Verified, error)
func (m *Manager) Remove(ctx context.Context, st Store, subject string, now time.Time) error
func (m *Manager) Reseal(ctx context.Context, st Store, subject string, now time.Time) error
func (m *Manager) Import(ctx context.Context, st Importer, subject string, secret keyring.Secret, lastStep uint64, now time.Time) (Record, error)
func FingerprintInputs(current ...Record) amr.Inputs

var (
	ErrInvalidCode error // wrong, replayed, malformed or unenrolled alike
	ErrLocked      error // no attempt left; reachable only after a first factor
)
```

`Enrolment` (id, base32 secret, `otpauth` URI, expiry) is shown once. `Verified` carries subject, method
`otp`, proof (`TOTPInput`, the record id) and instant.

#### Behaviour

**The profile is fixed** (RFC 4226, RFC 6238): HMAC-SHA-1, 6 digits, 30-second steps from the Unix epoch,
the current step and one either side; an instant before the epoch matches nothing. A configurable profile is a way to enrol a secret that never
verifies. All three candidates are compared in constant time with no early exit and the highest match
wins, so the guard retires every step the code could stand for. `account` is 1 to 256 bytes, no colon.

**Code input** is at most 64 bytes; spaces and format characters are removed and six ASCII digits remain.
The replay guard is keyed on the time step, never the string.

**Order inside `Verify`:**

1. A malformed code is refused and writes nothing.
2. Read `Current`. None: `ErrInvalidCode`. `Disabled` or `Failures` at `MaxFailures`: `ErrLocked`.
3. Open the secret; one that does not open or is outside 16 to 64 bytes is a store fault.
4. `CountAttempt`, before any comparison, so concurrent guesses cannot pass the cap.
5. Compare. No match: `ErrInvalidCode`, or `ErrLocked` on the last allowed attempt.
6. `AdvanceStep`; false (step used or record changed): `ErrInvalidCode`.

A success clears the count. `Confirm` follows the same order on the pending record, reseals it as
`Enabled` and calls `Enable` with the matched step, so the confirming code cannot be used again. Failures
on a pending record never touch the current one. `totp_disabled` is logged whenever this call took the last
place of the current record and did not then clear the count, so a replayed code sent last cannot disable
silently.
A record that another `Confirm` has just promoted is the current one, and a late attempt at it counts there:
a `Confirm` whose attempt took the last place and did not succeed therefore reads `Current` once more,
detached from the request's cancellation, to learn whether it disabled that record.

**Disabled is not absent and not suspended.** `FingerprintInputs` answers a disabled record as held, so the
floor stays at two factors; no new proof can be made from it; sessions it already proved continue, because
guesses show that someone is guessing and not that the secret is known, and ending sessions would let a
password holder sign the owner out. It can be enrolled over. Every enrolment gets a new id, so once a
confirmed enrolment replaces a secret, every session minted while the old one was held stops verifying. An
unset or empty record leaves the kind unanswered.

`Import` takes base32, 16 to 64 bytes decoded, and a last step at most one past now's. It logs nothing:
it moves an existing enrolment, and `totp_confirmed` would claim a proof nobody gave.

#### Atomic store methods

| Method               | Guarantee                                                                                                                                                                                                                |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `PutPending`         | replaces the pending record, never the current one                                                                                                                                                                       |
| `Pending`, `Current` | the unexpired pending record; the enabled or disabled one; an error is never "none"                                                                                                                                      |
| `CountAttempt`       | adds a failure only below `max`, on a live pending or enabled record; an enabled one reaching `max` is disabled in the same statement                                                                                    |
| `AdvanceStep`        | only a step greater than `LastStep`, on enabled or disabled; sets enabled, zero failures (a disabled record is reached by the attempt that itself took the last place, or by one counted before a later attempt took it) |
| `Enable`             | promotes that pending id over the current record, all or nothing, one winner                                                                                                                                             |
| `Reseal`             | replaces the sealed bytes only while they equal the old ones                                                                                                                                                             |
| `Delete`             | removes both slots                                                                                                                                                                                                       |
| `Insert`             | writes the current slot only when empty                                                                                                                                                                                  |

#### Persisted formats

The sealed secret is a `keyring.Sealed` under `totp.secret` with associated data `Frame(subject, record id,
state byte)`: `Pending` (1) for the pending record, `Enabled` (2) for the current one, disabled included.
State numbers are 1, 2, 3 and never change. Record id: 16 random bytes. New secrets are 20 bytes; 16 to 64
are accepted. `LastStep` is Unix seconds divided by 30. The URI is
`otpauth://totp/{issuer}:{account}?secret=...&issuer={issuer}&algorithm=SHA1&digits=6&period=30`,
percent-encoded. A secret copied to another subject or record does
not open. Dropping a ring key loses the enrolments under it, so `Reseal` first; a new key reaches every
instance before it becomes active. `Reseal` does the pending secret and then the current one, and stops at
the first store call that fails, because on a store bound to a transaction a later write could outlive it.

#### Order of operations

1. **Enrolling, replacing and removing each require a fresh proof,** since a stolen session must not plant
   or drop a factor. Adding the first second factor to an account with none also requires a proof of the
   mailbox, or a password holder plants a factor that a reset does not remove and locks the owner out.
2. **Spend a `challenge` attempt before `Verify`:** the cap here is per secret and permanent, the budget
   there per window.
3. **`Enrol` returns the secret once;** that response is not cached or logged.
4. **`Confirm` and `Remove` are credential changes** under the `amr` credential-state contract: do what
   it asks in the same unit, revoke the other sessions, move the acting one with `session.Reauthenticate`.
   So is `Import`, whose caller runs one unit that locks the subject, requires the source value unconsumed,
   imports, consumes it and raises the epoch, or a secret since replaced or removed comes back.
5. **A store error is never "not enrolled";** the credential reader returns it.
6. **After `Remove`** with no second factor left, the application decides about the recovery sheet and
   treats sessions as in 4. A removal never leaves only suspended second-factor entries: a migration
   placeholder is cleared with it, and a removal that would leave only a marked or unconfirmed passkey is
   refused.
7. **On `totp_disabled` tell the owner:** someone holds the first factor. The event is lost if the process
   dies between count and comparison, so the settings page also shows a `Disabled` state from `Current`.
8. **The first enrolment leaves a recovery sheet;** without one, a disabled secret and no passkey leaves no
   way in.

`CountAttempt` and `AdvanceStep` are committed whatever happens to the request, so `Verify` gets a store
outside the request transaction. `Confirm` counts too: give it such a store, or commit on `ErrInvalidCode`
and `ErrLocked`.

#### Audit, dependencies, limits

Events: `totp_enrolled`, `totp_confirmed`, `totp_verified`, `totp_refused` (`malformed`, `unknown`,
`replayed`, `locked`), `totp_disabled` (`too_many_failures`), `totp_removed`, through `audit.Record`. A
refusal keeps its sentinel and also matches `ErrNotRecorded`; a disable stands. When the last read of
`Confirm` fails, the refusal, or the error of a failed `Enable`, also matches `ErrNotRecorded`. Otherwise a logging failure
fails the call: `Enrol` returns no secret and `Verify` no fact. `Confirm` returns no fact but the
enrolment stands (undoing it would leave no factor or restore a replaced secret) unless the caller's
transaction rolls back. A removal stands; in a caller's transaction the caller commits it.

A store that fails is never an answer about a code: its error comes back wrapped. One that carries
a sentinel of any package but `store.ErrNotFound` is kept as text only, so a removal that failed never reads
as one that stands. From `Import`, `store.ErrDuplicate` is an answer, unless another sentinel is beside it.

Dependencies: the standard library; `keyring`, `audit`, `store`, `amr`.

Out: QR rendering; SHA-256, eight digits or other periods (uneven authenticator support); recovery.
Residuals: a code is usable for up to 90 seconds (RFC 6238 section 5.2 permits one step; ASVS 6.5.5 asks
30 seconds). A first-factor holder can disable the secret (NIST SP 800-63B-4 section 3.2.2 requires
disabling); a subject with no passkey or recovery code then needs an operator to verify them and `Remove`.
A session alone cannot disable when order 7 of `challenge` is kept: no code is verified before the
password, and an account without a password is not stepped up on a code. A change of the record that races
the count of a `Confirm` can leave a disabling unlogged, or logged twice. TOTP is not phishing-resistant.

#### How it is proven

The RFC 4226 appendix D and RFC 6238 appendix B vectors; tests for single use, the respaced replay, the
concurrent cap, the disabled floor, copied and pending seals, import and re-enrolment.
`authtest/totptest` round-trips every field, computes codes with its own implementation, races
`CountAttempt`, `AdvanceStep`, `Enable`, `Reseal` and `Insert`, checks that the harness's `Importer`
declaration matches the store, and fails mutant stores (read then write, an equal step accepted, a cap
that never disables, among others). Fuzz: `FuzzCode`, `FuzzImportSecret`, the URI, the store's answers, and
a Manager beside a plain model of this contract.

The tests on SQLite and PostgreSQL are in the SQL test module, `internal/sqltest`:
`TestTOTPStore_PassesSuite`, `TestRemoveDuringEnable` and `TestCredentialRemoval_RacesEnrolment`.

### 6.15 `recovery`: single-use codes

`recovery` generates a sheet of single-use codes, keeps only keyed digests bound to their subject and
spends a code atomically. It does not deliver codes or decide what a spent code entitles anybody to.

#### Surface

```go
type Sheet struct { // Subject, ID (new per generation), Digests []keyring.Digest, CreatedAt
}

type Status struct { // SheetID, Remaining, CreatedAt
}

// Store holds one sheet per subject.
type Store interface {
	Replace(ctx context.Context, s Sheet, now time.Time) error
	Find(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (Status, error)
	Spend(ctx context.Context, subject string, digests []keyring.Digest, now time.Time) (Status, error)
	Status(ctx context.Context, subject string) (Status, error)
	Delete(ctx context.Context, subject string, now time.Time) error
}

type Config struct {
	Ring   *keyring.Ring
	Audit  audit.Logger
	Count  int        // codes per sheet, 8 to 20
	Method amr.Method // the application's name for a spent code; none of the library's own
}

func New(cfg Config) (*Manager, error)
func (m *Manager) Generate(ctx context.Context, st Store, subject string, now time.Time) (Generated, error) // replaces the sheet; codes shown once
func (m *Manager) Check(ctx context.Context, st Store, subject, code string, now time.Time) error           // spends nothing
func (m *Manager) Spend(ctx context.Context, st Store, subject, code string, now time.Time) (Verified, error)
func (m *Manager) Remove(ctx context.Context, st Store, subject string, now time.Time) error
func Normalise(code string) (string, bool)
func FingerprintInputs(current ...Status) amr.Inputs

var ErrInvalidCode error // wrong, spent, malformed or unenrolled alike
```

`Generated` carries the sheet id and the codes (`[]keyring.Secret`, in four groups of four), shown once.
`Verified` carries subject, method, proof (`RecoveryInput`, the sheet id), remaining and instant.

#### Behaviour

**Codes** are 80 bits from `crypto/rand`, 16 Crockford Base32 characters shown in four groups.
**`Normalise`** refuses input over 256 bytes; maps full-width forms to ASCII, drops white space, format
characters and dashes, upper-cases, maps `O` to `0` and `I`, `L` to `1`; anything else, or a length other
than 16, is false. It uses no Unicode normalisation library and is exported so an application with an older
format can give it the same input.

**`FingerprintInputs` answers the sheet, not the codes left.** Spending a code changes no id, so it ends no
session, and a sign-in with the last code still completes. Every new sheet has a new id, so every session
minted while the old sheet was held stops verifying; the application re-authenticates the acting one if it
is to go on. An empty sheet id leaves the kind unanswered.

#### Atomic store methods

| Method    | Guarantee                                                                                                                                                       |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Replace` | the subject ends with exactly the given sheet, however many callers race (subject lock, then sheet row); a sheet with an empty digest, or one twice, is refused |
| `Find`    | status if an unused code of the current sheet matches; writes nothing                                                                                           |
| `Spend`   | marks one matching unused code; one winner per code (subject lock, then sheet row)                                                                              |
| `Status`  | the sheet, else not-found                                                                                                                                       |
| `Delete`  | removes sheet and codes                                                                                                                                         |

Without the subject's lock, two overlapping `Replace` transactions leave both sheets valid only when the
codes are deleted before the sheet row is written. Writing the row first does not replace the lock: a
removal that overlaps a subject's first sheet can still delete its codes and leave the sheet. Both were
measured on PostgreSQL 17.12 at READ COMMITTED.

The subject's lock is taken first because a caller may run `Spend` and `challenge`'s `Advance` in one
transaction. `Spend` rides the store it is given; the attempt budget is in `challenge` and commits on its
own.

#### Persisted formats

The stored value is the `keyring.Digest`, purpose `recovery.code`, of `Frame(subject, canonical code)`, so
a digest copied to another subject matches nothing. Codes are looked up under every ring key; dropping a
key voids its sheets and there is no re-keying, so keep it until they are regenerated. Sheet id: 16 random
bytes.

The digest is keyed, not a password hash: ASVS 6.5.2 and NIST SP 800-63B-4 section 3.1.2.2 ask for a
salted password hash below 112 bits against a database reader, who here also needs a key that is not in
the database; a work-factor hash would cost one derivation per code per attempt. Two further departures
from NIST SP 800-63B-4: only the windowed budgets of `challenge` throttle codes (section 4.2.1.1 would add
a consecutive cap, which would let a password holder destroy the sheet, while 80 bits cannot be guessed),
and no new code is issued when one is used (a new sheet needs a fresh proof, and issuing on use would hand
the next code to whoever used it).

#### Order of operations

1. **Generating and removing a sheet require a fresh proof:** a password alone must not obtain new codes.
   On an account with no second factor, generating one also requires a proof of the mailbox, since a sheet
   planted by a password holder survives a reset. Both are credential changes under the `amr` credential-state contract.
2. **Spend a `challenge` attempt before `Check` or `Spend`.**
3. **Where a message must be queued before a code is burned,** `Check`, queue, `Spend`.
4. **Show the codes once,** without caching or logging the response.
5. **Tell the owner when a code is used and when a sheet is replaced,** and have them generate a new one
   after a use.
6. **A recovery code is not a floor:** it never raises what a sign-in requires.

#### Audit, dependencies, limits

Events: `recovery_generated`, `recovery_used`, `recovery_refused` (`malformed`, `unknown`),
`recovery_removed`, through `audit.Record`. A refusal keeps `ErrInvalidCode` and also matches
`ErrNotRecorded`; a removal stands. Otherwise a logging failure fails the call: `Generate` returns no code
(the old ones are void, so generate again) and `Spend` no fact, the code staying spent unless the caller's
transaction rolls it back.

A store that fails is never an answer about a code: its error comes back wrapped. One that carries a
sentinel of any package but `store.ErrNotFound` is kept as text only and matches none of them, nor anything
else it wraps, so a store cannot forge a verification answer or pass its failure off as a lost event.

A sheet has 20 codes at most, so an answer with fewer than none left, more than 20, or more than 19 after
a spend is a store fault. It becomes no fact and no event.

Dependencies: the standard library; `keyring`, `audit`, `store`, `amr`.

Out: verifiers for older formats (an application keeps its own beside `Normalise`); delivery and printing.
Residual: an unused sheet found with a lost device stays valid until replaced.

#### How it is proven

Tests for single and concurrent spend, subject binding, sheet replacement, an old key, the last code and
normalisation. `authtest/recoverytest` round-trips every field, races `Spend` and `Replace`, and fails
mutant stores (select then update, unbound to the subject, `Replace` keeping old codes or unlocked, among
others). Fuzz: `FuzzNormalise`.

With a seam the suite also runs a new sheet inside the three methods that are not raced:
`RemovalWithReplaceInside` and `RemovalWithFirstReplaceInside` for `Delete`, `StatusWithReplaceInside` and
`FindWithReplaceInside`. Without a seam these four do not run, and such a method in two accesses can pass.

Built today: the package and `recoverytest`. The tests on SQLite and PostgreSQL are in the SQL test module,
`internal/sqltest`: `TestRecoveryStore_PassesSuite`, `TestRecoverySpend_WithAdvanceNeverDeadlocks` and
`TestCredentialRemoval_RacesEnrolment`. Those of the application's order are in the complete example.

### 6.16 `webauthn`: ceremonies

#### Purpose

Registration, second-factor and discoverable sign-in ceremonies over `github.com/go-webauthn/webauthn`.
The package decides what is allowed, binds every ceremony to its purpose, and owns the checks
go-webauthn leaves to its caller. It never sees a user record, never serves HTTP, never mints a session
and never treats a registration as a proof of anything about who is signed in.

#### Surface

```go
type Config struct {
	RPID       string           // required; fixed for the life of every credential
	RPName     string           // required
	Origins    []string         // required, compared exactly; https, or http://localhost when RPID is localhost
	Audit      audit.Logger     // required; audit.Discard() records nothing by name
	Algorithms []int            // nil = -8, -7, -257; otherwise a subset without duplicates
	Timeout    time.Duration    // 0 = 5 minutes; 30 seconds to 15 minutes
	Now        func() time.Time // nil = time.Now
}

type RP struct{ /* unexported */ }

func New(cfg Config) (*RP, error)

// The store.Flow kinds. A Finish takes only its own.
const (
	KindRegistration = "webauthn.register"
	KindPasskey      = "webauthn.passkey"
	KindSecondFactor = "webauthn.second_factor"
)

type CredentialStore interface {
	Insert(ctx context.Context, c Credential) error
	List(ctx context.Context, subject, rpID string) ([]Credential, error)
	RecordAssertion(ctx context.Context, u AssertionUpdate) (applied bool, err error)
	MarkCloneSuspected(ctx context.Context, subject string, id []byte, at time.Time) error
}

type HandleStore interface {
	Ensure(ctx context.Context, subject string, h []byte) ([]byte, error)
	Subject(ctx context.Context, handle []byte) (string, error)
}

type CredentialKind uint8

const (
	KindUnset   CredentialKind = 0 // refused
	Passkey     CredentialKind = 1
	SecurityKey CredentialKind = 2
)

const (
	ImportedVersion uint16 = 1
	CurrentVersion  uint16 = 2
)

type RegistrationOptions struct {
	Kind        CredentialKind
	Purpose     string // required
	Conditional bool   // Passkey only
}

type PasskeyOptions struct {
	Purpose     string // required
	Conditional bool
}

type SecondFactorOptions struct {
	Purpose   string // required
	RequireUV bool
	// TrustUserVerification says the application has verified another factor of
	// this subject in the same exchange, such as the password.
	TrustUserVerification bool
}

func (rp *RP) ID() string // "" on a nil or zero RP

type Confirmation uint8 // zero is a store fault; Confirmed = 1, Unconfirmed = 2

// Credential is persisted one column per field.
type Credential struct {
	Version          uint16 // 0 or above CurrentVersion on load is a store fault
	ID               []byte
	Subject          string
	RPID             string
	PublicKey        []byte // COSE_Key
	Algorithm        int
	AAGUID           [16]byte // an unsigned claim of the client
	Transports       []string
	SignCount        uint32
	BackupEligible   bool  // fixed at creation; an unsigned claim at registration
	BackupState      bool
	UVInitialized    bool  // an unsigned claim at registration; false after a conditional one
	Confirmation     Confirmation // Unconfirmed after a conditional create, until the owner confirms it
	Discoverable     *bool // a hint
	CreatedAt        time.Time
	LastUsedAt       time.Time
	CloneSuspectedAt time.Time // non-zero: refused until the application clears it
}

type Verified struct {
	Subject        string
	CredentialID   []byte
	Proof          amr.Proof // {amr.PasskeyInput, the credential's input id}
	UserVerified   bool      // the flag of this assertion
	BackupEligible bool
	BackupState    bool
	AAGUID         [16]byte     // never a basis for policy
	Methods        []amr.Method // hwk or swk, plus mfa when user verification counts
	At             time.Time
}

type Subject struct {
	ID          string // the application's opaque key; 1 to 255 bytes of UTF-8 without NUL
	Name        string // required: shown by credential managers
	DisplayName string
}

// AssertionUpdate is the one write an assertion makes.
type AssertionUpdate struct {
	Subject        string
	CredentialID   []byte
	PrevSignCount  uint32 // applies only while the stored counter equals this
	SignCount      uint32 // never lower than PrevSignCount
	BackupEligible bool
	BackupState    bool
	UVInitialized  bool // true sets the stored value; false leaves it
	Version        uint16
	At             time.Time
}

type Begun struct {
	FlowID    string
	Options   json.RawMessage
	Mediation string // "" or "conditional"
}

// Expect names what a Finish requires of the flow. Write keyed literals.
type Expect struct{ FlowID, Purpose, Subject string }

func (rp *RP) BeginRegistration(ctx context.Context, flows store.FlowStore, creds CredentialStore, handles HandleStore, sub Subject, opts RegistrationOptions) (Begun, error)
func (rp *RP) FinishRegistration(ctx context.Context, flows store.FlowStore, creds CredentialStore, e Expect, response []byte) (Credential, error)
func (rp *RP) BeginPasskey(ctx context.Context, flows store.FlowStore, opts PasskeyOptions) (Begun, error)
func (rp *RP) FinishPasskey(ctx context.Context, flows store.FlowStore, creds CredentialStore, handles HandleStore, e Expect, response []byte) (Verified, error)
func (rp *RP) BeginSecondFactor(ctx context.Context, flows store.FlowStore, creds CredentialStore, handles HandleStore, subject string, opts SecondFactorOptions) (Begun, error)
func (rp *RP) FinishSecondFactor(ctx context.Context, flows store.FlowStore, creds CredentialStore, e Expect, response []byte) (Verified, error)

func ProofOf(c Credential) amr.Proof                    // the one builder of a passkey proof
func FingerprintInputs(creds []Credential) amr.Inputs   // all held; marked and unconfirmed suspended

var (
	ErrInvalidCredentials = errors.New("webauthn: invalid credentials")
	ErrUnknownCredential  = errors.New("webauthn: unknown credential")
	ErrCloneSuspected     = errors.New("webauthn: clone suspected")
)

type CloneSuspectedError struct {
	Subject      string
	CredentialID []byte
	New          bool // this ceremony set the mark
}
```

`New` refuses an empty relying party, a nil `Audit`, an incoherent RP ID and origin set, and an origin
that is not written as a browser writes it (a default port, for instance); every
method of a nil or zero `RP` but `ID` returns a plain error. `RegistrationOptions` holds `Kind`, `Purpose`
(required) and `Conditional` (passkeys only); `SecondFactorOptions` holds `Purpose`, `RequireUV` and
`TrustUserVerification`, which says the application verified another factor of this subject in the same
exchange. A required `Audit` makes an existing `New` fail at run time while an API diff shows only an
added field, so the change is declared as breaking.

`BeginSecondFactor` for a subject with no credential of this RP ID is `ErrInvalidCredentials` with a
`webauthn_refused` event; it writes no flow and creates no handle.

A passkey's input id is its credential id followed by `CreatedAt` in microseconds, truncated before the
insert. An authenticator chooses its credential id, so the id alone is not new on every change: removing
a credential and registering the same id again would restore an earlier fingerprint.
`FingerprintInputs` must be given every credential that can sign the subject in, unconfirmed ones and
clone-marked ones
included: a credential left out is not held, and the floor falls. A failed list is an error of the
credential reader, never an empty list.

#### Invariants and orders

The checks of a ceremony are the flow, `topOrigin`, user presence and verification, algorithm and
credential id, discoverable lookup, listed credential, backup flags, counter and recorded assertion. In
addition:

1. **Attestation is `none`.** A registration is accepted only with `fmt` `none` and an empty statement,
   or with packed self attestation and an all-zero AAGUID, which a client passes through unchanged when
   `none` was asked. That statement is discarded unverified and everything else is refused, before
   go-webauthn verifies anything, so no attestation verifier ever runs on client input.
2. **RSA keys under 2048 bits or over 8192 bits are refused at registration**, before go-webauthn
   verifies anything. The cost of one verification grows with the modulus: measured, 1.3 ms at 8192 bits
   and 2.2 s at 360000 bits, a key that fits in a response. The upper bound also holds for a stored key at
   every assertion, before its signature is checked; the lower bound is a rule of registration only.
3. **User verification counts only once established** (WebAuthn Level 3 sections 4 and 7.2).
   - A registration that is not conditional sets `UVInitialized` from its own flag. Passkey
     registrations require user verification unless conditional.
     - A conditional registration leaves it false, since nothing shows a person was asked for anything,
       and stores the credential `Unconfirmed` (rule 15). No assertion of an unconfirmed credential sets
       it.
   - `mfa` is reported only when this assertion has UV and the stored value is true.
   - A second-factor ceremony with `TrustUserVerification` establishes it (and reports no `mfa` that
     time). Nothing else sets it and nothing clears it.
     The reason: a key registered without a PIN and then stolen can be given one by the thief.
4. **Signature counter.** A backup-eligible credential is never marked for its counter, because synced
   passkeys copy it; the stored value keeps the higher of the two. A device-bound credential whose
   counter does not advance past a non-zero stored one is marked. A marked credential stays refused.
   Backup eligibility comes from the stored credential.
   - For an imported credential it was never recorded. An assertion records it and adopts the credential,
     unless the stored counter is not zero and the assertion claims backup eligibility: then the counter and
     the last use are recorded, and `UVInitialized` as for any credential under `TrustUserVerification`, but
     the credential keeps its imported version and its stored backup flags.
   - Until it is adopted, an imported credential with a non-zero counter is judged device-bound, whatever
     its row or the assertion says. So a copy of its key cannot exempt itself, and the real key is not
     refused for what the copy claimed.
   - The cost: a genuinely synced passkey that was imported with a non-zero counter stays judged
     device-bound.
5. **PRF results, `hmacGetSecret` output and every unrequested extension output are refused.**
6. **A registration proves nothing about the session.** No signature of the new key is checked, so an
   application adds no method for it; it asserts the new credential.
7. **Every `Finish` sits behind the origin guard.** A flow is not bound to a browser.
8. **Every registration, removal and clone mark set or cleared raises the credential epoch** in the same
   unit, and registration and removal revoke the other sessions. The epoch stops an earlier set of
   credentials from returning and fences a late or lost revoke.
9. **Ceremony flows.** A `Finish` checks the flow id's grammar and then takes with its own kind, so an
   application's own flow cannot be burned through a ceremony. Flow stores sit outside any transaction
   a failure rolls back, or the flow is taken first with `store.TakeFirst`.
10. **Enrolment order.** A _step-up_ is a `challenge` one-shot for one action. A _mailbox proof_ is a
    single-use `token`, mailed to a verified address and redeemed in the same session, bound to the
    session family, the action and the epoch; it is no factor.
    1. Step up before `BeginRegistration`, with the ceremony purpose naming the session family. A sign-in
       is no proof: a subject without a password uses a passkey that verifies the user, or first sets a
       password through a mailed link.
    2. A subject with no second factor also needs a mailbox proof (so do TOTP enrolment and recovery
       code generation). Without it someone who knows only the password plants a factor that a reset
       does not remove, and the owner is locked out.
    3. Read the state (`before`) before the first write. In one transaction with the insert: raise the epoch
       once, revoke the other sessions, and generate a recovery sheet when this is the first factor. The
       floor rises at once although nothing shows the authenticator kept the key, so once that committed the
       codes are returned even if a later step of the request fails.
    4. Keep the acting session. When it meets the new floor, `session.Restamp`. When it does not, it
       asserts the new credential in a confirming request and re-authenticates with the cookie and the
       `session.ConfirmTicket` sealed after the commit. `Added` holds every credential the transaction added,
       the sheet included. `AuthTime` moves only when the
       request verified a credential held before the change, or a stolen session could chain changes.
    5. A conditional create is offered only to a session that meets `amr.MultiFactor` and is fresh within a
       window the application names, and only when the subject holds a usable TOTP secret or passkey and no
       suspended second-factor entry (else the inert key would raise a floor nothing meets). Its ceremony
       purpose names the session family, its transaction is that of step 3 conditional on the epoch recorded
       at `BeginRegistration`, and the session is kept with `Restamp`. The key is unconfirmed (rule 15).
11. **Removal order.** Step up (the credential being removed may supply a proof); delete, raise the
    epoch, revoke the other sessions and discard open challenges; re-authenticate without that
    credential's proof, or end the session. A password alone never removes the only passkey. A removal never leaves only suspended second-factor
    entries: a migration placeholder is cleared with it, and a removal that would leave only a marked or
    unconfirmed passkey is refused.
12. **Clone marks.** The owner is notified of a new mark. A client that hangs up does not lose it:
    `MarkCloneSuspected` is called with the request's values, without its cancellation, and with ten
    seconds of its own. A store that does not answer in that time is an infrastructure error, and no event
    is recorded. A transaction around an assertion is begun with a context that outlives the request, since
    `database/sql` rolls back one whose context ends. The mark survives a rolled-back request (the transaction commits on
    `ErrCloneSuspected`, or the mark is written again). A new mark raises the epoch, so every session of
    the subject ends at its next request. To clear one: step up with something else, revoke every
    family, and clear only if that succeeded, raising the epoch.
13. **The unknown-credential signal** (`signalUnknownCredential`) is sent only when the credential store
    is known complete; after a restore it would make browsers delete live passkeys.
14. **Cap the credential count** in the application: every ceremony loads all of a subject's credentials.

15. **A conditionally created credential is unconfirmed and proves nothing.** It is stored `Unconfirmed`
    and `FingerprintInputs` answers it as held and suspended, so no sign-in, second step, step-up or
    re-authentication accepts it. A conditional create asks no gesture and no proof: whoever holds a
    stolen session can plant a software key, and a key worth one factor would be the second factor of a
    step-up, or complete a sign-in beside a known password. The owner confirms it behind the ordinary
    step-up, which it cannot satisfy, plus an assertion of that very credential (purpose naming the
    session family), in one transaction conditional on the step-up's epoch that marks it `Confirmed`,
    raises the epoch and revokes the other sessions; the session is kept with `Reauthenticate`. Cost: a
    silently created passkey signs nobody in until confirmed once.
16. **Origins are compared byte for byte**, in every ceremony and before go-webauthn compares them its own
    way, which folds letter case and ignores a default port, a path, a query, a fragment and user
    information. Each of those spellings is refused.
17. **One spelling per value.** Every base64url member of a response must be canonical: no padding, no
    white space or line break, no non-zero trailing bits. Measured: Chrome 158.0.8127.88 sends every
    member that way through `PublicKeyCredential.toJSON()`. Client code that encodes by itself sends
    unpadded base64url.
18. **An Ed25519 key of small order is refused**, zeroed bytes among them, at registration and, for a
    credential that is already stored, before its signature is checked. Under such a key a signature made
    of public values verifies, so whoever knows the credential id could answer for its owner. The
    application sees `ErrInvalidCredentials` and a `webauthn_refused` event with the reason `input`; nothing
    is recorded, and the subject's other credentials still sign in. The credential stays held, so the floor
    does not fall: the application removes it, and the owner registers a new one.
19. **A subject is what every store can hold**: 1 to 255 bytes of UTF-8 without a NUL byte. A `Begin`, and
    a `Finish` whose `Expect` names a subject, refuse another with a plain error before any store is called.
    The JSON of a flow writes U+FFFD for a byte that is not UTF-8, so two subjects could become one there.
    An `Expect` without a subject is judged against the flow. A handle store that answers with a subject no
    store can hold is a store fault, which a `Finish` refuses with `ErrInvalidCredentials`.
20. **A store that fails gives no verdict.** Its error comes back wrapped and matches no sentinel of the
    package. One that carries a sentinel of any package but `store.ErrNotFound` is kept as text only: read as
    `ErrUnknownCredential`, an outage would have a browser delete a live passkey. From `Insert`,
    `store.ErrDuplicate` is an answer, unless another sentinel is beside it.

#### Store methods

- `Insert`: a credential id is held by at most one subject; `store.ErrDuplicate` means that and nothing else.
- `List`: a read of the writer, never a replica.
- `RecordAssertion`: compare-and-set on the counter, counting matched rows; only ever raises
  `UVInitialized`; writes the version it is given, which is not always the current one; never writes the
  clone mark.
- `MarkCloneSuspected`: one update; `store.ErrNotFound` when no row matches. Its context is not ended by
  the request (rule 12).
- `HandleStore.Ensure`: create-if-absent; a handle held by another subject is an error and is never moved.
- `HandleStore.Subject`: exact byte comparison; `store.ErrNotFound` when no subject holds the handle, and no
  other answer means that.

No method takes `now`: a write carries its time in its arguments and none decides expiry.

#### Persisted formats

The flow payload is JSON (`purpose`, `subject`, `handle`, `rp_id`, `require_uv`, `trust_uv`,
`conditional`, go-webauthn's session data; an absent flag is false). A go-webauthn bump may fail the
ceremonies in flight once. Flow ids are 32 random bytes in base64url. User handles are 64 random bytes
and never change. A clone mark already set stays set until the application clears it. The passkey input id is part of session records: changing it ends every session proved by a passkey. `Confirmation` is one column; `RecordAssertion`
never writes it.

#### Audit events

`passkey_registered` (recorded before the insert, so no credential exists without its event),
`passkey_signed_in` and `second_factor_verified` (with whether a synced counter regressed),
`passkey_clone_suspected` (after the mark) and `webauthn_refused` (with a reason). Events name a
credential by `audit.CredentialRef`. `passkey_registered` means a registration verified and offered to the
store; a duplicate id is followed by a refusal. A refusal that cannot be recorded keeps its sentinel and also
matches `audit.ErrNotRecorded`; a success that cannot be recorded returns nothing and matches only that
error. An infrastructure failure or a programming error emits nothing.

#### Dependencies

`github.com/go-webauthn/webauthn` (pinned exactly); `store`, `amr`, `audit`, `internal/verdicts`.

#### Out, and residuals

- Attestation policy, AAGUID allow-lists and the metadata service: later; no AAL3 claim until then.
- No option to ignore unrequested extension output, no stored credential kind, no session-stamp function
  (the input id replaces it).
- The counter rule reads assertions in the order in which they arrive. Backup eligibility is what the
  authenticator states at registration; vouching for it takes attestation, which is out (above).
- Enrolling a first second factor takes the password and the mailbox (rule 10). The owner is mailed about
  a conditionally created passkey, which proves nothing until it is confirmed (rule 15).
- A recovery sheet the user does not keep, with a lost passkey, needs an operator.
- `RecordAssertion` applies one assertion per non-zero stored counter. A concurrent one that was not applied
  is begun again.
- `UVInitialized` set by a registration is the client's unsigned claim, made by whoever registered the
  credential.
- A discoverable sign-in finds the credential before it checks the signature, which needs the stored key;
  section 5 (F-29) covers what its refusals say.
- Every `Begin` writes a flow; rate-limit unauthenticated ones.

#### Proof

What an application does with a conditional passkey, and the enrolment order, need a session, so their tests
are in the complete example (`examples/complete`):
(`TestStepUp_ConditionalKeyIsNotASecondFactor`, `TestSignIn_ConditionalKeyDoesNotCompletePassword`,
`TestConditional_DoesNotRestartUpgradeWindow`, `TestConfirmConditional_NeedsStepUpAndItsOwnAssertion`,
`TestEnrol_ConditionalFinishFromAnotherSessionRefused`,
`TestEnrol_ConditionalNotOfferedWithPlaceholder`, `TestEnrol_RestampAddedIncludesGeneratedSheet`,
`TestEnrolPasskey_ConfirmSetupFailureStillReturnsCodes`).

The package's own attack tests cover every attestation shape, the counter and user-verification rules (conditional create
included), an imported credential's clone that claims backup eligibility, a request canceled before and during
the mark, weak, oversized and small-order keys, subjects that not every store holds, store errors that
carry a sentinel, every spelling of an origin and of a base64url member that is not the
canonical one, the negative table of WebAuthn Level 3 sections 7.1 and 7.2 for all three
ceremonies, the W3C section 16 vectors, the flow rules, the proof id and each audit row with a failing
logger. Fuzz targets cover the three `Finish` paths, the key-material guard, the strict base64url check and the
assertion behind a known challenge. `authtest/webauthntest` fails mutant stores for read-then-write assertion recording, a cleared mark, the current version written whatever the update says, a lowered `UVInitialized`, a written or dropped `Confirmation`, per-subject uniqueness, a moved handle, a collated handle
comparison and a silent mark of no row.

### 6.17 `oauthrs`: protected resource

#### Purpose

The resource-server side of OAuth 2.0: read a bearer token, verify it at an RFC 7662 introspection
endpoint, publish RFC 9728 metadata and write RFC 6750 challenges. It never issues a token, never
verifies a JWT itself, never sees a user record and never decides what a subject may do.

#### Surface

```go
type AudienceRule struct{ /* unexported */ } // zero value refused
func RequireAudience(resource string) AudienceRule
func AudienceCheckedByCaller() AudienceRule

type IntrospectionAuth struct{ /* unexported */ } // zero value refused; prints redacted
func NoIntrospectionAuth() IntrospectionAuth
func BasicIntrospectionAuth(clientID, clientSecret string) IntrospectionAuth
func BearerIntrospectionAuth(token string) IntrospectionAuth

type TokenUseRule uint8    // TokenUseUnset (refused), RequireAccessTokenUse, TokenUseNotReported
type ClientTokenRule uint8 // ClientTokensUnset (refused), RefuseSubjectIsClientID, AcceptSubjectIsClientID

const (
	NoRefusalCache time.Duration = -1
	NoLeeway       time.Duration = -1
)

type IntrospectorConfig struct {
	Endpoint        string            // required
	Issuer          string            // required, compared exactly
	HTTPClient      *http.Client      // required, with a Timeout
	Audience        AudienceRule      // required
	Auth            IntrospectionAuth // required
	TokenUse        TokenUseRule      // required
	ClientTokens    ClientTokenRule   // required
	MaxConcurrent   int               // required, 1 to 1024
	CacheTTL        time.Duration     // 0 = no cache, no joining; at most 60 s
	RefusalCacheTTL time.Duration     // required: NoRefusalCache, or up to 60 s
	CacheSize       int               // 0 = 10,000; at most 1,048,576; per cache
	Leeway          time.Duration     // required: NoLeeway, or up to 60 s; for nbf only
	Now             func() time.Time  // nil = time.Now
}

func NewIntrospector(cfg IntrospectorConfig) (*Introspector, error)
func (in *Introspector) Verify(ctx context.Context, token string) (Token, error)
func BearerToken(r *http.Request) (string, error)
func HasBearer(r *http.Request) bool

// Token carries Subject, ClientID, Issuer, TokenUse, Scopes, Audience, ExpiresAt, IssuedAt,
// NotBefore and Ext.
func (t Token) HasScopes(required ...string) bool

// An identifier is a canonical https URL, http only on a loopback host, without user info,
// query or fragment.
type ResourceConfig struct {
	Resource              string   // required, an identifier
	AuthorizationServers  []string // required, at least one identifier
	ScopesSupported       []string // required, at least one RFC 6749 scope token, no duplicates
	ResourceName          string   // optional
	ResourceDocumentation string   // optional; the rule of an identifier, and https only
}

type ErrorCode string // NoErrorCode (refused), InvalidToken, InsufficientScope

func NewResource(cfg ResourceConfig) (*Resource, error)
func (r *Resource) Metadata() []byte
func (r *Resource) MetadataURL() string
func (r *Resource) MetadataPath() string
func (r *Resource) WriteChallenge(w http.ResponseWriter, code ErrorCode, scopes ...string) error
func (r *Resource) WriteAuthRequired(w http.ResponseWriter, scopes ...string) error

var ErrInvalidToken = errors.New("oauthrs: invalid token")
```

Every zero choice is refused at construction, because a default would answer a security question nobody
asked; so are empty credentials and ones holding CR or LF. `InvalidToken` is
`invalid_token` and `InsufficientScope` is `insufficient_scope`; the zero `ErrorCode`, `NoErrorCode`, is
refused by `WriteChallenge`.
`Verify`, `WriteChallenge` and `WriteAuthRequired` on a nil or zero value return a plain error and write
nothing. `Metadata`, `MetadataURL` and `MetadataPath` have no error to return: they panic on a nil `Resource`
and answer empty on a zero one. Credentials are plain strings, since the package compiles only the
standard library; Basic authentication form-encodes them first (RFC 6749 section 2.3.1). The new
required values break every caller at run time while an API diff shows only added fields, so the change
is declared as breaking.

#### Invariants and order

1. `https` is always accepted. `http` is accepted for a loopback host, and for any host only with
   `NoIntrospectionAuth()`, which declares a network the application controls: a client credential is
   never sent in clear. That second case departs from RFC 7662 section 4, and whoever can answer in the
   server's place can then make any token active. No URL that is dialed or published has a query or a
   fragment, not even an empty one; `Issuer` is a string compared with `iss`.
2. A token that is not a b64token of at most 4096 bytes is refused without a request.
3. Positive cache, then refusal cache, keyed by the token's SHA-256.
4. With a `CacheTTL`, one request per distinct token at a time: a concurrent call joins it. Without one no
   call joins another, because the answer may be older than the call.
5. A request needs one of `MaxConcurrent` slots; with none free `Verify` fails at once and never queues,
   so a flood cannot grow goroutines. A slot is held until its request ends. A panic in the transport is
   an infrastructure error.
6. One `POST`, at most 64 KiB read, no redirect. Transport failure, a status other than 200 or an
   unreadable answer matches no sentinel.
7. Refused in order: not `active`; a non-null `cnf` or `token_type` `DPoP` (a bound token accepted as a
   bearer token loses its binding); a wrong `token_use`; another `iss`; no `sub` or `client_id`; `sub`
   equal to `client_id` under `RefuseSubjectIsClientID`; the required audience absent; no `exp` or a
   past one; `nbf` after now plus `Leeway`.
8. A verified token is cached until the earlier of `CacheTTL` and `exp`, unless it weighs over 8 KiB:
   `sub`, `client_id`, `scope`, `aud` and `ext`, and 16 bytes for each scope and each audience element. Each
   caller gets slices of its own. A refusal is cached for `RefusalCacheTTL`, except not-yet-valid. A failure is
   never cached. The two caches are bounded separately, so bad tokens cannot evict good ones.

Duties of the application: require an audience whenever the server grants one (RFC 8707, RFC 9068), or
compare its own binding claim on every call; know that the client-token rule sees only `sub` equal to
`client_id`, so a machine client named another way passes as a user; under `TokenUseNotReported`, keep
refresh tokens apart by audience or shape; treat `CacheTTL` plus the time of one request as the bound by
which revocation lags; give a few seconds to a minute of leeway; use a client that ignores environment
proxies for a private endpoint; answer any other error as a server error and rate-limit unauthenticated requests.

#### Store methods, persisted formats, audit events

None. Caches live in the process. The package holds no application subject and sits on the request path,
so the application logs.

#### Dependencies

The standard library, `internal/outbound` and `internal/verdicts`.

#### Out, and residuals

`HasBearer`, which only picks the challenge, also reports a header with blanks before the scheme or a tab
after it, which `BearerToken` refuses.

Local JWT access tokens (introspection is the revocation check); DPoP and mutual-TLS proof checking (bound
tokens are refused); an evict method (it reaches one process); tolerant decoding of
non-conforming answers; `invalid_request` with 400 (401 is stricter); a knob for the token cap. `http`
on a loopback host stays accepted for authorization server identifiers. A flood of distinct tokens makes
`Verify` fail for uncached tokens while the slots are full.

#### Proof

Named attack tests cover a token for another resource, client credentials as a user, a refresh token,
a sender-constrained token, the not-yet-valid boundary, bounded in-flight work, a transport panic, the
cache rules, refused zero choices, credentials in clear and redaction. Fuzz targets cover `BearerToken`
and the introspection answer. A job runs the package against a real Ory Hydra.

### 6.18 `hydra`: authorization-server admin client

#### Purpose

A client for the Ory Hydra admin API: read and answer login and consent requests, revoke consent and
login sessions, list and delete clients. It decides nothing: subject, scopes, audience and claims are
the application's arguments.

#### Surface

`Config{AdminURL string; HTTPClient *http.Client}`, `New`, `Client`, `OAuthClient`, `LoginRequest`,
`AcceptLogin`, `ConsentRequest`, `ConsentSession`, `Reject`, `RevokeConsent`, `RevokeLogin`,
`ClientPage`, `GrantedConsent`, `ErrInvalidChallenge` and the methods are as shipped. The error type
`OversizedRecordError{ID, NextPageToken string}` is added, and one field:

```go
type AcceptConsent struct {
	GrantScope    []string       `json:"grant_scope"`
	GrantAudience []string       `json:"grant_access_token_audience,omitempty"` // nil grants none
	Remember      bool           `json:"remember"`
	Session       ConsentSession `json:"session"`
}
```

`New` refuses a nil client, one without a `Timeout`, and an `AdminURL` with a query, an empty one included;
a nil or zero `Client` returns a plain error.
`httpx.NewPinned` with the admin host and a response cap is the recommended client. That cap must be above
16 MiB: a client with a lower one, or with exactly that, ends the call at the first page over its cap, after
one request and with the error of the cap, so no smaller page is asked for and no record is named.

#### Behaviour

1. A 404 means an unknown challenge or client only when Hydra's own error body for that call says so;
   any other 404 is an infrastructure failure, so a wrong base URL never reads as an expired challenge
   or a successful deletion.
2. A revocation or deletion is done only on 204: a proxy answering 200 to everything would report
   removals that never happened.
3. 401 `request_unauthorized`, 409 and 410 are `ErrInvalidChallenge`.
4. `redirect_to` must be an absolute `http` or `https` URL with a host, because the browser is sent there.
5. A repeated page token is refused, and consent listing stops at 100 pages; a caller looping over clients
   bounds its own loop. A page has 50 records and is read up to 16 MiB, since clients choose how long their
   registrations and request URLs are; one over that is asked for again with 10, then with one, so a list of
   large records takes more pages. A single record over it is an `OversizedRecordError` with its id, or
   `""` when the part that was read does not show it, for the application to remove it, and the token of the
   next page. The client's `Timeout` covers one request, so it
   must leave Hydra the time to build a page of 50 records, however large, and to send the 16 MiB that are
   read of it; Hydra itself cuts an answer it has not sent after 10 seconds (measured on v26.2.0).
6. `DeleteClient`, the only method that puts a caller's id into a request path, refuses an empty id, a dot
   segment and an id that ends in a slash before it sends anything: such an id does not survive as a path
   segment, so the request would not name that client. The error matches no sentinel.
7. `ListConsentSessions` returns what Hydra lists, which leaves out every grant whose consent request had
   `Skip` true, and every grant accepted with a `remember_for` once that has run out (measured on v26.2.0);
   the package sends none, another caller of the admin API may. `RevokeConsent` with `Subject` and `All`, or
   `Subject` and `Client`, ends those too and needs no list.

Duties of the application: require the consent subject to equal the signed-in one, and finish every
other check, before accepting; run the account check again on `Skip`; choose `GrantAudience` itself and
never copy the requested one; choose what `Reject` reveals; revoke consent sessions, by subject and never
from a list, when a credential change should end delegated access; bound the body of a registration in front
of Hydra when its dynamic client registration is on. A grant or a sign-in begins when the browser follows
the accept's redirect, and a revocation covers those that have begun: when it must also cover what was
accepted just before it, revoke again once `ttl.login_consent_request` has passed since the accept (measured
on v26.2.0).

#### Store methods, persisted formats, audit events

None.

#### Dependencies

The standard library, `internal/outbound` and `internal/verdicts`.

#### Out, and residuals

No authorization server and no handlers for login or consent pages; the admin API has no
authentication of its own.

#### Proof

Tests cover foreign 404 bodies on each call, other success statuses on removals, the granted audience,
script redirects, pagination cycles and records over the cap. Fuzz targets cover the client JSON, the `Link`
header and the id of a record that was cut. The real-Hydra job captures what the consent list leaves out,
both lists with records of 1 MiB and of 17 MiB, the error bodies, the 204 answers, the audience in
introspection and that each answer to a challenge has a redirect of its own, of which the one the browser
follows counts (measured on v26.2.0).

### 6.19 `sqlstore`: the stores on SQLite and PostgreSQL

`sqlstore` implements the flow store and every typed store on SQLite and PostgreSQL through
`database/sql`, and owns their schema. `sqlstore/webauthnstore` holds the two WebAuthn stores on the
same schema, apart so that an application with sessions and no passkeys does not compile go-webauthn.
It never imports a driver, holds a user table, reads a clock or emits an audit event. Supported:
PostgreSQL 15 or later, SQLite 3.37 or later.

#### Surface

```go
package sqlstore

type Dialect uint8 // DialectUnset (refused), SQLite, Postgres

// DBTX is what a statement runs on; *sql.DB and *sql.Tx satisfy it.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Handle says where the statements of a store run. Its zero value is refused.
type Handle struct{ /* unexported */ }

func New(db *sql.DB, d Dialect) (Handle, error)   // every method commits on its own
func NewTx(tx *sql.Tx, d Dialect) (Handle, error) // commits with the caller's transaction
func (h Handle) Wrap(w func(DBTX) DBTX) Handle    // metrics or tracing
func (h Handle) Bound() bool
func (h Handle) Dialect() Dialect
func (h Handle) Querier() DBTX // where a single statement runs
func (h Handle) Atomic(ctx context.Context, fn func(ctx context.Context, q DBTX) error) error

type Migration struct {
	Version      int
	Name         string
	Statements   []string
	ReadableFrom int // the oldest schema version whose code still works after this step
}

func Schema(d Dialect) ([]Migration, error)
func Migrate(ctx context.Context, db *sql.DB, d Dialect) error
func SchemaVersion(ctx context.Context, q DBTX, d Dialect) (int, error)

// FlowStore, SessionStore, TokenStore, Counter, ChallengeStore, TOTPStore and
// RecoveryStore implement the store interfaces of their packages, capabilities
// included (TOTPStore is also a totp.Importer). Each has New<Name>(h Handle).

// DeleteSubject removes a subject's tokens, challenges and counters, TOTP secrets,
// recovery sheet, passkeys and user handle, as one unit.
func DeleteSubject(ctx context.Context, h Handle, subject string) error

// Sweep deletes at most limit expired records of each kind.
func Sweep(ctx context.Context, h Handle, before time.Time, limit int) (Swept, error)
```

`webauthnstore` has `CredentialStore` and `HandleStore`, and on the first also `Delete` and
`ClearCloneSuspected` (end the subject's sessions first) and `Confirm` (after the step-up and assertion
of 6.16 rule 15).

`DeleteSubject` runs on a bound handle too, so it commits with the account's deletion; sessions are
erased with `session.Manager.Purge`, which leaves the tombstone, and the subject's lock row stays.
`Sweep` never removes a mark, a tombstone or a credential; of the authenticators it deletes the pending ones
that expired, asked by their slot, and counts them in `Swept.PendingTOTP`. It deletes a session family only as a whole (its
rotated rows are what reuse detection reads) one unit per family, keeps a row renewed meanwhile, and
refuses a limit below 1 (SQLite reads a negative limit as none), a zero instant and a bound handle; on an
error its counts say what was removed. On PostgreSQL it locks the rows it chose with `FOR UPDATE SKIP LOCKED`
and leaves those that somebody holds for the next run, as `Counter.Sweep` does: a sweep that waits for each
row can deadlock with another sweep or with a request that takes two of the rows (measured on 15.20, 17.12
and 19.0). Only for a family does it wait, and it holds no other lock then. The instant alone decides: one
that is ahead ends early what ends in between, and still takes a family with all its tokens or not at all.

Constructors refuse a zero `Handle`, a nil database or transaction and `DialectUnset`. Every method that
takes a subject refuses, before any statement, one that is empty, over 255 bytes, not UTF-8 or holding
NUL: PostgreSQL refuses the last two and SQLite accepts them, and one rule keeps a database movable
(`TestSubject_UnstorableRefused`). For the same reason a flow id, a kind and an RP ID that are not UTF-8 or
hold NUL are refused; flow `Take` answers `store.ErrNotFound` for such an id or kind, which no flow can have.

#### Invariants of the implementation

1. A method of one statement is judged by its row count or `RETURNING` row, never read then write.
2. A method of several statements is one unit and **its first statement writes**, so it takes its lock.
   A refused `Spend` or `Charge` reads why after its unit, and `CountAttempt` on a bound handle reads the
   state after an update that matched no row, outside any unit.
3. A unit is READ COMMITTED on PostgreSQL, asked for by name, because a serializable default would fail
   units under load. On SQLite it is `BEGIN IMMEDIATE` on a dedicated connection, because a deferred
   transaction that reads and then writes fails instead of waiting. On a bound handle it is a savepoint,
   rolled back even when the request is cancelled; if that rollback fails, the caller's transaction is
   rolled back, so half a unit is never committed. A method of one statement runs at the server's default
   level, and above READ COMMITTED it can answer a serialisation failure when it meets another write.
4. **A unit ends confirmed or its connection is discarded.** A failed `COMMIT` is followed by `ROLLBACK`,
   every `ROLLBACK` ignores cancellation, and any other ending discards the connection. A pooled
   connection left inside a transaction blocks every writer and shows uncommitted rows.
5. Every outcome but success rolls the unit back: a `false`, a duplicate or a not-found after a write
   commits nothing, and on a bound handle stays an answer. A token `Consume` that finds one secret live
   twice is the exception: it answers not-found and keeps its marks on both.
6. A duplicate is `ON CONFLICT ... DO NOTHING` judged by the row count, not a driver error: there is no
   driver to ask, and on PostgreSQL a failed statement aborts the transaction. The exception is a recovery
   sheet that names one digest twice: it fails on the primary key and its unit is rolled back.
7. **The subject row is the per-subject lock.** Every method that adds a row under a subject, removes a
   subject's rows as a set or moves a row into a slot another holds locks it first. Under READ COMMITTED a
   removal cannot see an uncommitted row, so otherwise a session survives revoke-all and a second factor
   survives its own removal. `challenge`'s `Spend` and `Charge` are the exception: they add to their
   counters without it, so a `Charge` can leave a counter row beside a concurrent `DeleteSubject`.
   `recovery`'s `Spend` takes it too, because it commits with `challenge`'s `Advance`.
8. Lock order: the subject row, then family rows, then token rows; challenge rows before counter rows. A
   deadlock or serialisation failure is an infrastructure failure that writes nothing.
   One order departs from it: a `totp` `Confirm` in a caller's transaction counts first and `Enable` then
   takes the subject row, so a concurrent `PutPending` or `Delete` can deadlock with it.
   `Consume` knows no subject and takes no lock for one. A caller's transaction that runs it and then takes
   the subject row (`Discard`, `RevokeSubject`, `Purge`, `DeleteSubject`, an enrolment) can deadlock with a
   `Create` of the same slot. Begin such a transaction with `RevokeSubject`, `Purge` or the enrolment, then
   `Consume`, then `Discard` or `DeleteSubject`: these two delete the challenge, so before `Consume` they
   leave it nothing to end. In that order `Consume` gives its receipts back and so holds their counters, and
   two deadlocks are left. A `Spend` or `Consume` of another challenge charged to one of these counters holds
   that challenge, which `Discard` or `DeleteSubject` wants, and waits for the counter. And a call that holds
   another counter of the subject, such as a `Charge` of two, waits for one of these, while `DeleteSubject`
   waits for the one that call holds.
9. **Writes that must survive a failed request are refused on a bound handle**, before anything is
   written, because the caller's rollback would undo them:

   | Refused on a bound handle                                          | What a rollback would undo                                          |
   | ------------------------------------------------------------------ | ------------------------------------------------------------------- |
   | flow `Take`                                                        | single use (use `store.TakeFirst` with an unbound store)            |
   | session `Create`, `Activate`, `Rekey`, `Rotate`, `EraseSuccessors` | a mint a concurrent revoke cannot see; reuse detection              |
   | attempt `Hit`, `Mark`                                              | the count that limits guessing                                      |
   | challenge `Create`, `Spend`, `Charge`, `Refund`                    | an attempt spent before the comparison                              |
   | TOTP `AdvanceStep`; `CountAttempt` on an enabled record            | a replayable code; the disabling of a guessed secret                |
   | `Sweep`                                                            | one unit per family would become one transaction holding every lock |

   `Revoke`, `RevokeSubject` and token `Consume` do run bound, so they commit with the change that caused
   them. `MarkCloneSuspected` runs on either and the application must commit it.

#### Atomic store methods

Each package states what its methods mean. What `sqlstore` guarantees:

| Method                                                       | Guarantee                                                                                                                                                   |
| ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `FlowStore.Put`, `Take`                                      | one winner; an id stays held after use; `Take` consumes only a flow of the kind it names                                                                    |
| session `Create`                                             | family and token together, never beside a purge tombstone                                                                                                   |
| `Activate`, `Rekey`, `SetAttrs`, `Touch`                     | conditional on state, generation or revision; a touch only moves forward                                                                                    |
| `Revoke`, `RevokeSubject`, `Purge`                           | family rows first; a revoke erases attributes and sealed successors; `Purge` leaves a tombstone                                                             |
| `Rotate`                                                     | one decision under the family lock; a replay writes nothing; a rotated digest is kept as long as its family, unless a `Rekey` drops it (`DropRotatedSince`) |
| token `Insert`, `Replace`, `Consume`, `Invalidate`, `Import` | serialised per subject; a token is consumed once; an imported secret is stored once, used or not                                                            |
| `Counter.Hit`; `Mark`, `Unmark`                              | one upsert that opens or counts a window; marks are never swept                                                                                             |
| challenge `Create`                                           | one open record per (subject, class, session)                                                                                                               |
| `Spend`, `Charge`                                            | the attempt and every counter, or nothing                                                                                                                   |
| `Advance`                                                    | applies only on the current digest, sets the class, replaces any other record of the new slot, else changes nothing and answers false                       |
| `Consume`, `Refund`, `Discard`                               | once, with its refunds; only inside the window taken from; every open record of the subject                                                                 |
| TOTP `CountAttempt`, `AdvanceStep`, `Enable`                 | count and disable in one statement; a step is accepted once; one winner promotes                                                                            |
| recovery `Replace`, `Spend`                                  | exactly one current sheet; a code is spent once                                                                                                             |
| `RecordAssertion`                                            | compare-and-set on the counter; `UVInitialized` only rises; a clone mark is never cleared by it                                                             |
| credential `Insert`, handle `Ensure`                         | a credential id is held once; a handle is never moved                                                                                                       |

#### Persisted formats and the migrator

Every table carries the fixed prefix `goauth_`; there is no users table and no foreign key to one. One
schema text serves both dialects (`BYTEA`/`BLOB`, `BIGINT`/`INTEGER`, `COLLATE "C"` on text keys for
PostgreSQL, `STRICT` for SQLite). Instants are Unix microseconds and the zero time is `NULL`; method
and proof lists are JSON; enums are their Go numbers, which never change; digests and sealed values name
their own version and key. A column that does not decode is a store fault. Moving to another database is
a row-for-row copy.

The schema is the migrator's own table, `goauth_schema`, and the tables of step one:

PostgreSQL:

```sql
CREATE TABLE goauth_schema (
  id            BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
  version       BIGINT NOT NULL,
  readable_from BIGINT NOT NULL
);
CREATE TABLE goauth_flows (
  id         TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  kind       TEXT   NOT NULL,
  payload    BYTEA  NOT NULL,
  expires_at BIGINT NOT NULL,
  used_at    BIGINT
);
CREATE INDEX goauth_flows_expires ON goauth_flows (expires_at);
CREATE TABLE goauth_subjects (
  subject   TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  rev       BIGINT NOT NULL,
  purged_at BIGINT
);
CREATE TABLE goauth_families (
  family        TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  subject       TEXT   NOT NULL COLLATE "C",
  state         BIGINT NOT NULL CHECK (state BETWEEN 1 AND 3),
  generation    BIGINT NOT NULL,
  methods       TEXT   NOT NULL,
  proofs        TEXT   NOT NULL,
  fingerprint   TEXT   NOT NULL,
  stand_in      BIGINT NOT NULL CHECK (stand_in IN (0, 1)),  -- session.Record.FederatedStandIn
  auth_time     BIGINT NOT NULL,
  created_at    BIGINT NOT NULL,
  activate_by   BIGINT,
  last_seen_at  BIGINT NOT NULL,
  expires_at    BIGINT NOT NULL,
  revoked_at    BIGINT,
  attrs         BYTEA,
  attrs_version BIGINT NOT NULL,
  attrs_rev     BIGINT NOT NULL
);
CREATE INDEX goauth_families_subject ON goauth_families (subject);
CREATE INDEX goauth_families_expires ON goauth_families (expires_at);
CREATE TABLE goauth_session_tokens (
  digest     BYTEA  NOT NULL PRIMARY KEY,
  family     TEXT   NOT NULL COLLATE "C",
  generation BIGINT NOT NULL,
  state      BIGINT NOT NULL CHECK (state BETWEEN 1 AND 3),
  created_at BIGINT NOT NULL,
  rotated_at BIGINT,
  successor  BYTEA
);
CREATE INDEX goauth_session_tokens_family ON goauth_session_tokens (family, generation);
CREATE INDEX goauth_session_tokens_successor ON goauth_session_tokens (rotated_at)
  WHERE successor IS NOT NULL;
CREATE TABLE goauth_tokens (
  digest     BYTEA  NOT NULL PRIMARY KEY,
  purpose    TEXT   NOT NULL COLLATE "C",
  subject    TEXT   NOT NULL COLLATE "C",
  binding    BYTEA,
  issued_at  BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  used_at    BIGINT
);
CREATE INDEX goauth_tokens_owner ON goauth_tokens (purpose, subject);
CREATE INDEX goauth_tokens_expires ON goauth_tokens (expires_at);
CREATE TABLE goauth_attempts (
  k        TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  n        BIGINT NOT NULL,
  reset_at BIGINT NOT NULL
);
CREATE INDEX goauth_attempts_reset ON goauth_attempts (reset_at);
CREATE TABLE goauth_attempt_marks (
  k         TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  marked_at BIGINT NOT NULL
);
CREATE TABLE goauth_challenges (
  id              TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  token           BYTEA  NOT NULL UNIQUE,
  subject         TEXT   NOT NULL COLLATE "C",
  class           BIGINT NOT NULL CHECK (class BETWEEN 1 AND 4),
  action          TEXT   NOT NULL,
  session         TEXT   NOT NULL COLLATE "C",
  stage           TEXT   NOT NULL,
  methods         TEXT   NOT NULL,
  proofs          TEXT   NOT NULL,
  since           TEXT   NOT NULL,
  facts           BYTEA,
  attempts        BIGINT NOT NULL,
  created_at      BIGINT NOT NULL,
  expires_at      BIGINT NOT NULL,
  hard_expires_at BIGINT NOT NULL
);
CREATE UNIQUE INDEX goauth_challenges_open ON goauth_challenges (subject, class, session);
CREATE INDEX goauth_challenges_expires ON goauth_challenges (hard_expires_at);
CREATE TABLE goauth_challenge_counters (
  subject     TEXT   NOT NULL COLLATE "C",
  class       BIGINT NOT NULL,
  session     TEXT   NOT NULL COLLATE "C",
  used        BIGINT NOT NULL,
  window_ends BIGINT NOT NULL,
  PRIMARY KEY (subject, class, session)
);
CREATE TABLE goauth_totp (
  subject      TEXT   NOT NULL COLLATE "C",
  slot         BIGINT NOT NULL CHECK (slot IN (1, 2)),  -- 1 pending, 2 current
  id           TEXT   NOT NULL,
  secret       BYTEA  NOT NULL,
  state        BIGINT NOT NULL CHECK (state BETWEEN 1 AND 3),
  last_step    BIGINT NOT NULL,
  failures     BIGINT NOT NULL,
  created_at   BIGINT NOT NULL,
  confirmed_at BIGINT,
  expires_at   BIGINT,
  PRIMARY KEY (subject, slot)
);
CREATE TABLE goauth_recovery_sheets (
  subject    TEXT   NOT NULL PRIMARY KEY COLLATE "C",
  id         TEXT   NOT NULL,
  created_at BIGINT NOT NULL
);
CREATE TABLE goauth_recovery_codes (
  subject TEXT   NOT NULL COLLATE "C",
  digest  BYTEA  NOT NULL,
  used_at BIGINT,
  PRIMARY KEY (subject, digest)
);
CREATE TABLE goauth_webauthn_handles (
  subject TEXT  NOT NULL PRIMARY KEY COLLATE "C",
  handle  BYTEA NOT NULL UNIQUE CHECK (length(handle) BETWEEN 1 AND 64)
);
CREATE TABLE goauth_webauthn_credentials (
  credential_id      BYTEA  NOT NULL PRIMARY KEY CHECK (length(credential_id) BETWEEN 1 AND 1023),
  subject            TEXT   NOT NULL COLLATE "C",
  rp_id              TEXT   NOT NULL,
  version            BIGINT NOT NULL,
  public_key         BYTEA  NOT NULL CHECK (length(public_key) > 0),
  algorithm          BIGINT NOT NULL,
  aaguid             BYTEA  NOT NULL CHECK (length(aaguid) = 16),
  transports         TEXT   NOT NULL,
  sign_count         BIGINT NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
  backup_eligible    BIGINT NOT NULL CHECK (backup_eligible IN (0, 1)),
  backup_state       BIGINT NOT NULL CHECK (backup_state IN (0, 1)),
  uv_initialized     BIGINT NOT NULL CHECK (uv_initialized IN (0, 1)),
  confirmation       BIGINT NOT NULL CHECK (confirmation IN (1, 2)),  -- webauthn.Confirmation
  discoverable       BIGINT CHECK (discoverable IN (0, 1)),
  created_at         BIGINT NOT NULL,
  last_used_at       BIGINT,
  clone_suspected_at BIGINT
);
CREATE INDEX goauth_webauthn_credentials_owner ON goauth_webauthn_credentials (subject, rp_id);
-- Step two, readable from step one: indexes for DeleteSubject and for the sweep of the counters.
CREATE INDEX goauth_tokens_subject ON goauth_tokens (subject);
CREATE INDEX goauth_challenge_counters_ends ON goauth_challenge_counters (window_ends);
```

SQLite is the same text with `BYTEA` written `BLOB`, `BIGINT` written `INTEGER`, every `COLLATE "C"`
removed (the default collation compares bytes) and `STRICT` added to every table.

Placeholders are `$1, $2, ...` on PostgreSQL and `?` on SQLite.

**Value encodings.**

| Go value                                             | Column                                                                         |
| ---------------------------------------------------- | ------------------------------------------------------------------------------ |
| instant                                              | Unix microseconds (`t.UnixMicro()`), read back in UTC; the zero time is `NULL` |
| `[]amr.Method`                                       | JSON array of strings                                                          |
| `[]amr.Proof`                                        | JSON array of `{"k": <input kind number>, "id": "<unpadded base64url>"}`       |
| transports                                           | JSON array of strings, `[]` for none                                           |
| `amr.Fingerprint`                                    | the string                                                                     |
| `keyring.Digest`, `keyring.Sealed`                   | the bytes; a nil or empty `Sealed` is `NULL`                                   |
| enum                                                 | its Go number; the numbers of a persisted enum never change                    |
| `uint64`                                             | `BIGINT`; a value above 2^63-1 is refused                                      |
| `bool`                                               | 0 or 1                                                                         |
| `challenge` record and counter `Session`, when empty | the empty string, never `NULL` (it is part of a unique key)                    |

A column that does not decode, or an enum number the release does not know, is a store fault: the call
fails and matches no sentinel. The kind of an `amr.Proof` is the exception: the store gives every number back
as it was stored, and `challenge` and `session`, which read the record, refuse a kind they do not know.

`Migrate` applies the missing steps in one transaction, serialised across replicas by an advisory lock
(PostgreSQL) or an immediate transaction (SQLite). On a new SQLite file replicas can fail before that lock:
SQLite refuses the change to WAL at once while another connection writes, whatever the busy timeout is
(measured on 3.54.1). Such a start has written nothing and can be made again; on a file in WAL mode,
with a busy timeout on every connection, each waits for the one before it. A newer database is accepted
only when its recorded
`readable_from` is not above what this release knows. On PostgreSQL, tables that stand in a later schema
of `search_path` than the first, where new ones are created, are refused: a second, empty set would hide
them. The error names the schema that holds the tables and asks for it to stand first in `search_path`.
`readable_from` is the largest `ReadableFrom` of every step applied and never falls, so a later additive
step cannot reopen what a narrowing one closed; `1 <= ReadableFrom <= Version`. A step an older release would misread sets it to its own version; it may
ship in a minor release, and the changelog says so. Added columns are nullable or defaulted. Steps are
append-only and run inside a transaction. An application with its own migrator copies `Schema`, has no
recorded version (`SchemaVersion` answers 0), does not call `Migrate` and so decides itself where the
tables stand, owns the upgrade and rollback rule, and tests its copy against `Schema`.

#### What the application keeps

1. Bind a store to a transaction only for writes that must commit with it.
2. Run `Sweep` on a schedule with the present instant less the tolerated clock difference; a later instant
   deletes live records and forgets revoked families.
3. A deleted account: stop serving it, `session.Manager.Purge`, `DeleteSubject`, then its own rows.
4. One database is one trust domain: whoever writes these tables can enrol a factor.
5. No unbound write while the same request holds an open write transaction: it waits for a transaction
   that waits for it. Every store call has a deadline.
6. On SQLite: a file, one connection, a busy timeout for the other processes on the file, immediate locks
   for its own write transactions and `synchronous=FULL`, or a power cut undoes a revocation. SQLite does not
   serve waiting connections in turn. One second writer, another process included, can keep any call waiting
   for many seconds, a revoke too (up to 21 beside one holder who refreshed without a pause), and nothing but
   the busy timeout bounds it. With many of them one can wait out any timeout (measured on 3.54.1). So the
   handle that writes has one connection, and several instances that write use PostgreSQL.
7. A bound handle serves one goroutine at a time. After an error of a store that is neither a duplicate nor a
   not-found, no further call is made on it and the transaction is ended.

Audit events: none. Imports: `store`, `keyring`, `amr`, `session`, `token`, `attempt`, `challenge`,
`totp`, `recovery` and `sqlstore/internal/sqlkit`; `webauthnstore` adds `webauthn`. No external module.

#### Out, and residuals

Out: MySQL (its time column and upsert differ; added when asked for); any users table; a configurable
prefix (an identifier from configuration in every statement); sharding and read replicas (every read must
see every write). Residuals: flows are not indexed by subject, so a flow in flight outlives
`DeleteSubject` for a few minutes; a challenge `Charge` racing it can leave a counter row, which only
restricts; transactions writing for several subjects can deadlock, and the request is repeated. A revoke of a
subject writes each of its sessions: for a subject with 1,000,000 of them its two updates took 26 and 4 s on
PostgreSQL 17, all or nothing. A refresh reads every token of its family a few times: after 200,000 rotations
43 to 99 ms for a statement. `Sweep` keeps the first bounded, since it deletes families that have expired, and the
rotation cap and the lifetime the second; nothing here limits the sign-ins of one subject, so the application does.

#### How it is proven

Every suite whose store it implements, and `hashtest` for the application's password writes, runs on
SQLite and PostgreSQL with each racer on its own connection and a forced interleaving for every method of
several statements, injected by a driver wrapper in the test module, never a hook in the package. Rows
written and not yet committed are raced by holding a unit just before `COMMIT`: removal against enrolment,
revoke-all and purge against mint and rotation, `Advance` against `Create`. Broken SQL variants must fail
their named test: a statement without one of its rules, or split into a select and a write (`Take` as
select then update), on both databases; a method without its subject lock, `Purge` taking tokens first, a
cap summed over rows, a sweep without its lock and outer predicate and a sweep that waits for rows on
PostgreSQL, because SQLite serialises writers and cannot show them. The migrator is tested with
concurrent starts and from every released schema; the connection rule with a cancelled context, a busy
`COMMIT` and a panic. Fuzz targets cover the
rule for keys, the instants, the stored list of transports, and that both databases store, refuse and
return the same.

Built today: the handle, the schema, the migrator, the flow, session, challenge, token, attempt, TOTP and
recovery stores, `DeleteSubject`, `Sweep` and `webauthnstore`.

### 6.20 `redisstore`: flow, session and attempt stores on Redis

A module of its own that implements `store.FlowStore`, the `session` store interfaces and
`attempt.Counter` with `Peeker` on Redis 7 or later, single node or cluster. It never stores a durable
credential (tokens, challenges, TOTP secrets, recovery sheets, passkeys) or `attempt.Marks`: those must
not be lost to eviction or failover.

Module path `github.com/meysam81/go-auth/redisstore`, tags `redisstore/v0.x.y`: its API may change while
the store contracts are new, and `v1` keeps the import path. It imports only exported packages of the
library.

#### Surface

```go
package redisstore

type Config struct {
	Client redis.UniversalClient // required, with ContextTimeoutEnabled and no timeout of -2
	Prefix string                // required: 1 to 64 of letters, digits, '.', '_', '-', ':'
}

type (
	FlowStore    struct{ /* unexported */ } // store.FlowStore
	SessionStore struct{ /* unexported */ } // session.Store, Rotator, Toucher, Lister, Purger, AttrsWriter
	Counter      struct{ /* unexported */ } // attempt.Counter, Peeker
)

func NewFlowStore(cfg Config) (*FlowStore, error)
func NewSessionStore(cfg Config) (*SessionStore, error)
func NewCounter(cfg Config) (*Counter, error)

// CheckServer refuses a server whose eviction policy is not noeviction, or that
// does not say. Call it at start.
func CheckServer(ctx context.Context, c redis.UniversalClient) error
```

`EraseSuccessors` and `CheckServer` work over a `*redis.Client`, a `*redis.ClusterClient` and a `*redis.Ring`
only, and fail over any other type.

A nil client or a bad prefix is a constructor error; `{` and `}` are refused because they would move a
key's cluster slot. `Counter` has no sweeper: keys expire. `CheckServer` asks neither whether the server keeps
its writes nor whether it is a replica: both are the application's. It asks every master of a cluster
and every shard of a ring that is up. It refuses a ring of which fewer shards could be asked than its
options name, and one of which none could be asked. The client does not say how many shards a ring has once
`SetAddrs` has changed them, so there one that is down can be passed over: such a ring is checked while all
its shards are up, or each shard with a client of its own. A ring that `SetAddrs` left with fewer shards than
its options name is refused although all of them are up.

#### Invariants

1. **Each write is one script, with every key it touches declared in `KEYS`**, but for `Reset`, which is one
   `DEL`. A family's token rows
   are fields of the family's key, so a family method's keys follow from its arguments. `Create` first reads
   which old members of the subject's set it may forget. `Purge` writes in two scripts, `RevokeSubject`
   writes a hold first when the set grew, and `EraseSuccessors` runs one script for each family.
2. **A revoke-all cannot be starved.** `RevokeSubject` passes every family of the subject; if the
   set grew since it was read, the script sets a hold, a key that lasts 5 seconds and makes `Create` fail for
   that subject, and answers "changed". The server counts those seconds. No instant of a caller is compared, so
   the clock of the instance that signs in may differ by any amount from that of the one that revokes. After
   three rounds the method is an infrastructure failure. Without the hold a subject who keeps signing in could
   keep a revoke from ever running. `Purge` first writes the tombstone
   and marks the subject as being purged, then erases its families and the mark. While the mark stands no
   session of the subject is usable, so a purge that stops half-way leaves none, and a repeat completes it.
   The second script first looks for the tombstone and reads the set again. When the tombstone is gone, or the set
   names a family the first script did not answer, the server has lost the first script: the subject could sign
   in, and another purge may have written the tombstone since. It then writes nothing, `Purge` is an
   infrastructure failure, and a repeat begins again and reaches that family too. It can fail so again only when
   the server loses its own first script before its second.
3. **The session keyspace has one hash tag**, because a lookup by digest and a subject-wide revoke must be
   one step each. The cost is one shard for all sessions.
4. Every check comes before the first write: Redis does not undo a script that fails halfway. A field that
   is missing or does not parse is an error there too.
5. **A full server must still revoke.** Scripts that remove access or keep users signed in (`Revoke`,
   `RevokeSubject`, `Purge`, `Rotate`, `EraseSuccessors`, `Touch`, `Take`) are flagged to run when memory
   is full; scripts that grant or count are refused before they start, so they fail closed.
6. Scripts compare the passed `now` and never ask the server for the time; the hold of rule 2 is the one wait
   that no `now` decides. A time-to-live is relative, so a
   constant offset of the server's clock does not change it; for a step of that clock see the residuals.
   `Create` sets that of a family key once, from its `now`, with a margin of one minute. A creator whose
   clock is ahead of the others by more than the margin ends that session early, by the excess: it fails
   closed. For `Adopt` the same excess fails open: the mark that a moved session has ended leaves early too,
   and a later run by a right clock moves the session again (measured: signed out, then moved and verified
   8 min 55 s before its `ExpiresAt`, after a clock about ten minutes ahead). Where the session was ended in the
   other system as well, as the move asks, no run finds it live there. Every other key of the family takes the lifetime that the server says the family key has left, so
   no index key ends before it, whatever the clock of the instance that rotates or re-keys: a token that such
   an instance issued is still known when it is used again after it was replaced, and ends the family, unless
   a re-key has dropped its row since. For a token that such an instance replaced, the table of `session`
   decides when its reuse ends the family. With a grace window it ends nothing until the window has closed by
   the clock of the instance that the token is presented to, and then ends the family: detection can lag by the
   difference between the two clocks. Without a window it ends the family at once. Both hold unless a re-key
   has dropped the row of the token since. A set's is what the server says its longest-lived family has left
   and 24 hours, a constant, and is only extended.
7. Instants stay exact integers: Lua's text conversion loses microseconds, so a script never stringifies
   a computed instant with it.
8. **A sweep that is cut off converges.** `EraseSuccessors` keeps its place, the cursor and the keys of the page
   it was in, in the store, so the next call goes on there and then over all families once. Each family is reached
   within the commands of one pass, about one for a family, however few of them one call has the time for (measured
   on 8.12.2 with 100,000 families and a deadline of one second: all were reached in 15 calls on a single node and in 9
   on a cluster of one). The place is the instance's own and is lost with it. It belongs to one server: when a
   failover or a restart puts another behind the client between two pages, a sweep can pass over families, and a
   later one erases what is left.
9. A script error or timeout is an infrastructure failure; after a timeout the request counts as failed.
   A constructor refuses a client that ignores the deadline of a context where its options show it:
   without `ContextTimeoutEnabled`, go-redis's default, or with a read or write timeout of -2, which
   puts no deadline on the socket. `session.Config.Deadline` would not bound a call to a server that hangs.

#### Atomic store methods

Each answers as the `sqlstore` statement of the same name except where this section says otherwise, so both
stores agree on every row of the `session` outcome table. On arguments no manager passes, the two may differ:
what one refuses with an error the other may accept or answer false.
`Counter.Hit` refuses a window under one microsecond, which `sqlstore` counts; its instants are whole
microseconds, so such a window is closed when it opens or ends at the next one. `FlowStore.Put` also takes the
id of an expired flow again, which `sqlstore` holds until `Sweep` deletes the row.

| Method                                     | Guarantee                                                                                                                                                                                                  |
| ------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `FlowStore.Put`, `Take`                    | a live id is held, consumed or not; one winner; another kind is not found                                                                                                                                  |
| `Counter.Hit`, `Peek`                      | one window per key, counted atomically                                                                                                                                                                     |
| `Create`                                   | family, row, index and set together, after one read; refused by a tombstone or a hold                                                                                                                      |
| `Activate`, `Rekey`, `SetAttrs`, `Touch`   | conditional on state, generation or revision; the first two refuse a subject being purged                                                                                                                  |
| `Rotate`                                   | one decision; a replay returns the sealed successor, head digest and generation and writes nothing; a held next digest is an error that matches no sentinel, where `sqlstore` answers `store.ErrDuplicate` |
| `Revoke`                                   | one family, on fixed keys, so a rotating token holder cannot delay it                                                                                                                                      |
| `RevokeSubject`, `Purge`                   | every family at once; `Purge` leaves a tombstone and takes two steps                                                                                                                                       |
| `EraseSuccessors`, `List`, `Get`, `Lookup` | per family; reads decide nothing; `Get` and `Lookup` find no subject being purged                                                                                                                          |

#### Persisted format

`p` is `Prefix` followed by `:1:`; the `1` is the layout version. `{s}` is the literal hash tag of the
session keyspace. `<d>` is the digest's bytes in unpadded base64url. Field values use the value encodings
of `sqlstore`, instants as decimal microseconds; an absent instant is an absent field. Unlike `sqlstore`, this
store refuses a proof kind it does not know, on write and on read.

| Key                          | Type       | Holds                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Expires with                |
| ---------------------------- | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------- |
| `p` + `flow:<id>`            | hash       | `kind`, `payload`, `expires_at`, `used_at`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | the flow                    |
| `p` + `attempt:<key>`        | hash       | `n`, `reset_at`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | the window                  |
| `p` + `{s}:fam:<family>`     | hash       | `subject`, `state`, `gen`, `methods`, `proofs`, `fp`, `stand_in`, `auth_time`, `created_at`, `activate_by`, `last_seen_at`, `expires_at`, `revoked_at`, `attrs`, `attrs_version`, `attrs_rev`; `cur`, `pend` and `prev` (the digests of the current, pending and last rotated rows); per token row `g:<d>` (generation), `c:<d>` (created), `r:<d>` (rotated) and `x:<d>` (sealed successor); `epoch` (how often the family was re-keyed after a rotation), `k:<n>` (the cut that ended epoch `n`), `e:<d>` (the epoch in which a row was rotated) | the family                  |
| `p` + `{s}:tok:<d>`          | string     | the family id of one token                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | the family                  |
| `p` + `{s}:sub:<subject>`    | sorted set | the subject's family ids, scored by expiry                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | a day after its last family |
| `p` + `{s}:hold:<subject>`   | string     | the hold itself: `Create` is refused while the key exists                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | five seconds                |
| `p` + `{s}:purged:<subject>` | string     | the tombstone                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | never                       |
| `p` + `{s}:purging`          | set        | the subjects whose purge has begun and not ended                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | never                       |

A row is current when it is `cur`, pending when it is `pend`, rotated otherwise. Only the `cur` and `prev`
rows can hold a successor. A rotated row is gone when it was rotated at or after `k:<n>`, `n` being its epoch:
a re-key records its cut and looks for no row. Nothing indexes successors.

`Create` removes a member from the subject's set when it expired more than the margin ago and the server no
longer has its family. The first condition alone would be the clock of one caller: one that runs ahead would
take a live session out of reach of `RevokeSubject` and `Purge`. A set holds the sessions of about one
lifetime, ended ones too; after a pause in the sign-ins it can still name families that are gone, of which each
sign-in forgets 100.

A layout change takes a new version segment: everyone signs in once and flows in flight fail once.

Audit events: none. Imports: `store`, `keyring`, `amr`, `session`, `attempt`, the standard library and
`github.com/redis/go-redis/v9`.

#### Out, and residuals

Out: the durable stores named above; a client constructor (the application owns its client, TLS and
credentials); sharding sessions (it would make revoke-all several steps).

**The clock of a Redis host is slewed, never stepped, while the server runs.** The server drops keys by its
own clock, and the store cannot detect a step. A step forward drops early what it passes: sessions and flows
are then refused, which fails closed, while counts are forgotten, so the limits on attempts are weaker until
the counts have built up again. A step forward past the end of a session, and back before the server has
reclaimed the expired keys, brings the session back; a rotated token of it can be unknown, so that its reuse no
longer ends the session. A step of a day or more, and back in the same way, can also leave a session that `List`,
`RevokeSubject` and `Purge` do not find, usable until it expires or `Revoke` ends it by its id. A shorter one
hides none, and neither do several that add up to less than a day, because the set of a subject outlives its
longest-lived family by 24 hours (measured on 7.4.12 and 8.12.2 with 3,000 sessions of an hour and steps of 2, 20
and 23 hours: none missed in 60 rounds; with 30 hours, up to 752 in a round). The price is that the set, and the
subject id in its key, stay up to 24 hours and a minute after the last session would have expired; `Purge`
removes them at once. A set of a build without this margin ends with its sessions. A later sign-in extends it when
the new session ends less than 24 hours before the set does, or after it. Until the set ends 24 hours after a
session that such a build opened, a shorter step can still hide that session.
After a step forward and back the operator removes every key that begins with `p` + `{s}:fam:`, which ends every
session, and leaves the tombstones. Measured on Redis 7.4.12 and 8.12.2 with steps of 40 days and 3,000
sessions, in one run on each: back within 0.2 s, 398 and 463 were missed, after 0.5 s none; with 1,000,000
more expired keys, 719 and 689 were in no subject set after 20 s, the longest tried. Another run gives other
numbers. The window lasts until the server has reclaimed the expired keys: from under a second to more than
20 s in these measurements. A constant offset of 400 days either way passed every suite, and steps in one
direction only hid no session. A step back while a hold stands (rule 2) keeps the sign-ins of its subject
refused for as much longer, which fails closed (measured on 7.4.12 and 8.12.2 with a step of an hour);
removing the hold key ends it.

The application runs `maxmemory-policy noeviction` (an evicted subject set hides live families from
revoke-all, an evicted tombstone lets a purged subject back), keeps sessions on a server apart from what
unauthenticated traffic fills, and, with credentials elsewhere, commits a credential change and then records
the `RevokeSubject` as owed in that commit, retries it until it succeeds and runs it before any further change
(`session`, application rule 4). Residuals: replication is asynchronous, so a failover can lose a revocation,
a consumed flow or a counted attempt, make a replaced token current again, undo a re-key and bring back a family
that a reuse ended (measured on 7.4.12 and 8.12.2 with a replica that was cut off and promoted;
`min-replicas-to-write` makes a revoke fail only once no replica has answered for `min-replicas-max-lag`);
a restart from a snapshot that is older than the last writes undoes the same things (measured with a snapshot
from before a revoke: the revoked session verified), so the server runs with `appendonly yes` and
`appendfsync always`; after either the application repeats the revocations and the purges it recorded, or ends
every session, and a `Purge` that lost its first script answers an error, unless another purge has written the
tombstone again and no session that began in between is still there (rule 2); an application that cannot accept
that keeps sessions in SQL; the
tombstone, the key names and the mark of an unfinished purge hold the subject id; a family key grows with its
rotations, bounded by the rotation cap (at most 1,000,000), so the cap is set from the session and access
token lifetimes; the rows a `Rekey` took stay in it, unusable, until the family goes (with 1,000,000 rotated
rows its script, and that of a `Purge`, took about 0.3 ms or less on the test machine, on Redis 7.4.12 and
8.12.2, and up to 2.9 ms in single runs under heavy load (`Purge`, 7.4.12), where deleting the rows in the
script took 10.2 and 11.6 s); a
`Rekey` whose cut lies below those of more than 10,000 earlier ones, after the clock went back, is an
infrastructure failure before any write (the time grows with the number of cuts: for 10,000 it was measured
from about 0.04 s to about 0.2 s on a shared 12-core test machine, the higher figure under heavy load, on
Redis 7.4.12 and 8.12.2); index keys outlive a purge until they expire, and so does that of a pending token that a later rotation
or a re-key replaced: one for each `PendingFor` that passes in the life of a family, and one more for each re-key, since
the rotation after a re-key waits for no other (518,400 at 5 seconds and 30 days without a re-key; that many
keys took 100 MB on 7.4.12 and 77 MB on 8.12.2). The rotation cap does not count them, so this is what the
holder of a session, whose refreshes are refused on the way or abandoned, can make the server keep until the
session ends. They have no shorter life because the contract of `session` ends no pending rotation with its
window, so its token must stay known; `List`, `RevokeSubject` and `Purge` each walk every session of the subject in one script while the
server runs nothing else (at 10,000 sessions 0.14, 0.12 and 0.06 s at most, at 100,000 1.4, 1.0 and 0.3 s, on
Redis 7.4.12 and 8.12.2; past five seconds the server answers everyone else `BUSY`). The set holds the
sign-ins of the last session lifetime and minute, and those of a clock that is wrong for as much longer
(measured: 1,301 members at 1,300 sign-ins in that time), and nothing here limits them, so the application
limits the sign-ins of one subject. `List` takes two trips, so a sign-in that replaces the only session between
them gives an empty list.

From the moment the session slot of a cluster is marked as moving to another node until the move is over,
`Create`, `Activate`, `Get`, `Lookup`, `Rotate`, `Rekey`, `RevokeSubject` and `Purge` fail with an
infrastructure error for every subject, because each names a key that normally does not exist: nobody signs
in, is looked up or refreshes meanwhile. `List` can fail once keys have moved. While a purge is unfinished its
mark is there, and some of these calls can succeed: in three runs with the slot only marked as moving,
`Activate`, `Get` and `Lookup` failed in one and worked in two, and so did a `RevokeSubject` of a subject that
was held; the cause of the difference was not established. `Create`, `Rotate`, `Rekey` and `Purge` failed in
all three. So a slot move is a maintenance window. The calls complete when they are repeated after the move,
and a purge is repeated then; `EraseSuccessors` can pass over families that are on the other node, without an
error, and a later sweep erases what is left (measured on two masters, 8.12.2, with go-redis 9.24.1). A failover
and a restart that put another server behind the client between two scans do the same. The place kept between
calls is dropped only when the address of the node has changed, and a client of `redis.NewFailoverClient`
shows one address for every server.

#### How it is proven

`flowtest`, `sessiontest` with every capability but `SharedTransaction`, and `attempttest` on a single Redis 7
node and on a one-node Redis 8 cluster, which refuses a script whose keys span slots. Named tests cover what
the suites cannot: only
declared keys are touched; every refusal leaves the keyspace unchanged; a re-key does the same work for 10 and
for 1,000,000 rotated rows; a full server still revokes; revoke-all gives up rather than loop and ends while
sign-ins continue, whatever the clock of the instance that signs in, from a minute behind to a minute ahead of
the one that revokes; `Revoke` sends one script and needs no retry while its token holder rotates (that it wins
against a rotation loop is a `sessiontest` test, run on every store); a subject set's expiry never shortens,
and is a day after that of its longest-lived family;
a family that a clock within the margin opened ends no earlier than its record, and one that a clock further
ahead opened ends early by the excess; no index key ends before its family key, whatever the clock that
rotates or re-keys, no method after `Create` moves the end of a family key, and the reuse of a token that such
a clock issued ends the family;
no sign-in by an instance with a wrong clock hides a session from a revoke or a purge of its subject; what a
step of the server's clock and a failover leave is as stated, and a step shorter than a day hides no session,
with the keys expired or put back by hand;
instants survive scripts;
a server that never answers, half a record and `min-replicas-to-write` without a replica are errors;
`CheckServer` refuses. No fuzz target.

### 6.21 `authtest`: the conformance suites and the virtual authenticator

`authtest/<pkg>test` holds one suite per contract, so running one compiles only what it tests. A suite
never skips what it was asked to prove, and the root `authtest` package holds no code (`FlowStoreSuite`
becomes `flowtest.Suite`, the WebAuthn suite and virtual authenticator move to `webauthntest`,
`FillNonZero` is no longer exported).

| Package         | Contract                                       | Declared capabilities                                            |
| --------------- | ---------------------------------------------- | ---------------------------------------------------------------- |
| `flowtest`      | `store.FlowStore`                              | none                                                             |
| `webauthntest`  | the WebAuthn stores; the virtual authenticator | none                                                             |
| `sessiontest`   | `session.Store`                                | `Rotate`, `Touch`, `List`, `Purge`, `Attrs`, `SharedTransaction` |
| `tokentest`     | `token.Store`                                  | `Find`, `Import`, `Units`                                        |
| `attempttest`   | `attempt.Counter`                              | `Peek`, `Sweep`, `Marks`                                         |
| `challengetest` | `challenge.Store`                              | none                                                             |
| `totptest`      | `totp.Store`                                   | `Import`                                                         |
| `recoverytest`  | `recovery.Store`                               | none                                                             |
| `hashtest`      | the application's two password writes          | none                                                             |
| `oidcrptest`    | a mock provider that attacks a relying party   | none                                                             |

#### Surface

```go
// The common shape; the store type and capabilities differ. sessiontest adds Tx and tokentest
// adds Unit, each set with its capability; New and Seam of webauthntest return both stores.
type Harness struct {
	New          func(t *testing.T) token.Store // required: fresh for each subtest
	NewSubject   func(t *testing.T) string      // required where records name a subject
	Capabilities Capabilities                   // where the contract has capability interfaces

	// Seam returns a store that runs between after each method's first data
	// access and before its second.
	Seam func(t *testing.T, between func()) token.Store
	// Atomic names the raced methods that are one statement or one script.
	Atomic []string
}

func Suite(h Harness) func(t *testing.T)
func NewMemoryStore() *MemoryStore // correct, for tests and examples, never production
```

#### Rules of every suite

1. A missing required field fails; nothing is skipped.
2. Capabilities are checked both ways: a declared one is tested, and a store with one the harness did not
   declare, or lacking one it did, fails.
3. Each raced method is proved atomic by being named in `Atomic` (the seam must then never run inside it)
   or by running the seam (which must then run). An unwired seam cannot pass, an unknown name fails.
4. A forced interleaving never deadlocks a correct store: the competitor runs in its own goroutine, and
   after two seconds counts as blocked. A harness therefore lets a blocked call wait well beyond that (on
   SQLite a busy timeout of at least five seconds). The seam is armed for one call, so fixtures and the
   competitor do not spend it.
5. Real concurrency runs too, on a pool that already holds enough connections.
6. Every exported field round-trips with distinct non-zero values, to the microsecond; a field the filler
   does not know fails the suite.
7. Instants are passed, far from the wall clock, so a store that reads its own clock fails.

#### Persisted formats, audit events, dependencies

None persisted and no events. Each suite imports the package it tests, `hashtest` none, and two internal
helpers (`internal/roundtrip`, the field filler; `internal/mutant`, the runner), with `store`, `amr` and
`keyring` where needed; `webauthntest` also imports go-webauthn's protocol packages. No suite imports another.

#### Out

No suite can prove that a write stays committed after the caller rolls back, or that a reader reads the
writer and not a replica; those are contract text of the packages concerned.

#### How it is proven

A suite that passes a correct store says nothing about what it catches. So each suite package runs its
`Suite` against copies of its memory store with exactly one invariant broken, each in a re-executed test
binary, and requires the run to fail on the subtest that guards that invariant; a mutant that dies for
another reason does not count. The suites that shipped without mutants get them: for `flowtest` a `Take`
that ignores the kind among others; for `webauthntest` a store that loses `Confirmation`, a read-then-write or mark-clearing
`RecordAssertion`, one that assigns or drops `UVInitialized`, a credential id unique only per subject, a
moving `Ensure`, case-folded handles and a mark that succeeds on no row. Mutants never run inside an
application's own `Suite` call. The seam rules have their own tests.

**A virtual authenticator.** `webauthntest.NewAuthenticator` (ES256, Ed25519 and RS256,
any attestation shape, settable flags and counters, and hooks that forge a wrong
origin, RP ID hash, challenge or type) gives every check in §6.16 a test that
produces the attack, not a mock that pretends to. A real browser drives the
example in CI, because only a browser shows that what `toJSON()` sends is what
the library accepts, and the suites run against `sqlstore` on SQLite and PostgreSQL
(`internal/sqltest`).

Built today: `flowtest`, `webauthntest`, `oidcrptest`, `tokentest`, `sessiontest`, `attempttest`,
`hashtest`, `totptest`, `recoverytest` and `challengetest`; every other suite arrives with its package.

#### `oidcrptest`: a mock identity provider

A provider on loopback TLS that speaks the four profiles and forges the known
attacks, so that every `oidcrp` check, and an application's own callback, can be
tested against the attack itself. It is never an identity provider for anything
but tests, persists nothing and emits no event.

##### Shape

```go
func NewIdP(t *testing.T, p Profile) *IdP // GenericOIDC, GoogleProfile, MicrosoftProfile, GitHubProfile; zero fails
func (i *IdP) Peer(path string, p Profile) *IdP // another issuer, same listener, own keys and state
func (i *IdP) Provider(id, redirectURI string) oidcrp.Provider
func (i *IdP) Client() *httpx.Client
func (i *IdP) SignIn(id Identity) // tri-state claims, membership, tenant, names, amr, raw extras
func (i *IdP) Arm(a Attack)       // NoAttack is the honest provider
func (i *IdP) ArmAt(f Fetch, a Attack)
func (i *IdP) Authorize(redirectURL string, cookies ...*http.Cookie) (*http.Request, error)
func (i *IdP) Requests() []Request
// Switches: omit response iss, end-session or key id; override a discovery member;
// set token auth methods; set the mock's clock.
```

`Attack` covers signature (none, HMAC with the public key, wrong or swapped key
id, several signatures, foreign key issuer, encryption key, 128 published keys that
share the id of the token or, with the key ids omitted, have none), every ID token
claim check, the authorization response, discovery, transport and key rotation, and
the token and user endpoints.

##### Invariants

1. The honest mock enforces the protocol, so dropping a defence fails without any
   attack: it requires code flow, its client id, the registered redirect URI, an
   S256 challenge and, except for `GitHubProfile` (OAuth 2.0), a nonce; refuses a used,
   unknown or foreign code, a wrong redirect URI, verifier, secret or unlisted auth
   method; and requires the access token and email scope for user data.
2. Attacks on discovery or keys are armed before a client first fetches them, and
   the test asserts the fetch, or a cache would hide the attack.
3. ID tokens carry `iat` from the mock's clock and expire five minutes later;
   the generic and Google profiles send and advertise `iss`, the GitHub profile
   sends it and has no document to advertise it in; a numeric GitHub id is sent
   verbatim.
4. With `NoAttack` every profile completes.

Out: refresh, revocation, UserInfo, consent screens. Residual: a mock proves the
checks against what is modelled, not against a live provider.

### 6.22 Examples

#### Purpose

`examples/complete` is a runnable application, a module of its own, that wires password, TOTP, passkey
and a federated sign-in against a mock provider and shows every order the primitives require of their
caller. It is a demonstration, not an API and not production code. `examples/passkeys` stays as the
one-package demo the browser test drives.

#### Shape

It runs `sqlstore` and `sqlstore/webauthnstore` on SQLite, with an optional second database for
sessions to show split stores. It owns its user, identity-link, owed-revoke and mail-queue tables, its
credential reader and admitter, and a minimal mock provider. The recovery-code method is classed as
possession. The reader reads one snapshot of the writer, answers an unknown id as a subject holding
nothing with a non-zero epoch, and answers an unconverted second factor from another system as held and
suspended, so that the password alone cannot sign in and enrol a new factor. The marker is derived from the carried-over value and ends when that value is consumed: by the enrolment
of an authenticator or a confirmed passkey, by its conversion, by a removal that would otherwise leave
nothing but the carried factor, or by the operator. Each consumes it in the one transaction that raises the
epoch, so a conversion run again cannot bring it back, and clears the value, which is a secret in clear.

#### Orders it shows

1. **Credential changes.** Every one (password set, change, reset, invalidation, removal; a passkey,
   authenticator or sheet; a link or unlink; a clone mark set or cleared) raises the epoch in its
   transaction; a rehash, a spent recovery code and a pending enrolment do not. A change behind a step-up
   first locks the user row conditional on the epoch the step-up read, so a change that landed in between
   refuses it (a change that completes in a later request records that epoch when it opens), and raises the epoch last, so that a wrong code commits its count and nothing else. Every
   change that adds or removes a way in revokes the other sessions; where sessions are in another store
   the revoke is recorded as owed, retried until acknowledged, and run before any further change. Until
   then the change is answered as a fault, never as done; recovery codes that it wrote are in that answer,
   marked as unfinished, since they are shown now or never. A new clone mark revokes nothing: it
   raises the epoch alone, which refuses every session by its stamp, and no revoke is owed.
2. **Transactions.** No mint, refresh or re-authentication runs inside an application transaction.
   Attempts, challenges, flows and the counts of codes for an authenticator in use are written outside it,
   so a rollback never gives a guess back. One count is written inside the transaction of a change: that of
   a wrong code at the confirmation of a pending authenticator. It is not lost, because the transaction then
   commits it and nothing else (order 10). A passkey's assertion has a transaction of its own, which commits
   the signature counter or the clone mark. Two other writes are inside a change's transaction on purpose,
   and neither grants anything. The flow of a passkey registration commits with the record of the epoch it was opened at, since neither is of use
   without the other. The `Discard` of open challenges commits with the change that calls for it: before
   the change a second step could begin again on the old credential, and after it a crash would leave the
   open ones.
3. **Password sign-in** follows `attempt`'s numbered order; after a match: invalidation, account checks,
   `Succeeded`, rehash, second factor, mint. An account whose address is not verified, blocked or not, is a mismatch
   in the answer and in the counts, or a sign-up followed by a sign-in would say whether the address had an account
   (CWE-204). The event says that the password matched, the link is mailed again within the budget of the
   address, and the text of a mismatch tells everybody that a new address is verified first. The mailed step-up is redeemed by the same browser and
   re-checks the stored password and the account, and a refusal lifts nothing. Where the password is
   the only factor and is shorter than today's minimum (chosen beside a second factor that is gone, or kept
   from an older system), the sign-in succeeds and the answer advises a longer one: the minimum binds when
   a password is set (`hash`, `MinRunes`).
4. **Second step.** Open the challenge, `Recheck` before anything is written, verify for the record's
   subject, complete, mint. An old password therefore counts no failures and burns no codes. A passkey's
   purpose is the challenge's binding; user verification is trusted only after a password.
5. **Passkey sign-in** reads the fingerprint after the assertion; the mint closes the gap by requiring
   the proved credential in the state it reads.
6. **Federated sign-in.** Begin by a same-origin `POST`; the callback sets no session and hands off a
   code; redeem by a same-origin `POST`. The link is found by provider, issuer and subject; a colliding
   address is refused, whatever state the account is in; a new account takes only a verified address. What a
   code is for, a sign-in or a link, was decided when the flow began. A provider stands in for a held
   second factor only while its setting is on each time the account check is asked, at every phase; at
   sign-in the callback must also have decided it, never the method set. Withdrawing it turns the setting
   off first and then revokes every linked subject's sessions. The operator's command refuses a name that is
   no configured provider and has left neither a setting nor a link, so a mistyped one is no success. The
   second step after a provider has a budget of its own. Together with the one after a password it stays
   below the wrong codes in a row that turn an authenticator off.
7. **Step-up.** Decide before spending whether the account can finish. A sign-in is never a proof. The
   first step is the password, under its own subject-keyed limiter; only then a held second factor, under
   a limiter. One passkey assertion that verified the user answers the whole. A code is never verified
   before the password, so a stolen session cannot disable the owner's authenticator. An account with no
   password and no such passkey is answered "unavailable" with nothing spent, and first sets a password
   through a mailed link, which creates and removes no factor. No step-up touches the sign-in budgets.
8. **Mailbox proof** before an account's first second factor, and before a linked identity or a new recovery
   sheet on an account without one, bound to the session family, the action (for a link the provider too) and
   the epoch. The password alone therefore adds nothing that outlives a reset.
9. **Keeping the session** after a change (a conditionally created passkey proves nothing until the
   owner confirms it behind a step-up; 6.16): revoke the others, discard open challenges after a password
   change, a replaced sheet, a removed factor or an unlink, then `Reauthenticate` after a proof, or
   `Restamp` for a just-added credential with no proof, or end. `AuthTime` moves only when the request
   verified a credential held before the change.
10. **TOTP** is enrolled after a step-up and confirmed in one transaction that commits a wrong code's
    count; the first factor generates a recovery sheet; removing the last factor removes the sheet.
    **Recovery codes** are regenerated after a step-up, and the session drops the old sheet's proof.
11. **Linking** needs a step-up before `Begin`, and the mailbox proof (order 8) where no second factor is
    held, a callback bound to the live session, and the link
    committed before any fingerprint is read. The change is conditional on the epoch the step-up read, which waits
    beside the flow. An identity that signs in to an account already is refused; a unique index decides, not a
    read. **Unlinking** never removes the only way in, and a linked identity counts as a way in when a password or
    a passkey is removed.
12. **Password change** predicates its write on the version read before the proof. **Reset** checks the
    token, reads the version and the address, hashes, then consumes and predicates on it (with split stores: consume,
    invalidate, write, revoke); it revokes every session, mints none, lifts the attempt marks, flags the
    account for review and mails the owner, and the next session is shown every passkey and linked
    identity with a way to remove each.
13. **Sign-out** is `session.End` with the cookie, which works on a stale one.
14. **Sign-up, address verification and operator writes** follow `hash`'s and `token`'s rules: budget
    before the key derivation, one answer for a taken address, a conditional verification write, and an
    operator write that revokes every session. A verification link takes the password of the sign-up too,
    where the account has one. Who signs up again with an address that waits for its verification, or asks
    for a reset, is mailed a link that sets the password and verifies the address, so a password that
    somebody else chose for it never becomes a way in. An unverified account without a password is mailed
    the verification link in both cases, and that link verifies it alone. The same file recovers an account whose only second factor
    nothing can prove: verify the person, then in one transaction consume the carried-over value, remove the
    second factors and every linked identity, raise the epoch, revoke every session, invalidate the password
    and the tokens, drop the challenges and queue the owner's mail. After it nobody signs in with an identity
    at a provider alone; the owner resets the password, then enrols and links behind the mailbox proof.
15. **Every added passkey, authenticator and link is mailed to the owner.**
16. **Every mailed link** carries in its token a keyed digest of the address it is mailed to, and takes
    effect only while that is still the account's address, so that the holder of a former mailbox cannot
    act on the account. An address has one spelling: lowercase, without the final dot of its domain, and
    with a domain of ASCII letters, digits, hyphens and dots; any other domain is refused, where a real
    application maps it to its A-label.
17. **Account deletion** needs a step-up. One change disables the account and revokes its sessions; then
    `session.Manager.Purge` runs outside any transaction, and one transaction of `sqlstore.DeleteSubject`
    and the application's rows. The account serves nobody from the first commit on, each step can be
    repeated, and the worker repeats one that failed. A ceremony that had begun keeps the account's id in
    its payload until it expires. **Signing out everywhere** revokes every session, the acting one
    included, and leaves the epoch, since no credential changed.
18. **Mail is queued with what it tells of, and sent at least once.** A worker leases a row and counts the
    attempt, sends under a deadline below the lease, and deletes the row after the send. The waits between
    attempts grow, and after five the message is dropped and logged. Its budget is spent once, not once per
    attempt, and the link of a retry ends the one before it. The row stays while the message is out, so an
    erasure removes it. A crash between the send and the delete sends a message twice.

#### Out, and residuals

Refresh rotation and JWTs, Redis and production concerns are not shown. A staged
recovery exchange is stated and tested by `challenge`. There is no re-authentication request at a
provider, so an account without a password proves a change with a user-verifying passkey, or first sets a
password through a mailed link. A fault after a proof was spent costs the proof (6.13, rule 13). A message
that is being sent while its account is erased still arrives. A sign-in with the right password of an
unverified account makes two writes more than a mismatch, the budget of the address and the queued letter,
and a stopwatch sees them. Whoever signs up with an address and then signs in with the password they chose
tells in a few sign-ins, by time alone, whether the address was free or taken: on PostgreSQL 17 the medians were
29 to 32 ms for a free address and 18 to 20 ms for a taken one, and one sign-in of each told them apart 85 to 91
times in 100 (two runs on a busy machine, 2,000 sign-ins of each kind, a password hash that costs next to nothing,
and no letter sent meanwhile). The answers, their headers and the budgets of the network that asks do not differ.
The budget of the address is five letters an hour, for sign-ups, resets and verification links together. A
stranger who knows an address can spend it first in each hour, and its owner gets no verification link for as
long as they go on.

#### Proof

One end-to-end test drives the whole application over HTTP with the virtual authenticator, the TOTP test
helper and the mock provider. It carries every application rule that `hash`, `token`, `attempt`,
`challenge`, `amr` and `session` state and cannot test in the library, `hashtest` over the password
writes, and the attack tests of the orders above, each failing when its step is removed. CI vets, checks
the module is tidy and runs it under the race detector.

---

## 7. Composed flows, deferred

Composing primitives into working flows is exactly what produced F-01, F-11, F-12, F-15, F-29, F-30 and
F-35, so v2 ships building blocks and a runnable example. Composed flows may come in v2.x.

What a composition must get right for security is therefore part of the primitives' contracts, not of a
flow package: the order of a session mint and what must happen on a credential change (`session`, `amr`);
which attempt budget is hit when (`attempt`); the order of a password reset (`token`, `hash`); spending a
challenge attempt before comparing (`challenge`); the order of a federated callback (`oidcrp`). The
example application shows each.

A flow package, when it comes, must clear four bars:

1. **No fail-open on wiring the library cannot verify** (F-35). Every dependency is a constructor argument
   validated at construction, with no nil-tolerant field and no zero-value-usable type. A flow that cannot
   answer a question refuses.
2. **The default never decides security.** No enum whose wrong value is a bypass; two behaviours that
   genuinely differ are two constructors with names you have to type.
3. **No accreted identity decisions** (F-01 began as a convenience). The flow package may not import a
   user store; it takes application callbacks and returns decisions.
4. **No blinded observability** (F-22, F-34). No decorators: primitives emit, the flow package passes a
   logger through.

---

## 8. Testing

Every fix ships with a test that fails when the fix is reverted; tests are named for the attack and cite
the RFC or CVE class; adversarial suites per package mirror the defect classes; a weekly mutation run
reports how hard the suite bites; fuzz targets cover every parser reachable with attacker-controlled
bytes. Vulnerability reproductions are tests in the package, never standalone programs, which rot and ship
in the module zip.

**Conformance suites the application runs against its own store.** `authtest/<pkg>test` has one suite per
contract. Each covers what an application otherwise gets wrong: atomic methods raced from separate
database connections; expiry just before, at and after the instant, judged by the passed `now`; every
exported field round-trips; not-found is never confused with success; duplicates mean what the method
says; ids compare as bytes.

**Interleavings are forced, not left to chance.** A store whose method reads and then writes gives the
suite a seam that runs a second call between the two; a method that is one statement or script is named in
the harness's `Atomic` list. A raced method that neither runs the seam nor is named fails.

**Mutant stores.** A suite that passes a correct store says nothing about whether it would catch a broken
one. Every suite, those of the shipped packages included, runs against deliberately broken copies of its
memory store, one invariant broken in each. Each runs in a re-executed copy of the suite package's test
binary, and the parent requires that copy to fail on the named subtest; they never run in an application's
own `Suite` call. A WebAuthn store whose `RecordAssertion` clears a clone mark is one of them, because
suspension rests on the mark.

**Real databases.** `sqlstore` passes every suite on SQLite and on PostgreSQL, the oldest and newest
supported, together with broken SQL variants that only PostgreSQL can show: SQLite serialises writers and
hides a race that needs READ COMMITTED, and the attempt store runs a two-connection sweep test there. The
Redis stores pass the flow, session and attempt suites on a single node and on a cluster. Drivers live in
test modules.

**Faults, upgrades, mutation.** For every package that calls a store, a test fails each store call in turn,
and returns a not-found or a zeroed record where the contract forbids one, and asserts that no call
succeeds. A database written by each released schema version is migrated and read back. A pull request
that changes a security package must keep that package's efficacy floor. Every emitting package tests that
a cancelled request still records, that a failed log keeps a removal and a refusal and hands out no grant,
and that a spend inside a caller's transaction rolls back with it.

**Jobs.** `sql-store`, `redis-store`, `redis-release`, `example` and `mutation` are in the required CI
gate; `hydra-interop` and `oidc-conformance` run nightly. The module `examples/sqlitestore` is deleted
when `sqlstore` lands, the supported store, and its SQL tests move with it.

**Test modules.** Drivers and servers stay out of the library's module: `internal/sqltest` (SQLite and
PostgreSQL), `redisstore`, `examples/passkeys/e2e` (a browser) and `examples/complete` (the runnable
application). Database tests skip without an address and fail without one under CI. The one required check
gates every job: beside lint, test, build, vulnerability and API checks, a fuzz matrix, the password
duration test without the race detector, the dependency footprint, and a release of `redisstore` built
without its development `replace`. Container images are pinned by digest.

**Releases.** release-please releases two packages: the library, and `redisstore` starting at `0.1.0` with
the tag form `redisstore/v...`, because without an initial version its first release would be `1.0.0`,
which the module proxy never forgets. Each has a pull request of its own, so that the library can go first:
a release of `redisstore` requires a released library version in `redisstore/go.mod`, which carries a
`replace` for development, and the gate refuses one that does not. On `v0` an incompatible change of
`redisstore` raises its minor version. `docs/ci.md` has the order and the command of the dry run.
Before the first beta, by hand: a release-please dry run. Version 2.0 has no GitHub preset; §6.12 says
what one needs first.

**Attackers, not mocks.** `authtest/webauthntest` has a virtual authenticator that forges a wrong origin,
RP ID hash, challenge or type and sets any flag or counter. `authtest/oidcrptest` is a mock identity
provider that forges each attack `oidcrp` defends against, for all four profiles, so every check has a
test that produces the attack, and an application can run it against its own callback. Published vectors
are used where a standard has them (RFC 4226, RFC 6238, the argon2 and bcrypt vectors, the W3C WebAuthn
vectors); known-answer vectors pin the `keyring` formats.

**Fuzz targets** cover, beyond the `store` grammar: `keyring`'s two parsers, `token`'s presented-string
check, `httpx.ParseHTTPSURL` and `httpx.PublicAddr`, the trusted-origin parser, the forwarded-header walk,
the credential extractors, attempt key framing, the `challenge` hand-off token and codes, the TOTP secret
import and code normalisation.

Password verification is tested on recorded KDF runs and on durations, and against strings produced by
other implementations; the duration test runs in a CI step without the race detector.

**Against the real thing.** A browser drives the passkey demo (`examples/passkeys`) in CI, because only a
browser shows that what `toJSON()` sends is what the library accepts, and the complete example
(`examples/complete`) has its own end-to-end test. `oauthrs` and `hydra` run against a real Ory Hydra on a
schedule, because a fake hides what Hydra actually answers. The OpenID Foundation relying-party test plans
run against the complete example on the same schedule.

---

## 9. Compatibility with v1

v2 is a new import path, so nothing breaks by upgrading: a consumer moves when it chooses. v1.x receives
security fixes for twelve months from the `v2.0.0` release, with the end date stated in `SECURITY.md`.

- `UserStore` is gone. The application already has a user table; it uses it directly and calls the library
  for verification only.
- WebAuthn credentials registered by v1 carry over as second factors. A v1 credential's user handle is the
  subject ID, so the application seeds its `HandleStore` with that value for those subjects before any
  `Begin` runs for them; `BeginRegistration` and `BeginSecondFactor` call `Ensure`, which stores a fresh
  random handle for a subject that has none, permanently, so either one before seeding strands the v1
  handle. Their backup flags move from v1's metadata keys into the typed fields; a credential whose flags
  were never recorded is imported as `ImportedVersion` and takes them from its next assertion
  (`webauthn`). That
  handle may be guessable (§5).
- **Password digests carry forward.** `hash` verifies v1's bcrypt strings and reports `NeedsRehash` with an
  argon2id string. Two breaks. v1 accepted bcrypt cost up to 31 and v2 refuses a string above 15, because a
  stored cost is a CPU-exhaustion lever; a deployment that hashed above 15 rehashes before it moves. A
  string made by a writer that cut a password longer than 72 bytes does not verify with the full password
  (F-10), and its owner resets. A binary that runs v1 cannot verify an argon2id string, so writing argon2id
  is a one-way step.
- **No v1 TOTP secret, recovery digest or token digest is verified by the library.** A format with a second
  verifier is a permanent attack surface, and the v2 formats bind to a subject and name their key. A TOTP
  secret is converted once: open it with v1 and import it with `totp.Manager.Import`, which accepts 16 to
  64 raw bytes (v2 writes 20). Recovery sheets are generated again, or verified by the application's own
  code until then. Stored token digests cannot be re-keyed, so reset and verification links in flight at
  the switch are requested again (their lifetimes were one and twenty-four hours); an application that
  holds its own secrets in plaintext can move them in with `token.Manager.Import`, in one unit with the
  deletion of the old row, and spend them until they expire.
- **An account that had a second factor under v1 is answered as having one until it holds a v2 one.** A
  credential reader that finds no v2 secret answers "none held", the floor falls to `AnyFactor`, and the
  password alone signs in, after which an attacker who holds it can enrol a factor of their own. So an
  enabled v1 secret that was not converted, or unused v1 recovery codes kept as the only second factor, are
  answered in the TOTP kind as `amr.Held(id).Suspend(id)` with a stable, non-empty id. A secret that the
  application verifies with its own code is held there and not suspended. Recovery codes that it verifies are
  held in the recovery kind, which raises no floor: the entry in the TOTP kind is what holds it up. An
  enrolment never confirmed is not held. A suspended entry locks the account: nothing but an operator order, which does not rest on the password,
  gets it back (verify the person; consume the value, raise the epoch, revoke every session, invalidate
  the password and the tokens in one transaction; mail the owner; then enrol behind the mailbox proof), so
  count such accounts before switching. The reader derives the entry from the v1 value while it is enabled
  and not consumed, v1 stops changing second factors before a conversion runs, and every consumption (an
  enrolment, a conversion with its `Import`, a removal that would leave only suspended factors, the
  operator) is one transaction that raises the epoch and is never undone by a rerun. The complete example
  carries `TestMigration_UnconvertedSecondFactorIsNotPasswordOnly` and its siblings.
- v1 sessions are not accepted as they are: everyone signs in again, unless the application moves each
  live session in once (`session.Manager.Adopt`), with the methods and proofs that back it, so
  that cookies survive; a session whose proofs the application cannot name is not moved, nor one whose
  methods do not meet the present floor, since `Verify` never applies it
  (`TestBackfill_BelowFloorNotMoved`), nor one of an account that may not sign in, since `Verify` never asks
  the account check (`TestBackfill_AccountThatMayNotSignInNotMoved_CWE285`). Access and refresh
  JWTs are not carried over. OpenID Connect flows in flight fail once.
  Federated identities are keyed by provider id, issuer and subject; a GitHub identity's issuer is
  `https://github.com/login/oauth`.
- `middleware` maps to `httpmw`, and `session.SessionTokenLocation` to its extractors and cookie;
  `audit.AuditLogger` and `StdLogger` map to `audit.Logger` and `audit.NewSlog`. v1's configurable
  redaction becomes a vocabulary without personal fields plus `ReplaceAttr`. A v2 audit logger is required
  and synchronous; v1's was optional.
- `middleware.BasicAuthMiddleware` and the audit wrappers have no
  replacement; the migration guide names what to write instead.

A move ships in steps. Deploy a release that reads both forms before one that writes the new form;
passwords take two releases, because a release without v2 verification cannot sign in anyone whose hash is
argon2id. The application adds a password version and a credential epoch; the epoch starts at 1 (zero is
refused), rises with every credential change and ships before anything reads it.

The migration guide (`docs/migration.md`) says what to write instead of each removal and carries the parity
table: every exported symbol of every non-test file of v1, mapped to its v2 home or marked removed with its reason; the removals that change how an application is
built are the rows of section 3.
`v2.0.0` is not tagged while a symbol is missing from it. Rows include: reset and verification token
generation, validation and completion and their TTL settings map to `token.Manager` (`Issue`, `Check`,
`Consume`, `Config.TTL`), the composed flow being the application's; the bounded default OIDC HTTP client
and its timeout and size constants map to `httpx.New`, with both values required.

---

## 10. Decisions

Numbers are never reused.

1. **The library never owns identity.** No `UserStore`, no lookup, no provisioning, no linking. Every v1
   finding that could not be fixed in place sat on the wrong side of that line (§1).
2. **Typed stores for durable state; one opaque, single-use `FlowStore` for ceremony state**, with
   `challenge` the stated exception (§4, FAQ).
3. **Stores are passed per call, every atomic invariant is a named store method, the suite round-trips
   every field, and a published interface never gains a method.** The application owns its transactions,
   and the contract stays checkable as it grows (§4.2).
4. **A passkey counts as two factors only with user verification.** NIST SP 800-63B-4 treats a
   user-verifying authenticator as a multi-factor cryptographic authenticator. Kratos counts a passkey as
   one factor (it reverted counting it as two, #3853); here the rule is explicit and tested (`amr`).
5. **Passkey sign-in is discoverable only.** No identifier-first flow and no `allowCredentials` before the
   subject is authenticated, which removes the enumeration question instead of mitigating it (§5).
6. **No ceremony HTTP handlers, and no composed flows before v2.x.** Building blocks and a runnable
   example. `httpmw` reads and writes credentials around the application's handlers and serves no
   ceremony.
7. **One module, with the boundary enforced by `depguard`.** See the FAQ.
8. **Go 1.26.12 is the floor (the newest patch release of the 1.26 line; a floor never names a release with known vulnerabilities); JSON is `encoding/json`; `go-webauthn/webauthn` is pinned exactly and its
   checks are kept here too.** It is effectively single-maintainer, so every bump reads its changelog and
   runs the full suite.
9. **v2 is built on a `v2` branch until `v2.0.0`**, so `main` never offers less than v1 did; branches and
   releases are in `docs/ci.md`.
10. **`hash` writes argon2id and imports bcrypt.** One policy value carries the parameters and bounds;
    while bcrypt is imported, or a second parameter set is listed, every attempt does the work of each,
    because a mixed population is otherwise readable by time (`hash`, FAQ).
11. **`v2.0.0` replaces v1 except the removals in section 3**, after a beta and release-candidate series.
12. **No OIDC provider in this module; go-auth is a relying party.** An identity provider issues tokens
    about users, which is identity on the other side of the line, and building one is the highest-risk
    option: an extra-large effort with its own certification, CVE stream and maintenance burden, where Ory
    Hydra (an OpenID Certified provider) and zitadel/oidc (a certified relying party with provider support)
    exist. If demand appears, it is a separate, opt-in module over zitadel/oidc, never the core.
13. **Prereleases may change the API; `v2.0.0` freezes it** under §4.2 rule 5. A break is declared with `!`
    in the pull request title.
14. **Attestation is `none`.** Any other attestation is refused, except the self attestation a client passes
    through unchanged under `none`, whose statement is discarded unverified. The AAGUID is for naming only;
    a policy and any AAL3 claim come later.
15. **Login CSRF is closed by construction.** `state` is the flow id, derived from a value held in a
    `__Host-` cookie, so a callback from any other browser is refused before the store is touched; a
    hand-off code redeems only in that browser. There is no opt-out: v1 offered the binding opt-in and left
    its unbound entry points exposed (F-16). A sign-in that starts from a cross-site GET is a per-provider
    opt-in, never for linking. A redirect URI shared between connections demands the response `iss`
    (RFC 9207) unless a connection is marked, by name, to go without it.
16. **A resource server and an admin client, not an authorization server.** `oauthrs` verifies tokens an
    external server issued, and `hydra` carries the application's sign-in and consent decisions to that
    server. Neither creates identity, and decision 12 stands. A token is bound to the resource by a
    required, named choice.
17. Withdrawn.
18. Withdrawn.
19. **Suites live in `authtest/<pkg>test` sub-packages**, one per contract, so an application that runs one
    compiles neither go-webauthn nor what the others need (§4.2).
20. **A session is bound to one fingerprint over all of its subject's credentials**, a keyed digest of a
    credential epoch that only rises and of the credential ids the application reports, compared at mint,
    at refresh and, with live sessions, on every request, beside the proofs of what the sign-in used; the
    password input is a version, never a digest. The application revokes the subject's other sessions on
    every credential change; the fingerprint refuses them when that revoke is late or lost, and does not
    end them (`amr`).
21. **Session revocation is subject-scoped.** `Revoke` takes the subject with the family ID and ends nothing
    of another subject's, answering it as an unknown one, so an exposed family ID can neither end someone
    else's session nor show that it exists (`session`).
22. **A strict origin guard beside the standard one.** `NewOriginGuard` keeps the standard library's
    leniency; `NewStrictOriginGuard` demands a trusted `Origin` on endpoints only the application's own
    pages call (`httpmw`).
23. **The server-side session record is the source of truth.** A JWT is optional and carries the family id.
24. **Refresh tokens rotate; a rotation completes at activation, and within the grace window (at most 10 seconds) plus the tolerated clock skew every
    replay of the old token returns the same sealed successor until that successor is itself rotated**;
    anything else is reuse and ends the family, for as long as the family lives. A cap on rotations bounds
    what one family stores, and a deployment may choose no window.
25. **The application's admission check is asked at every mint and every refresh.** A held second factor
    raises the required strength, and only a named waiver, recorded on the session family at the mint, lets a federated sign-in stand in.
26. **One key ring, a subkey per purpose, and digests and sealed values that carry their key id and a
    version**, so one column holds them, a store needs no knowledge of the ring, a rotation is visible in
    the data and no purpose can be confused for another.
27. **`challenge` is a typed store; library flow ids have a grammar an application's own flows cannot
    enter; and a take names the kind of flow it wants.** A client cannot burn an application's flow, or
    another ceremony's, by naming it.
28. **TOTP is written here on the standard library**, against the RFC 6238 vectors, and draws no QR code.
29. **Provider presets are data:** generic OpenID Connect, Google, and Microsoft work and school accounts,
    each tested against a mock provider; plain OAuth 2.0 is a protocol of `oidcrp`, and its GitHub preset is
    not part of 2.0. No vendor constructors, no vendor
    branches in the handshake.
30. **`sqlstore` is a package of this module, on `database/sql` with no driver, and owns a `goauth_` schema;
    the Redis stores are their own module on a `v0` line.** A consumer of the library compiles no driver and
    no Redis client.
31. **`oauthrs` takes a required audience choice**: `RequireAudience` or a named statement that the
    application binds tokens itself. Its other profile choices (endpoint credential, token use, client
    tokens, concurrency, refusal cache, leeway) are required for the same reason: a default would answer a
    security question nobody asked.
32. **No passwordless email first factor.** It makes the mailbox the whole account.
33. **Outbound requests to named servers are checked at connect time.** The address rule runs in the dialer,
    IPv6 is allow-listed to global unicast, the public client sends https only, and a private server is
    reached by pinning one address, never by switching the check off.
34. **Password sign-in has one guard and one hit order.** Sources are peeked, the pair and the identifier are
    hit before the compare, and past the ceiling every attempt is answered alike. The step-up mark is
    durable and kept by identifier, so it neither expires with a window nor says whether an account exists.
    The step-up is a mailed one-time token bound to the browser, not a short code. Whether comparison ever
    stops is a required named choice.
35. **A log level that drops an event does not fail the call; a sink that errors does.** A level change must
    not become a sign-in outage, and a broken sink must not go unnoticed.
36. **The first credential a request carries decides.** No fallback from a broken one to another.
37. **The client address needs a stated proxy policy**, and the walk is rightmost untrusted.
38. **No mint, refresh, re-authentication or restamp runs inside a transaction of the caller.**
39. **The `challenge` hand-off token is opaque**: the record is the source of truth.
40. **A TOTP secret disabled by failures is still held**: new proofs are refused, sessions continue.
41. **A cap is counted before the comparison, in a row of its own.**
42. **Recovery codes are 80 bits under a keyed digest, not a password hash.**
43. **A write that must survive a rollback is refused on a transaction-bound `sqlstore` store**, in the
    cases §6.19, rule 9, lists. The rule would otherwise rest on every caller remembering it.
44. **Every suite ships broken stores that must fail it, and a harness declares how each raced method is
    atomic.** A suite that cannot fail proves nothing.
45. **A session is kept without a new proof only across a credential it has just added**, and keeps exactly
    what it had proved (`session`).
46. **A step-up uses the application's own factors, and a recent sign-in is never a proof.** Most providers
    do not honour a request to re-authenticate, and a session's age says nothing about who holds it now. An
    account without a password sets one through a mailed single-use link (`challenge`).

---

## 11. FAQ

**Why typed stores, not opaque records?** An earlier draft proposed opaque, versioned records for every
credential kind, so that a store could not drop a field it did not know. Typed won because:

- **The application owns its data.** Typed columns can be queried, indexed, cascaded on account deletion,
  scrubbed column by column and reported on ("which members of this tenant lack a phishing-resistant
  method" is one query, not a decode of every member's records).
- **No lock-in.** Leaving the library leaves ordinary columns, not a library-specific encoding, and an
  existing schema adopts v2 without a data migration.
- **Atomic updates stay narrow.** A counter update is one conditional `UPDATE` on one column; a rename and
  a sign-in never conflict. Opaque records make every change a whole-record compare-and-swap.
- **Opaque records cannot express what WebAuthn needs** without growing a revision and declared unique
  lookup keys: refusing a credential ID another subject holds and finding a subject by user handle are
  cross-record lookups.

What it costs, and what pays for it: a store can drop a field again (§4.2 rule 4 catches it in CI, rule 3
refuses the security-critical ones at run time); adding a field no longer comes free (structs may grow,
interfaces may not); atomicity lives in the application's SQL (rule 2 names every such operation and
`authtest` races it); each application writes more store code per kind (`sqlstore` and `redisstore` absorb
it for those who want them). Ceremony state stays opaque because nothing about it needs querying, it lives
minutes, and only the library reads it.

**Why one module, not two?** Shipping a flow package as its own module would make the boundary a hard
dependency fact and let a defect in it avoid forcing a core release. It also doubles the release train,
needs `replace` directives throughout development and complicates release-please: real costs for a
solo-maintained library. A `depguard` rule gives the same guarantee at CI. The Redis stores are the
exception, because their client library must not enter every consumer's dependency graph.

**Why not an OIDC server?** Decision 12.

**Why argon2id with bcrypt import?** argon2id is memory-hard and takes the whole password; bcrypt is
neither, and stops at 72 bytes. `v2.0.0` must still verify every string v1 stored but one of bcrypt cost
above 15 (§9), so bcrypt is read and never written. Existing strings move at their next sign-in, the only
moment the password is in hand. The cost of the overlap is one extra KDF run per attempt for as long as a
bcrypt string remains, and one for each listed parameter set.

**Why one fingerprint over every credential and not a stamp per credential?** A stamp of the proving
credential ends a session when that credential goes, but not when a second factor is added, so a
password-only session outlives the enrolment meant to stop it, and one stamp cannot express a password
with a second factor. One fingerprint over everything answers "did anything that can sign this subject in
change?" with one comparison, and the proofs on the session answer "is what it used still usable?". The
price: adding a passkey or a recovery sheet ends the other sessions too.

**Why an epoch beside the credential ids?** A set of ids returns to an earlier value when what was added is
removed again; a number that only rises does not. The ids stay because an application can forget to raise
the number, and a changed id still moves the fingerprint.

**Why no composed flows?** Composition is where v1 failed (§7). Each primitive states the ordering it
needs, and the example shows it.

**Why do digests and sealed values carry their key id?** A rotation must tell which key made a value. Kept
beside the value, every table needs a second column and every adapter a chance to drop it; kept inside, one
binary column is enough, a lookup by digest still works by computing one digest per key, and the rows left
under an old key can be listed without any key.

**Why a refresh grace window?** Several tabs restoring at once, and a lost response, both present a rotated
token. Without a window each signs the user out. The window returns the same successor; its cost is that a
thief who replays inside it receives that successor and is not noticed at that moment, and once either
holder rotates it, the other's next use is reuse and ends the family. A deployment whose client serialises
its refreshes can choose no window.

**Why is the successor stored sealed and not derived from the old token?** A derived successor would make
every old token plus the key yield the live one for good. A sealed one is erased at the next rotation, or
by a sweep after the window.

**Why does `token` have a check that does not spend?** Mail scanners open links before their owners do. An
action that grants nothing and can be repeated may keep its link until expiry; anything that signs in or
changes a credential spends it.

**Why can the pinned client reach private addresses?** An authorization server's admin API and a company's
own identity provider live there. Naming one address in configuration is narrower than any switch that
turns the public-address rule off.

**Why can a failing log sink stop sign-ins?** An event that may be lost is one an attacker can arrange to
lose. A revocation still stands, a refusal still refuses, and a grant that cannot be recorded is not handed
out.

**Why is there no in-memory attempt counter?** A count per process multiplies the budget by the number of
instances and forgets it on restart.

**Why is the step-up mark not a column on the user?** After a window closes, only a real account would still
be stepped up.

**Why does a disabled authenticator not end sessions?** Failed guesses show that someone is guessing, not
that the secret is known, and ending sessions on them would let a password holder sign the owner out. No
new proof is made from the secret, the floor stays at two factors, and enrolling again changes its id,
which moves the fingerprint and ends its sessions. A clone-marked passkey is different: the credential
itself is suspect, and it is suspended.

**Why are recovery codes not password-hashed?** The stored value is a keyed digest bound to the subject.
An attacker who reads the database also needs the key, which is not there, and without it cannot test one
guess at an 80-bit code; a work-factor hash would cost one derivation per code on every attempt. ASVS 6.5.2
and NIST SP 800-63B-4 ask for a salted password hash for look-up secrets under 112 bits, so this is a
stated departure.

**Why are synced passkeys never clone-marked?** Their counter is copied between devices, so a lower value is
not evidence of a second authenticator, and marking locks the owner out. Device-bound keys keep the rule.

**Why does `oidcrp` fetch discovery and keys itself?** `go-oidc` refuses the templated issuer of a
multi-tenant provider, keeps a cached signing key with no age limit and refetches on every unknown key id.
Its token verification is still used.

**Why does `sqlstore` own its tables when the library owns no identity?** It stores credentials and sessions
keyed by the application's opaque subject. It has no user table, no foreign key to one and no lookup by
anything but the subject.

**Why is `redisstore` `v0`?** Its contract is the store interfaces, which the core module versions. Its own
API is new, and `v1` keeps the import path when it settles.

---

## 12. Lessons from the v1 audit

The v1 audit registered 35 findings: 23 in the original review of v1.1.1, six more from writing the missing
WebAuthn tests, and five from two independent adversarial reviews of the fix work itself, plus the
half-wired MFA gate found after release. Each row names the v2 rule that answers it. The full register,
with each finding's proof, fix and consumer notes, is [on the `v1`
branch](https://github.com/meysam81/go-auth/blob/v1/docs/security-hardening.md).

| Finding                | What went wrong in v1                                                                                     | In v2                                                                                                                                                                       |
| ---------------------- | --------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| F-01                   | OIDC identity assigned from an unverified email claim (the CVE-2023-28131 class)                          | `oidcrp` returns verified facts and never looks up, links or creates a user; an unproven address is never reported as the address                                           |
| F-02                   | a refresh token authenticated as an access token                                                          | a verifier accepts one token family only; refresh tokens are not JWTs                                                                                                       |
| F-03, F-04             | issuer and audience minted but never verified; RS256 and ES256 documented but unusable                    | `jwtx` requires issuer, audience, expiry and issue time, and pairs key and algorithm at construction                                                                        |
| F-05, F-06             | reset and verification tokens, TOTP secrets and backup codes stored in replayable form                    | `token` hands a store only a keyed digest; recovery codes are stored as keyed digests; TOTP secrets are always sealed                                                       |
| F-07                   | TOTP enrolment armed before the user proved possession                                                    | `totp` keeps a secret pending, and pending is not a factor, until a code confirms it                                                                                        |
| F-08, F-31             | a TOTP code replayed inside its window, including by adding a space                                       | `totp`'s guard stores the accepted time step and takes only a greater one; input is cleaned before it is compared and never used as the replay key                          |
| F-09, F-29             | account existence leaked by sign-in timing and by `BeginLogin`                                            | one sentinel and the same work on every path (`hash`'s dummy verify); passkey sign-in is discoverable only                                                                  |
| F-10                   | passwords over 72 bytes silently truncated                                                                | `hash` writes only argon2id; a password over 72 bytes never matches a bcrypt string                                                                                         |
| F-11, F-12, F-26       | a swallowed rollback failure, a reset token left live, a counter write failure printed and swallowed      | `errcheck` with `check-blank`; a failed write is never a pass; atomic named store methods                                                                                   |
| F-13, F-14             | credential changes revoked nothing; session identifiers never rotated                                     | the application raises the credential epoch and revokes on a credential change, and the fingerprint refuses a session whose revoke is late; each sign-in makes a new family |
| F-15                   | HTTP Basic middleware ran bcrypt on every request with no path to a second factor                         | removed (§3)                                                                                                                                                                |
| F-16, F-17, F-18, F-19 | OIDC state unbound to the browser; no PKCE; no nonce; `azp` unchecked on multi-audience tokens            | `oidcrp`: the browser binding, PKCE, nonce and `azp` are all mandatory                                                                                                      |
| F-20                   | discovery and token exchange on an unbounded default client                                               | `httpx` bounds every request (a timeout and a response cap), follows no redirect and connects only to public addresses or to one configured one                             |
| F-21                   | identity provider claims copied into the application's own JWT                                            | verified facts only; an upstream `amr` never enters the method set                                                                                                          |
| F-22, F-34             | hand-mirrored audit decorators missed new methods, then recorded every refresh and revocation anonymously | primitives emit their own events; no wrappers                                                                                                                               |
| F-23                   | untested code in the paths that mattered; the linter ran on defaults                                      | `.golangci.yml`; coverage floors whose fall is reported to the review and which refuse an unlisted package; fuzz targets; revert-the-fix tests                              |
| F-24                   | a 300-nanosecond challenge TTL: an untyped `300` passed as a `time.Duration`                              | every lifetime is a bounded `time.Duration`, required but for the WebAuthn ceremony timeout, which defaults to 5 minutes                                                    |
| F-25, F-28             | a cloned authenticator was undetectable; Level 3 backup flags were not persisted                          | typed credential fields, a conditional counter update and a clone mark                                                                                                      |
| F-27                   | WebAuthn ceremonies and OIDC flows shared one state namespace                                             | `Take` matches `Flow.Kind`; purpose and subject are checked on what it returns                                                                                              |
| F-30                   | `NewMicrosoftProvider` disabled ID token issuer verification                                              | no vendor constructors; presets are data and never disable verification                                                                                                     |
| F-32                   | a store that dropped a new control field was read as "no such control" and the flow proceeded             | a missing field fails closed (§4.2 rule 3); every suite round-trips every exported field                                                                                    |
| F-33                   | the TOTP payload tag sat outside everything that authenticated it                                         | subject, record id and state are in the associated data of the sealed secret                                                                                                |
| F-35                   | a half-wired `Authenticator` let the password alone pass MFA                                              | enrolment is read from the store into `amr.CredentialState`; an unanswered kind refuses, and a disabled secret is still held                                                |

Three of the fix-work defects share one shape: a control whose input can go missing must refuse, not
proceed. A mutation gate proves a fix is load-bearing, not that it is correct; the replay bypass (F-31)
survived revert-the-fix testing because the fix was present, keyed on the wrong value. A security change
therefore also gets an adversarial review that attacks the fix itself.
