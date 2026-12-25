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
outbound requests. Emits audit events.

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
   set, publish hostile endpoints, mint tokens for other tenants or clients, and assert any address.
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

What answers the second: every token is bound to the issuer, audience and
flow, and an address is proven only by the rule its provider profile names (`oidcrp`).

What answers the fifth: adding or removing a credential asks for a fresh proof (the application's rule,
with `challenge` to carry it); the application then revokes the subject's other sessions, the credential
fingerprint and epoch refusing them if that revoke is late or lost; a refresh token reused outside a
short grace window ends its family; a deployment with live sessions compares each request's session
against the credentials held now; the session cookie carries the `__Host-` prefix and is not readable by
script; state-changing requests pass an origin guard. What does not: no token here is bound to a key the
client holds, so a stolen token works from anywhere until it expires or is revoked; a deployment that
trusts access tokens without reading the session record accepts that one outlives a revocation or a
credential change until it expires, at most 15 minutes plus the verifier's clock leeway of at most 60
seconds; and a script running in the application's page can act as the user while it runs.

What answers the sixth: `oauthrs` has audience, client-token and sender-constraint rules, each a
required, named choice.

Out of scope: physical access to the running process, a compromised Go toolchain, and side channels
below a network-observable timing difference.

---

## 2. Packages

One module at the repository root, and one further module for the Redis stores. A package imports only
what its row lists, beside the standard library.

| Package                                                                 | Status                  | Owns                                                                                                                                                                  | Imports from this module                                                                  | Other modules                                                             |
| ----------------------------------------------------------------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `amr`                                                                   | built                   | methods, factor classes, policy, credential state                                                                                                                     | none                                                                                      | none                                                                      |
| `store`                                                                 | built                   | the single-use `FlowStore`, shared sentinels, flow ids                                                                                                                | none                                                                                      | none                                                                      |
| `audit`                                                                 | built                   | the closed event vocabulary, a required `Logger`, `Discard`, a `log/slog` adapter                                                                                     | `amr`                                                                                     | none                                                                      |
| `keyring`                                                               | built                   | key ids and states, per-purpose subkeys, self-describing digests and sealed values, two-phase rotation, the `Secret` type                                             | none                                                                                      | `golang.org/x/crypto`                                                     |
| `httpx`                                                                 | designed                | outbound clients                                                                                                                                                      | none                                                                                      | none                                                                      |
| `hash`                                                                  | designed                | password hashing: argon2id written, bcrypt imported, parameter bounds, a concurrency limiter, equal-cost verification                                                 | none                                                                                      | `golang.org/x/crypto` (`argon2`, `bcrypt`)                                |
| `token`                                                                 | designed                | one-time secrets: mint, keyed digest, check, single-winner consume, invalidation per subject                                                                          | `keyring`, `audit`, `store`                                                               | none                                                                      |
| `attempt`                                                               | designed                | attempt budgets: fixed-window counters, keyed budget keys, the password sign-in guard, its step-up marks, client network buckets                                      | `keyring`, `audit`                                                                        | none                                                                      |
| `jwtx`                                                                  | built                   | typed JWT issue and verify, one issuer and verifier per token family                                                                                                  | `keyring`, `amr`                                                                          | none                                                                      |
| `session`                                                               | designed                | server-side session families: keyed token digests, minting against a credential fingerprint, rotation with reuse detection, re-authentication, revocation, attributes | `keyring`, `audit`, `store`, `amr`                                                        | none                                                                      |
| `totp`                                                                  | designed                | RFC 6238 enrolment and verification, sealed secrets, durable replay guard, failure cap                                                                                | `keyring`, `audit`, `store`, `amr`                                                        | none                                                                      |
| `recovery`                                                              | designed                | single-use codes, keyed subject-bound digests, atomic spend                                                                                                           | `keyring`, `audit`, `store`, `amr`                                                        | none                                                                      |
| `challenge`                                                             | built                   | typed second-step and step-up store, opaque hand-off token, per-class budgets, the step-up rule                                                                       | `keyring`, `audit`, `store`, `amr`                                                        | none                                                                      |
| `webauthn`                                                              | built, changes designed | registration, second-factor and passkey ceremonies                                                                                                                    | `store`, `amr`, `audit`                                                                   | `github.com/go-webauthn/webauthn`                                         |
| `oidcrp`                                                                | designed                | relying party for OpenID Connect and plain OAuth 2.0; presets as data: handshake in, verified facts out                                                               | `keyring`, `audit`, `store`, `httpx`                                                      | `github.com/coreos/go-oidc/v3` (with `go-jose/v4`), `golang.org/x/oauth2` |
| `httpmw`                                                                | designed                | the session cookie, origin guards, client address, credential extraction, session and access-token middleware                                                         | `keyring`, `audit`, `amr`, `session`, `jwtx`                                              | none                                                                      |
| `oauthrs`                                                               | built                   | bearer extraction, introspection under required choices, protected-resource metadata, challenges                                                                      | `internal/outbound`                                                                       | none                                                                      |
| `hydra`                                                                 | built                   | Ory Hydra admin client: login and consent answers with audience, revocation, clients                                                                                  | `internal/outbound`                                                                       | none                                                                      |
| `sqlstore`                                                              | designed                | the typed stores and the flow store on SQLite and PostgreSQL                                                                                                          | `store`, `keyring`, `amr`, `session`, `token`, `attempt`, `challenge`, `totp`, `recovery` | none, no driver; PostgreSQL 15+ and SQLite 3.37+                          |
| `sqlstore/webauthnstore`                                                | designed                | the WebAuthn stores on the same schema                                                                                                                                | `sqlstore`, `store`, `webauthn`                                                           | none                                                                      |
| `authtest/...`                                                          | built, changes designed | one conformance suite per contract, memory stores, a virtual authenticator, a mock identity provider                                                                  | the package under test and its row, and the internal test helpers                         | the package's own                                                         |
| module `redisstore` (`github.com/meysam81/go-auth/redisstore`, on `v0`) | designed                | flow, session and attempt stores on Redis 7+                                                                                                                          | `store`, `keyring`, `amr`, `session`, `attempt`                                           | `github.com/redis/go-redis/v9`                                            |
| `examples/`                                                             | built, changes designed | a complete runnable application and a one-package passkey demo; not production code                                                                                   | anything                                                                                  |                                                                           |

"Built" is on the `v2` branch today; "changes designed" means that this document already describes more of
it than the branch holds. The imports are those of the designed package.

`internal/roundtrip` and `internal/mutant` serve the suites. `internal/sqltest` is a test module;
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
| `provider/*` vendor constructors                                         | Configuration, not logic. An OpenID Connect provider needs an issuer URL; Google, Microsoft work and school accounts and GitHub are presets, which are data. Apple, GitLab, Discord, Slack and LinkedIn presets may come in v2.x. The constructors were untested in v1, and one (F-30) disabled issuer verification to work. |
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
| TOTP QR code and configurable time step                                  | One profile; the application renders any QR code.                                                                                                                                                                                                                                                                            |
| Plaintext TOTP secrets, `ActivateOnGenerate`                             | Secrets are always sealed, and pending until proved.                                                                                                                                                                                                                                                                         |
| `DeleteCredential`, `GetUserCredentials`                                 | The application's own query on its own table.                                                                                                                                                                                                                                                                                |
| `session.Rotate` as a helper, session id length settings                 | Each sign-in is a new family; lengths are fixed.                                                                                                                                                                                                                                                                             |
| `ErrorHandler`, `ErrForbidden`, panicking constructors                   | The application owns its responses; constructors return errors.                                                                                                                                                                                                                                                              |
| Cookie `Domain`, `SameSite=None`, free cookie names, a zero-value writer | Each weakens the cookie the writer exists to harden.                                                                                                                                                                                                                                                                         |
| Custom bearer header name and scheme                                     | Extraction is the standard header or a cookie, in order.                                                                                                                                                                                                                                                                     |
| Audit events for user create, read, update, delete                       | The library owns no users.                                                                                                                                                                                                                                                                                                   |
| Non-blocking audit logging and its error handler                         | A logger error fails the call.                                                                                                                                                                                                                                                                                               |
| Revocation of a bare JWT                                                 | A JWT is revoked through the session it names.                                                                                                                                                                                                                                                                               |
| Per-request OpenID Connect redirect URL and scopes                       | One redirect per provider; scopes are provider data.                                                                                                                                                                                                                                                                         |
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
   writes. `sqlstore` refuses, on a store bound to a
   transaction, the writes that must survive a rollback.
2. **Every invariant that needs atomicity is one named store method, and the library calls it itself.**
   Its contract states the guarantee, the SQL shape and what a store without transactions does instead,
   which is one script per method, and a conformance suite races it:
   - `FlowStore`: `Put`, `Take`;
   - `webauthn`: `CredentialStore.Insert` and `RecordAssertion`, `MarkCloneSuspected`,
     `HandleStore.Ensure`;
   - `token`: `Insert`, `Replace`, `Consume`, `Invalidate`, `Import`, each behind a row lock on the
     subject held to the end of the transaction;
   - `attempt`: `Counter.Hit` (one upsert), `Sweeper.Sweep` (which re-checks the close in the delete);
   - `session`: `Create`, `Activate`, `Rekey`, `Revoke`, `RevokeSubject`, `Rotate`, `SetAttrs`, `Purge`;
   - `challenge`: `Create` (one upsert per subject, class and session), `Spend`, `Advance`, `Consume`,
     `Charge`, `Refund`;
   - `totp`: `CountAttempt`, `AdvanceStep`, `Enable`, `Reseal`; `recovery`: `Replace`, `Spend`.

   In SQL, the first statement of a multi-statement method writes and takes its lock, and an expected
   conflict is `ON CONFLICT DO NOTHING` judged by the row count, never a driver error. On PostgreSQL
   every method that adds a row under a subject, removes a subject's rows as a set, or moves a row into a
   slot another holds, takes the subject row first: an uncommitted row is invisible to a concurrent
   removal. `recovery`'s `Spend` takes it too, because it commits with `challenge`'s `Advance`. Locks are
   taken in one order, the subject row first. A unit ends confirmed or its connection is discarded.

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
- `keyring.ErrOpen` is not an authentication sentinel.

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
- `ErrCloneSuspected`: the signature was valid and the counter went backwards, or the credential is
  already marked and stays refused, and proves no session (see `amr`, suspension), until the application
  clears the mark. It is a `*CloneSuspectedError` carrying the subject, so the application can tell the
  owner even after a discoverable sign-in.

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
which verifies it under the key it names and refuses an empty one on either side; two values are never
compared with `==`, since a key promotion would end every session and two empty values would be equal.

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

**Audit events:** none; the ceremonies emit. **Dependencies:** the standard library only.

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

Persisted formats and atomic store methods: none. Depends on the standard library and `amr`.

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
   secret. Two ids with one secret would rotate nothing. The distinct-values rule is a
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
   meet a key it does not have.
2. Rolling back from phase 2 to phase 1 is safe. Rolling back to a ring without the new key
   refuses everything made under it.
3. **Dropping an old key ends everything still made under it.** A digest cannot be re-made,
   so wait out the longest lifetime that uses it. A sealed value can: `Open`, `Seal`, then
   compare-and-swap on the old bytes, for every row whose `KeyID` is not `ActiveID()`.
   Recovery sheets have no lifetime, so their owners regenerate them first.
4. **A compromised key is removed at once**, with no `VerifyOnly` phase: whoever holds it
   and can write the database can forge digests. Its sealed values are treated as read.
5. Losing every key ends every session, voids tokens, budgets, recovery sheets and sealed
   authenticator secrets. Passwords and passkeys do not depend on it. Back the secret up
   with the database, and keep the two apart.
6. **One ring per deployment.** Nothing in a subkey names the deployment, so two
   environments that share a secret accept each other's digests.

A ring is immutable: a change of keys is a restart.

No store, no audit events (the ring holds no subject). Dependencies: the standard library
and `golang.org/x/crypto/chacha20poly1305`; no package of this module.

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

Designed; not yet built. Its contract is published with the package.

### 6.6 `token`: one-time secrets

Designed; not yet built. Its contract is published with the package.

### 6.7 `attempt`: budgets for failed attempts

Designed; not yet built. Its contract is published with the package.

### 6.8 `httpx`: outbound clients

Designed; not yet built. Its contract is published with the package.

### 6.9 `jwtx`: typed JSON Web Tokens

`jwtx` mints and verifies JSON Web Tokens, one typed issuer and verifier per
token family, with the algorithm bound to the key, every claim required and a
required maximum lifetime (RFC 8725). It never reads an unverified token, never
fetches a key, never encrypts and never decides whether a session is live.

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
field into the payload and Go 1.26 does not, is refused), and key sets that are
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

`Leeway` covers clock difference between hosts: set it at least that large; it
extends every token's life by the same amount. A session token's claims do not
stand for the session: ask `VerifyFamily`.

#### Persisted format, dependencies, events

Compact JWS. Header `alg`, `kid`, `typ`; `gav` = 1 is the format version;
`aud` a string; times in whole seconds; ECDSA signatures are 64-byte `R || S`. A signature can
have variants, so token bytes are not an identifier: use `jti`. A retired key
stays verify-only for the longest lifetime (a rollback to a set without the new
`kid` refuses the new tokens); a `gav` change is accepted beside
the old one for one lifetime. No stores, no audit events (its callers emit).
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
interoperability test with another JOSE library comes with the SQL test module.

### 6.10 `session`: the server-side session record

Designed; not yet built. Its contract is published with the package.

### 6.11 `httpmw`: credentials around the application's handlers

Designed; not yet built. Its contract is published with the package.

### 6.12 `oidcrp`: relying party

Designed; not yet built. Its contract is published with the package.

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

// Record is one open challenge.
type Record struct {
	ID            string
	Token         keyring.Digest // digest of the current hand-off token
	Subject       string
	Class         Class
	Action        string // step-up only: the one action it authorises
	Session       string // step-up only: the session family it belongs to
	Stage         string // the application's step name, empty until a step sets one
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

// Expect states what an endpoint serves; the zero value refuses everything.
type Expect struct{ /* unexported */ }
func ExpectSignIn() Expect                      // SignIn, FederatedSignIn; in Peek and OpenRecovery also Recovery
func ExpectStepUp(action, session string) Expect // only StepUp for this action and session
func (e Expect) At(stage string) Expect          // without it only a challenge with no stage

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
`RecoveryInput` proof on an attempt not from `OpenRecovery` (it would spend the sign-in budget on recovery
codes); `Action` or `Session` present on a sign-in class or absent on `StepUp`; `SignIn` with a
`Federated` method or `FederatedSignIn` without one (it would drain the other path's budget); a `Proven`
with no method, no proof id, or a method the policy does not classify with the proof's kind (`mfa` only
beside `hwk` or `swk`); `Facts` over 2 KiB, `Action` over 128 bytes, `Stage` over 64; a step that changes
nothing; an incomplete credential state.

#### Errors

`Peek`, `Open` and `OpenRecovery` answer a malformed, unknown or expired token, a class, action, session or
stage the `Expect` does not accept, and an exhausted challenge, all with `ErrInvalidChallenge`. A full
counter is `*LockedError`. A lost compare-and-set is `ErrInvalidChallenge`; a method already recorded
(other than `mfa`) is `ErrProofRequired`, since a second code from one sheet is not a second proof. A store
failure matches no sentinel; a logger failure matches `audit.ErrNotRecorded`, beside the refusal's own
sentinel when the call would have refused.

#### Atomic store methods

| Method    | Guarantee                                                                                                                                                                        |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Create`  | one open challenge per (subject, class, session); the new one replaces the old in one upsert                                                                                     |
| `Find`    | returns the unexpired record whose current digest matches, else not-found; writes nothing                                                                                        |
| `Spend`   | the challenge attempt and every charge, or nothing; never over a limit however many callers race                                                                                 |
| `Advance` | applies only on the current digest, live, within `HardExpiresAt`; removes the other record of the new slot, writes and refunds as one unit, or changes nothing and answers false |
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
13. **Mint after `Complete`:** the other order lets one proof mint twice.
14. **A step-up authorises the request that completes it.** The completion goes to
    `session.Reauthenticate` when the token is renewed, and always after a credential change that keeps the
    acting session.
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
written, `Advance` unconditioned or leaving two records, among others) must fail it. The library holds no
database driver, so the SQL of the contract runs on a model of row locks at `READ COMMITTED` that is held
to what PostgreSQL 17.12 answered for the same pairs of statements. Fuzz: `FuzzHandoffToken`,
`FuzzExchange_NeverOverBudget` (beside a plain model), `FuzzStoredRecord_FailsClosed` and
`FuzzRule_NeverGrantsUnbacked`.

Built today: the package and `challengetest`; the runs on SQLite and PostgreSQL arrive with `sqlstore`, the
handler orders with the complete example.

### 6.14 `totp`: RFC 6238 with a durable replay guard

Designed; not yet built. Its contract is published with the package.

### 6.15 `recovery`: single-use codes

Designed; not yet built. Its contract is published with the package.

### 6.16 `webauthn`: ceremonies

A thin, opinionated layer over `github.com/go-webauthn/webauthn`. go-webauthn
does the parsing and the cryptography; this package decides what is allowed,
binds every ceremony to its purpose, and owns the checks go-webauthn leaves to
its caller. The types and store interfaces are in the package's doc comments.

**Configuration.** `New` refuses a configuration where an origin's host is
neither the RP ID nor a subdomain of it, and an origin with a trailing slash, a
path or an uppercase host (never normalised). Origins are compared exactly and
are `https`, except `http://localhost` for development; the RP ID is never
derived from a request header and is fixed for the life of every credential.
Cross-origin iframes are refused (`topOrigin` present). Algorithms default to
EdDSA, ES256, RS256 (`-8, -7, -257`); the timeout defaults to five minutes, at
most fifteen. Attestation conveyance is `none`.

**Subjects and user handles.** The library never sees a user record: a ceremony
takes a `Subject` (the application's opaque key, a name a credential manager
shows, a display name). The user handle (`user.id`) is 64 bytes from
`crypto/rand`, created once per subject through `HandleStore.Ensure` and never
changed, and never the subject ID. Reusing it means a second registration on the
same authenticator replaces that authenticator's discoverable credential instead
of piling up a duplicate.

**Credential versions.** `Version` is the credential's schema version, set by the
library. Version 1 (`ImportedVersion`) marks a credential imported from v1,
whose backup flags were never recorded: its first assertion records the flags
instead of comparing them and moves it to the current version. The adoption has
one race: two concurrent assertions of a synced Version 1 credential (counter
0), both read before either writes, carrying valid signatures with different BE.
Both match the conditional update (`sign_count = 0` still holds), so the last
write's flags stand; an assertion that reads the credential after the first
write sees the current version and is refused on BE. Two valid signatures with
different flags need the credential's private key, so this is not an outside
attack; closing it would add a version condition to `RecordAssertion` and change
the store contract.

**Ceremonies.**

| Functions                                  | When                                                         | Options sent                                                                                                                                                                                                                                        | UV                                                                                |
| ------------------------------------------ | ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `BeginRegistration` / `FinishRegistration` | an authenticated subject adds a credential                   | `excludeCredentials` = the subject's credentials; passkey: `residentKey: required`; security key: `residentKey: discouraged`, `hints: ["security-key"]`, `authenticatorAttachment: "cross-platform"`; optional `mediation: "conditional"` (passkey) | required for a passkey (preferred when conditional), preferred for a security key |
| `BeginPasskey` / `FinishPasskey`           | sign-in with no identifier                                   | no `allowCredentials`; usable with `mediation: "conditional"` (autofill) or modal                                                                                                                                                                   | required                                                                          |
| `BeginSecondFactor` / `FinishSecondFactor` | a subject the caller has already authenticated, or a step-up | `allowCredentials` = the subject's credentials                                                                                                                                                                                                      | preferred; the caller may require it                                              |

Every `Begin` writes one flow holding the ceremony kind, the caller's purpose
(`"login"`, `"stepup"`, …), the subject when known, the RP ID and the
go-webauthn session data, and returns options the browser's
`PublicKeyCredential.parseCreationOptionsFromJSON` /
`parseRequestOptionsFromJSON` accepts. Every `Finish` takes the flow (single
use), checks kind, purpose and subject against the caller's `Expect`, accepts
the browser's `toJSON()` output, refuses a response over 64 KiB unparsed, and
returns verified facts only: subject, credential ID, user verification, backup
flags, AAGUID, the `amr` methods and the time.

**Checks the package owns.** go-webauthn verifies the signature, the challenge,
`type`, the origin against the configured list, the RP ID hash and the flags it
is asked to require. This package adds, in order, each a test named for the
attack:

1. The flow exists, is unexpired and unconsumed (atomic `Take`), of the expected
   kind and purpose, and, when the ceremony names a subject, for that subject.
2. `topOrigin` absent.
3. User presence set, except for a conditional create (WebAuthn Level 3 §7.1
   verifies UP only when mediation is not conditional). User verification set
   when the ceremony requires it; a passkey sign-in without it is refused, never
   downgraded.
4. Registration: algorithm in the allow-list; credential ID absent for every
   subject (`Insert` → `ErrDuplicate`, which the application must not resolve
   by re-binding); BE=0 with BS=1 refused.
5. Discoverable assertion: the user handle is present (a response without one is
   malformed, `ErrInvalidCredentials`) and resolves to a subject; the credential
   ID is among that subject's credentials for this RP ID. Either miss is
   `ErrUnknownCredential`. The lookup runs only after the client data's type,
   challenge, origin, crossOrigin and topOrigin, the RP ID hash, UP and UV pass:
   a response failing one is `ErrInvalidCredentials` and reads neither store.
6. Second-factor assertion: the credential was listed in `allowCredentials` and
   is among the flow subject's credentials for this RP ID when `Finish` runs. A
   miss is `ErrInvalidCredentials`, never `ErrUnknownCredential`: the caller
   already knows the subject.
7. BE equals the stored value (it never changes; a change is refused and
   logged); BE=0 with BS=1 refused; a new BS is stored.
8. Counter: stored and received both 0 is normal (synced passkeys never count).
   Received greater than stored advances. Otherwise, with a non-zero stored
   counter, the credential is marked clone-suspected and the ceremony fails with
   `ErrCloneSuspected`. A credential already marked is refused with
   `ErrCloneSuspected` once its signature verifies, whatever its counter, with no
   new mark or recorded use, until the application clears the mark after the
   owner confirms, or deletes the credential. The
   error is a `*CloneSuspectedError` naming the subject and the credential,
   with `New` set when this ceremony set the mark. A canonical DER ECDSA
   signature is required.
9. `RecordAssertion` must apply; `applied=false` fails the ceremony. A failed
   write is never a pass.

**Not included.** An attestation policy (`direct`/`enterprise`, an AAGUID
allow-list, FIDO MDS3 the operator downloads under its own terms); an AAGUID
naming table (the community list carries no license, so the application supplies
names); a Related Origin Requests helper; PRF and largeBlob support.

**Key material is refused.** Whatever go-webauthn's unsolicited-output policy,
no `Finish` accepts a response whose `clientExtensionResults` carries PRF
results (a `prf` object whose `results` member is anything but `null`, `{}`
included) or `hmacGetSecret` output (a member of that name that is anything but
`null`): that is key material the authenticator derived for the client, which a
server must never receive. The names `clientExtensionResults`, `prf`, `results`
and `hmacGetSecret` are compared after JSON unescaping under Unicode simple
case folding (`strings.EqualFold`), the folding `encoding/json` applies to
member names, so `ſ` (U+017F) matches `s`; every member of a duplicated name is
examined, so no spelling a decoder might accept passes; a response the check
cannot read is refused, never passed.
`prf.enabled` alone, and a `prf` whose `results` is `null`, are left to the
configured policy. The check runs right after the flow is taken and checked
(check 1), before go-webauthn parses the response, so a refused response has
consumed the flow; the answer is `ErrInvalidCredentials`. A client that uses
PRF removes its output before it posts the response.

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
	CacheTTL        time.Duration     // 0 = no cache; at most 60 s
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

func NewResource(cfg ResourceConfig) (*Resource, error)
func (r *Resource) Metadata() []byte
func (r *Resource) MetadataURL() string
func (r *Resource) MetadataPath() string
func (r *Resource) WriteChallenge(w http.ResponseWriter, code ErrorCode, scopes ...string) error
func (r *Resource) WriteAuthRequired(w http.ResponseWriter, scopes ...string) error

var ErrInvalidToken = errors.New("oauthrs: invalid token")
```

Every zero choice is refused at construction, because a default would answer a security question nobody
asked; so are empty credentials and ones holding CR or LF. `ErrorCode` is `invalid_token` or
`insufficient_scope`; its zero value is refused by `WriteChallenge`. Calls on nil or zero values return
a plain error and write nothing. Credentials are plain strings, since the package compiles only the
standard library; Basic authentication form-encodes them first (RFC 6749 section 2.3.1). The new
required values break every caller at run time while an API diff shows only added fields, so the change
is declared as breaking.

#### Invariants and order

1. `https` is always accepted. `http` is accepted for a loopback host, and for any host only with
   `NoIntrospectionAuth()`, which declares a network the application controls: a client credential is
   never sent in clear. That second case departs from RFC 7662 section 4, and whoever can answer in the
   server's place can then make any token active.
2. A token that is not a b64token of at most 4096 bytes is refused without a request.
3. Positive cache, then refusal cache, keyed by the token's SHA-256.
4. One request per distinct token at a time.
5. A request needs one of `MaxConcurrent` slots; with none free `Verify` fails at once and never queues,
   so a flood cannot grow goroutines. A slot is held until its request ends. A panic in the transport is
   an infrastructure error.
6. One `POST`, at most 64 KiB read, no redirect. Transport failure, a status other than 200 or an
   unreadable answer matches no sentinel.
7. Refused in order: not `active`; a non-null `cnf` or `token_type` `DPoP` (a bound token accepted as a
   bearer token loses its binding); a wrong `token_use`; another `iss`; no `sub` or `client_id`; `sub`
   equal to `client_id` under `RefuseSubjectIsClientID`; the required audience absent; no `exp` or a
   past one; `nbf` after now plus `Leeway`.
8. A verified token is cached until the earlier of `CacheTTL` and `exp`, unless its `ext`, scopes and
   audience exceed 8 KiB. A refusal is cached for `RefusalCacheTTL`, except not-yet-valid. A failure is
   never cached. The two caches are bounded separately, so bad tokens cannot evict good ones.

Duties of the application: require an audience whenever the server grants one (RFC 8707, RFC 9068), or
compare its own binding claim on every call; know that the client-token rule sees only `sub` equal to
`client_id`, so a machine client named another way passes as a user; under `TokenUseNotReported`, keep
refresh tokens apart by audience or shape; treat `CacheTTL` as the bound by which revocation lags; give
a few seconds to a minute of leeway; use a client that ignores environment proxies for a private
endpoint; answer any other error as a server error and rate-limit unauthenticated requests.

#### Store methods, persisted formats, audit events

None. Caches live in the process. The package holds no application subject and sits on the request path,
so the application logs.

#### Dependencies

The standard library and `internal/outbound`.

#### Out, and residuals

Local JWT access tokens (introspection is the revocation check); DPoP and mutual-TLS proof checking
(bound tokens are refused); an evict method (it reaches one process); tolerant decoding of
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
`ClientPage`, `GrantedConsent`, `ErrInvalidChallenge` and the methods are as shipped. One field is added:

```go
type AcceptConsent struct {
	GrantScope    []string       `json:"grant_scope"`
	GrantAudience []string       `json:"grant_access_token_audience,omitempty"` // nil grants none
	Remember      bool           `json:"remember"`
	Session       ConsentSession `json:"session"`
}
```

`New` refuses a nil client and one without a `Timeout`; a nil or zero `Client` returns a plain error.

#### Behaviour

1. A 404 means an unknown challenge or client only when Hydra's own error body for that call says so;
   any other 404 is an infrastructure failure, so a wrong base URL never reads as an expired challenge
   or a successful deletion.
2. A revocation or deletion is done only on 204: a proxy answering 200 to everything would report
   removals that never happened.
3. 401 `request_unauthorized`, 409 and 410 are `ErrInvalidChallenge`.
4. `redirect_to` must be an absolute `http` or `https` URL with a host, because the browser is sent there.
5. A repeated page token is refused, and consent listing stops at 50 pages; a caller looping over clients
   bounds its own loop.
6. `DeleteClient`, the only method that puts a caller's id into a request path, refuses an empty id, a dot
   segment and an id that ends in a slash before it sends anything: such an id does not survive as a path
   segment, so the request would not name that client. The error matches no sentinel.

Duties of the application: require the consent subject to equal the signed-in one, and finish every
other check, before accepting; run the account check again on `Skip`; choose `GrantAudience` itself and
never copy the requested one; choose what `Reject` reveals; revoke consent sessions when a credential
change should end delegated access. A grant or a sign-in begins when the browser follows
the accept's redirect, and a revocation covers those that have begun: when it must also cover what was
accepted just before it, revoke again once `ttl.login_consent_request` has passed since the accept (measured
on v26.2.0).

#### Store methods, persisted formats, audit events

None.

#### Dependencies

The standard library and `internal/outbound`.

#### Out, and residuals

No authorization server and no handlers for login or consent pages; the admin API has no
authentication of its own.

#### Proof

Tests cover foreign 404 bodies on each call, other success statuses on removals, the granted audience,
script redirects and pagination cycles. Fuzz targets cover the client JSON and the `Link` header. The
real-Hydra job captures the error bodies, the 204 answers, the audience in introspection and that each answer
to a challenge has a redirect of its own, of which the one the browser follows counts (measured on v26.2.0).

### 6.19 `sqlstore`: the stores on SQLite and PostgreSQL

Designed; not yet built. Its contract is published with the package.

### 6.20 `redisstore`: flow, session and attempt stores on Redis

Designed; not yet built. Its contract is published with the package.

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
// The shape of every store suite; the store type and capabilities differ.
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

None persisted and no events. Each suite imports the package it tests and two internal helpers
(`internal/roundtrip`, the field filler; `internal/mutant`, the runner), with `store` and `amr` where its
types need them; `webauthntest` adds a CBOR module. No suite imports another.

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

**A virtual authenticator.** `webauthntest.NewAuthenticator` (ES256 and Ed25519,
attestation `none`, settable flags and counters, and hooks that forge a wrong
origin, RP ID hash, challenge or type) gives every check in §6.16 a test that
produces the attack, not a mock that pretends to. A real browser drives the
example in CI, because only a browser shows that what `toJSON()` sends is what
the library accepts, and the suites run against a reference SQLite store
(`examples/sqlitestore`).

Built today: `challengetest`, `flowtest` and `webauthntest`; every other suite arrives with its package, and the broken
stores for `Confirmation` and `UVInitialized` with the change that adds the fields they need.

### 6.22 Examples

`examples/passkeys` is a runnable demonstration of the passkey ceremonies in a real browser, and
`examples/sqlitestore` a reference SQLite implementation of the stores. Neither is production code.
`examples/complete`, the runnable application of §2, is designed and not yet built.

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
which the module proxy never forgets. `redisstore/go.mod` requires a released library version and carries a
`replace` for development. Before the first beta, by hand: a release-please dry run.

**Attackers, not mocks.** `authtest/webauthntest` has a virtual authenticator that forges a wrong origin,
RP ID hash, challenge or type and sets any flag or counter. `authtest/oidcrptest` is a mock identity
provider that forges each attack `oidcrp` defends against, for all four profiles, so every check has a
test that produces the attack, and an application can run it against its own callback. Published vectors
are used where a standard has them (RFC 4226, RFC 6238, the argon2 and bcrypt vectors, the W3C WebAuthn
vectors); known-answer vectors pin the `keyring` formats.

**Fuzz targets** cover, beyond the `store` grammar: `keyring`'s two parsers, `token`'s presented-string
check, `httpx.ParseHTTPSURL`, the trusted-origin parser, the forwarded-header walk,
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
  holds its own secrets in plaintext can move them in with `token.Manager.Import` and spend them until they
  expire.
- **An account that had a second factor under v1 is answered as having one until it holds a v2 one.** A
  credential reader that finds no v2 secret answers "none held", the floor falls to `AnyFactor`, and the
  password alone signs in, after which an attacker who holds it can enrol a factor of their own. So an
  enabled v1 secret that was not converted, or unused v1 recovery codes kept as the only second factor, are
  answered in the TOTP kind as `amr.Held(id).Suspend(id)` with a stable, non-empty id, unless the
  application verifies the old format with its own code, in which case they are held and not suspended. An
  enrolment never confirmed is not held. A suspended entry locks the account: nothing but an operator order, which does not rest on the password,
  gets it back (verify the person; consume the value, raise the epoch, revoke every session, invalidate
  the password and the tokens in one transaction; mail the owner; then enrol behind the mailbox proof), so
  count such accounts before switching. The reader derives the entry from the v1 value while it is enabled
  and not consumed, v1 stops changing second factors before a conversion runs, and every consumption (an
  enrolment, a conversion with its `Import`, a removal that would leave only suspended factors, the
  operator) is one transaction that raises the epoch and is never undone by a rerun. The complete example
  carries `TestMigration_UnconvertedSecondFactorIsNotPasswordOnly` and its siblings.
- v1 sessions are not accepted as they are: everyone signs in again, unless the application backfills each
  live session id as a token digest (`session.Manager.Digest`), with the methods and proofs that back it, so
  that cookies survive; a session whose proofs the application cannot name is not moved, nor one whose
  methods do not meet the present floor, since `Verify` never applies it
  (`TestBackfill_BelowFloorNotMoved`). Access and refresh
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
    opt-in, never for linking.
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
    replay of the old token returns the same sealed successor**; anything else is reuse and ends the
    family, for as long as the family lives. A cap on rotations bounds what one family stores, and a
    deployment may choose no window.
25. **The application's admission check is asked at every mint and every refresh.** A held second factor
    raises the required strength, and only a named waiver, recorded on the session family at the mint, lets a federated sign-in stand in.
26. **One key ring, a subkey per purpose, and digests and sealed values that carry their key id and a
    version**, so one column holds them, a store needs no knowledge of the ring, a rotation is visible in
    the data and no purpose can be confused for another.
27. **`challenge` is a typed store; library flow ids have a grammar an application's own flows cannot
    enter; and a take names the kind of flow it wants.** A client cannot burn an application's flow, or
    another ceremony's, by naming it.
28. **TOTP is written here on the standard library**, against the RFC 6238 vectors, and draws no QR code.
29. **Provider presets are data:** generic OpenID Connect, Google, Microsoft work and school accounts, and
    GitHub over plain OAuth 2.0, each tested against a mock provider. No vendor constructors, no vendor
    branches in the handshake.
30. **`sqlstore` is a package of this module, on `database/sql` with no driver, and owns a `goauth_` schema;
    the Redis stores are their own module on a `v0` line.** A consumer of the library compiles no driver and
    no Redis client.
31. **`oauthrs` takes a required audience choice**: `RequireAudience` or a named statement that the
    application binds tokens itself. Its other profile choices (endpoint credential, token use, client
    tokens, concurrency, refusal cache, leeway) are required for the same reason: a default would answer a
    security question nobody asked.
32. **No passwordless email first factor.** It makes the mailbox the whole account.
33. Reserved.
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
43. **A write that must survive a rollback is refused on a transaction-bound `sqlstore` store.** The rule
    would otherwise rest on every caller remembering it.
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
neither, and stops at 72 bytes. `v2.0.0` must still verify every string v1 stored, so bcrypt is read and
never written. Existing strings move at their next sign-in, the only moment the password is in hand. The
cost of the overlap is one extra KDF run per attempt for as long as a bcrypt string remains, and one for
each listed parameter set.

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
| F-20                   | discovery and token exchange on an unbounded default client                                               | `httpx` bounds every request (a timeout and a response cap) and follows no redirect                                                                                         |
| F-21                   | identity provider claims copied into the application's own JWT                                            | verified facts only; an upstream `amr` never enters the method set                                                                                                          |
| F-22, F-34             | hand-mirrored audit decorators missed new methods, then recorded every refresh and revocation anonymously | primitives emit their own events; no wrappers                                                                                                                               |
| F-23                   | untested code in the paths that mattered; the linter ran on defaults                                      | `.golangci.yml`; coverage floors that only rise and refuse an unlisted package; fuzz targets; revert-the-fix tests                                                          |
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
