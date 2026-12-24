# go-auth design

v1 was an audit and a repair; v2 is the shape the repairs kept pointing at. This
is the canonical design: what exists and what is decided, each with its reason.
Each package's doc comment is its API contract; this document is why it has that
shape. Open questions are tracked outside this document.

Module `github.com/meysam81/go-auth/v2`, Go 1.26.12 or newer. G2 and G3 each get
a design pass, folded in here, before their code. The alpha.4 slice (§2) had a
pass of its own, which decides the contracts of the packages it ships; the v1
parity tables for their areas (§9) stay with the G2 and G3 passes.

---

## 1. The line

> **The library verifies credentials and emits verified facts. It never creates,
> mutates, or owns identity.**

This is a testable structural property, and v1 produced the evidence for it. Of
the 35 findings of the v1 audit (§12), the primitives produced more in raw count
(21 against 12), but every one of them was fixable inside its own mechanism: add
PKCE, pin the token type, hash the token before it reaches the store. The
findings that could **not** be fixed inside v1 were all four of the ones where a
component owned an identity decision or wired two others together:

| Finding                              | Why it could not be fixed in v1                                                       |
| ------------------------------------ | ------------------------------------------------------------------------------------- |
| F-15 `BasicAuthMiddleware`           | bcrypt per request and no path to a second factor; only removal fixes it              |
| F-29 `BeginLogin` enumeration oracle | closing it changes what existing callers are told                                     |
| F-30 `NewMicrosoftProvider`          | a vendor convenience constructor that must disable issuer verification to work at all |
| F-35 half-wired MFA gate             | fixed only by removing the dependency on wiring, not by validating it                 |

F-35 shipped in a release and needed no attacker sophistication.
`IsTOTPEnabled` answered `(false, nil)` when the `Authenticator` held no
`totp.Manager`; the MFA gate read that as "no factor enrolled", and the password
alone returned the user while the store said the factor was armed. The rule it
establishes governs this whole design:

> **A security question whose wrong answer is a bypass must not be answered from
> optional wiring.**

### 1.1 What the library does

Verifies a password against a digest. Mints and verifies opaque tokens. Mints and
verifies JWTs. Runs the OIDC relying-party handshake and returns verified claims.
Runs WebAuthn ceremonies: registration, a second factor for a subject the caller
already authenticated, and discoverable passkey sign-in. Enrols and validates
TOTP. Verifies a client-held key's signature over a one-time challenge. Mints,
verifies and revokes sessions. Classifies a set of authentication methods:
multi-factor, phishing-resistant, fresh. Counts failed attempts. Normalises
identifiers. Emits audit events.

### 1.2 What the application does

Owns the user record and its identifier. Decides whether an assertion refers to
an existing human. Decides tenancy. Decides whether to provision on first sight
and how accounts link. Decides which method sets may hold a session. Sends
email. Enforces RBAC. Persists everything, in its own schema, inside its own
transactions.

### 1.3 Threat model

Assumed adversaries, in the order they matter:

1. **An unauthenticated internet attacker** with the sign-in, registration,
   password-reset and OIDC callback endpoints, able to replay, truncate,
   reorder and forge anything not cryptographically bound.
2. **A malicious or compromised identity provider**, or a tenant administrator
   who legitimately controls their own IdP in a bring-your-own-connection
   deployment. This adversary can assert any claim set.
3. **An attacker with read access to the credential store**: a SQL injection
   elsewhere in the application, a leaked backup, a snapshot on shared storage.
   Anything persisted in a directly replayable form is a full compromise.
4. **An authenticated user escalating**: replaying their own tokens outside the
   intended window or scope, rolling back a counter, reusing a one-time code.

Out of scope: physical access to the running process, a compromised Go
toolchain, and side channels below a network-observable timing difference.

---

## 2. Packages

One module at the repository root. The phase is the delivery order.

| Package     | Owns                                                                                                           | Phase         |
| ----------- | -------------------------------------------------------------------------------------------------------------- | ------------- |
| `amr`       | authentication methods (RFC 8176), factor classes, policy                                                      | G1            |
| `webauthn`  | registration, second-factor and passkey ceremonies                                                             | G1            |
| `store`     | the single-use `FlowStore` and the shared error sentinels                                                      | G1            |
| `authtest`  | conformance suites, in-memory stores, a virtual authenticator                                                  | G1            |
| `challenge` | typed hand-off token, durable challenge state, step-up                                                         | G2            |
| `attempt`   | failed-attempt budgets: a fixed-window counter and keyed budget keys                                           | alpha.4 slice |
| `totp`      | RFC 6238 enrolment and validation, durable replay guard                                                        | G2            |
| `recovery`  | recovery codes: generation, keyed digests with a key fingerprint, legacy verifiers                             | G2            |
| `token`     | opaque secret mint, digest and verify (reset, verification, invitations)                                       | G3            |
| `session`   | the single-cookie profile: keyed token digests, minting, credential stamps, revocation; refresh families later | alpha.4 slice |
| `oidcrp`    | OIDC relying party: handshake in, verified claims out                                                          | G3            |
| `httpx`     | outbound transport that refuses non-public addresses                                                           | G3            |
| `jwtx`      | JWT mint and verify                                                                                            | G3            |
| `hash`      | password hashing: pluggable, parameter-bounded; bcrypt first                                                   | G3            |
| `audit`     | event vocabulary, a required `Logger`, `Discard`, a `log/slog` adapter                                         | alpha.4 slice |
| `httpmw`    | the session cookie writer, origin guards, the client address; credential extraction in G3                      | alpha.4 slice |
| `oauthrs`   | bearer extraction, token introspection, protected-resource metadata, challenges                                | G1            |
| `hydra`     | Ory Hydra admin client: login and consent answers, session revocation, clients                                 | G1            |
| `keyring`   | key ids, per-purpose subkeys, MAC and seal, two-phase rotation                                                 | alpha.4 slice |
| `keyproof`  | proof of possession of a client-held Ed25519 key over a one-time challenge                                     | alpha.4 slice |
| `normalize` | PRECIS identifier normalisation                                                                                | later         |
| `batteries` | optional wired-up flows (§7)                                                                                   | later         |
| `examples/` | runnable demonstrations and a reference SQLite store; not production code                                      | G1            |

| Phase         | Ships as         | Exit                                                                                                                          |
| ------------- | ---------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| G1            | `v2.0.0-alpha.N` | every §6.2 check has a virtual-authenticator test that fails when the check is removed; the suites pass against a SQL store   |
| alpha.4 slice | `v2.0.0-alpha.4` | each new suite fails a deliberately broken store and passes the reference SQL store; no incompatible API change since alpha.3 |
| G2            | `v2.0.0-beta.N`  | its design pass, with the v1 parity table for its area (§9)                                                                   |
| G3            | `v2.0.0`         | its design pass; the parity tables cover every non-test file of v1                                                            |
| later         | `v2.x`           | `hash` argon2id and other importers, `normalize`, an attestation policy, a reference SQL store as a package, `batteries`      |

The alpha.4 slice ships ahead of the remaining G2 and G3 work: the `webauthn`
key-material guard and `Stamp` (§6.2), `keyring` (§6.12), `audit` (§6.8),
`attempt` (§6.6), the cookie writer, origin guards and client address of
`httpmw` (§6.9), the single-cookie profile of `session` (§6.13) and `keyproof`
(§6.14) with its `amr` method `pop` (§6.1). It adds API and changes none,
except that every `Finish` now refuses PRF or hmac-secret output that alpha.3
accepted (§6.2; decision 17).
The breaking batch waits for later, declared with `!` when it ships:
`store.FlowStore` taking `now`, the `authtest` split (one sub-package per suite,
§4.2) and a required logger in `webauthn` (§6.8).

The boundary is enforced by `.golangci.yml`, not by discipline. `depguard` runs
in strict mode with an allow-list of the standard library and the modules the
tree imports today (`go-webauthn/webauthn`); `amr` and `store` are standard
library only, and `oauthrs`, `hydra` and `internal/outbound` import the
standard library and `internal/outbound` alone. `golang.org/x/crypto` joins
the list with `keyring`, its first importer, for XChaCha20-Poly1305, which the
standard library lacks; `audit`, `attempt`, `httpmw`, `session` and `keyproof`
import the standard library and this module only, so none of them compiles
go-webauthn. A later phase adds `pquerna/otp`, `golang-jwt/jwt/v5`,
`coreos/go-oidc/v3` or `golang.org/x/oauth2` in the change that first imports
it; any other module needs a decision here first. When
`batteries/` exists, a rule forbids every core package from importing it, and
lets `batteries/` import nothing the core does not already depend on.
`.dependency-footprint` lists what each package compiles in, so a dependency
upgrade that pulls in a new package shows up in review.

---

## 3. What v2 removes

| Removed                                 | Reason                                                                                                                                                                                                                                                                                                                            |
| --------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `provider/*` vendor constructors        | Configuration, not logic. OIDC discovery reaches every OIDC-capable provider from an issuer URL. They were untested in v1, and one (F-30) had to disable issuer verification to work. Replaced by `oidcrp` from an issuer URL plus documented recipes.                                                                            |
| `audit/wrapper.go`                      | 19 hand-mirrored decorators; F-22 and F-34 are the same defect twice. Replaced by events emitted from the primitives.                                                                                                                                                                                                             |
| `storage/memory.go` from the public API | Shipped an in-memory identity store as public API. Became `authtest`, a conformance harness.                                                                                                                                                                                                                                      |
| `middleware/basic.go`                   | F-15.                                                                                                                                                                                                                                                                                                                             |
| `storage.UserStore`                     | The coupling that made F-01 and F-35 expressible.                                                                                                                                                                                                                                                                                 |
| `basic.Authenticator`'s user CRUD       | The library hashes and verifies; it does not own the row.                                                                                                                                                                                                                                                                         |
| `oidc.findOrCreateUser`                 | F-01. Replaced by returning claims.                                                                                                                                                                                                                                                                                               |
| `auth/webauthn` as written              | The user handle was the application's user ID (the spec wants random bytes with no meaning); login was user-ID-first only, the F-29 oracle; no `excludeCredentials`; the counter was written blind, so concurrent assertions both passed the rollback check; backup flags lived in an untyped map. Replaced by `webauthn` (§6.2). |

The `Enrollment`/`LookupEnrollment` shape v1.1.3 added for F-35 survives as the
general pattern: enrolment state is read from the store, never inferred from
which objects the caller happened to construct.

---

## 4. The storage contract

The library keeps two kinds of state, under two contracts.

- **Durable credentials the application keeps and administers**: WebAuthn
  credentials and user handles in G1; key-proof public keys in the alpha.4
  slice; TOTP secrets and recovery codes in G2. These are **typed**. Each
  package declares the narrow interface it calls; the application maps it onto
  its own tables and columns. The slice's session families and attempt budgets
  are durable state under the same typed contract.
- **Short-lived ceremony state only the library reads**: the WebAuthn challenge
  and its session data, the OIDC handshake, a challenge in flight. This is
  **opaque**, held in one single-use `store.FlowStore`.

### 4.1 `FlowStore`

A `Flow` carries the ceremony kind that wrote it (the reader checks it), a
library-owned payload and an expiry. `Put` never overwrites a flow id. `Take`
fetches and consumes atomically and is never a get followed by a delete: on a
READ COMMITTED database two concurrent callers would both see the flow unused.
The SQL shape is
`UPDATE flows SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?`,
judged by the affected-row count. Missing, expired and consumed flows all return
`store.ErrNotFound`: the difference is an oracle.

Flow ids are 256-bit `crypto/rand` values. A flow is never extended or
rewritten: a ceremony that needs a second round mints a new flow.

The flow store must be as confidential and integrity-protected as the credential
store. A WebAuthn payload carries the challenge, the RP ID, the allowed
algorithms, the user-verification requirement and the conditional-create
exemption from user presence; whoever can rewrite it can relax them. The library
cross-checks what it can derive from its own configuration (the RP ID, the
algorithms, that no ceremony is bound to a single origin, that its two
user-verification records agree) and refuses a mismatch as a store fault; the
rest it must trust.

### 4.2 Rules for typed stores

1. **Stores are passed per call, never held.** Every function that touches state
   takes its store as an argument, so the application passes one bound to its own
   transaction: a new credential, the sessions it revokes, the audit row and the
   outbound notice commit together or not at all, but for the writes below that
   must persist when the call fails. The library never opens, commits or
   assumes a transaction. Two writes must persist even when a `Finish` fails,
   so neither may ride a transaction the application rolls back on failure:
   the flow `Take` (pass a `FlowStore` outside it, or a rolled-back failure
   leaves the flow reusable) and `MarkCloneSuspected` (commit it, or give it a
   store of its own, before rolling back, or the clone is forgotten). The same
   holds for the revoke a `session` `Verify` writes when it finds a session's
   stamp gone (§6.13), and for a revocation or purge whose audit event fails
   to log (§6.8).
2. **Every invariant that needs atomicity is one named store method, and the
   library calls it itself.** Its contract states the SQL shape and the
   concurrency guarantee, and a conformance suite races it. G1's:
   `FlowStore.Take`, `CredentialStore.Insert` (credential ID unique across every
   subject), `CredentialStore.RecordAssertion` (conditional on the stored
   counter), `HandleStore.Ensure` (create-if-absent). The alpha.4 slice's:
   `attempt`'s `Counter.Hit` (one upsert), `session`'s `Create` (an insert
   behind an upsert of the subject's row that re-checks its tombstone),
   `Activate` (a compare-and-set on the pending state), `Revoke`,
   `RevokeSubject` and the optional `PurgeSubject`, and `keyproof`'s
   `KeyStore.Insert` (lookup ID unique across every subject) and
   `KeyStore.Replace` (a compare-and-set on the old key; the new key may keep
   its lookup ID).
3. **A field the library needs is never answered by its zero value.** A loaded
   credential with an empty ID, public key or RP ID, a zero `CreatedAt`, or a
   `Version` that is zero or above the current one is a store fault (fail
   closed). A `Begin` returns it as an infrastructure failure that matches no
   sentinel; a `Finish` refuses the ceremony with `ErrInvalidCredentials`.
   Booleans cannot be checked this way, which is what rule 4 is for. The slice's
   stores follow the same rule: an attempt count below one hit or a window that
   closes at or before `now` (§6.6), a session record that breaks its contract
   (§6.13) and a stored key that is not 32 bytes or is of small order (§6.14)
   are store faults, each answered as its section states.
4. **The conformance suite round-trips every exported field.** `authtest` fills
   each exported field of every stored struct with a distinct non-zero value by
   reflection and requires deep equality on the way back, so a field added in a
   later release fails the application's CI until its store persists it (F-32).
5. **A published interface never gains a method.** A new capability is a new
   interface, detected with a type assertion and documented as optional. A
   struct may gain fields; rule 4 catches stores that drop them.
6. **Not-found is a store concern.** Stores return `store.ErrNotFound` where a
   method's contract allows it; the authentication functions never surface it
   (§5).
7. **Times are instants kept to the microsecond**, the finest PostgreSQL and
   MySQL keep. A store may truncate or round below it and return any location;
   the suites write instants with a sub-microsecond remainder. A flow is usable
   until its `ExpiresAt`, not at it (`expires_at > now`); the suites cannot test
   that instant without a clock the `FlowStore` interface lacks, so the rule
   stands on the contract text.
8. **New store methods take `now`, as an argument or as the times inside the
   record they write; a store never reads a clock.** This holds for every store
   the alpha.4 slice adds, so its suite can test every boundary instant
   exactly. `store.FlowStore` gains a `now` argument in the breaking batch
   (§2).
9. **Suites for new stores live in `authtest/<pkg>test` sub-packages**
   (`attempttest`, `sessiontest`, `keyprooftest`). Each imports the package it
   tests, a shared internal helper and, where its types need them, `store` and
   `amr`, and never `authtest` or `webauthn`, so an application that runs one
   suite does not compile go-webauthn. The existing suites move the same way in
   the breaking batch.
10. **The harness declares a store's optional capabilities; the suite never
    discovers them silently.** A store that has a capability the harness did
    not declare, or lacks one it did, fails the suite. Discovery alone would let
    a store that lost a capability (a method renamed in a refactor) pass while
    the library quietly treated it as absent.

---

## 5. Errors and enumeration

One sentinel, `ErrInvalidCredentials`, answers an unknown identifier, a subject
with no credential of that kind, and a wrong proof alike, and all three cost the
same work. A verification failure matches exactly one sentinel; an
infrastructure failure (a store outage, a store answering against its contract)
matches none, and the application answers it as a server error, never as a
failed sign-in. `store.ErrNotFound` from a method whose contract allows it
(`Take`, `Subject`, `RecordAssertion`, `MarkCloneSuspected`) is translated; from
one whose contract does not (a `List`) it passes through
wrapped, as an infrastructure failure.

**v2 exports no distinguishable not-found on any path that takes an
identifier.** If it did, someone would `errors.Is` on it and rebuild the oracle
in their handler.

The packages of the alpha.4 slice follow the same rules with sentinels of their
own: `keyproof` answers every verification failure with its
`ErrInvalidCredentials`, an unknown key and a wrong signature alike and at the
same cost (§6.14); `session` answers every refused `Verify` with
`ErrInvalidSession` and every refused `Mint` with `ErrRefused` (§6.13). As with
a WebAuthn credential ID (§6.2, check 4), `store.ErrDuplicate` from a
`keyproof` registration or replacement means the new lookup ID is held by
another key and nothing else (a replacement may keep its own), and a
replacement then keeps the old key; the application must not resolve it by
re-binding. Only a lookup ID derived from at least 128 bits of secret
randomness keeps that answer from telling a stranger anything (§6.14).

**F-29 is closed by construction.** v2 has no identifier-first passkey sign-in:
`BeginPasskey` takes no identifier and answers everyone identically, and
`BeginSecondFactor` runs only for a subject the caller has already
authenticated. Nothing a stranger can submit reveals whether an account exists or
which credentials it holds, short of one residual a discoverable sign-in cannot
avoid: the lookup precedes the signature check, which needs the stored key, so a
stranger who already holds a user handle and a credential ID can confirm that
the pair is held (`ErrInvalidCredentials` rather than `ErrUnknownCredential`).
Random 64-byte handles make that useless without prior knowledge. A subject
imported from v1 keeps its v1 user ID as its handle (§9), which may be
guessable, so for those subjects the guarantee is weaker.

Two narrow, documented exceptions, both after a valid signature or on a path that
takes no identifier:

- `ErrUnknownCredential` (discoverable sign-in only): the presented credential
  maps to no subject. Its holder learns only that this RP has forgotten it,
  which is what WebAuthn Level 3's `PublicKeyCredential.signalUnknownCredential`
  acts on.
- `ErrCloneSuspected`: the signature was valid and the counter went backwards,
  or the credential is already marked and stays refused, and proves no session
  (§6.13), until the application clears the mark. It is a `*CloneSuspectedError`
  carrying the subject, so the application can tell the owner even after a
  discoverable sign-in.

An error's text names which check failed; it is for logs only, never for a
client. Timing is equalised by doing the real work, never by sleeping.

---

## 6. Packages in detail

### 6.1 `amr`: authentication methods and policy (G1)

A session records which methods proved it, as a set of RFC 8176 values plus any
the application defines. The library classifies the set; the application decides
which classifications may hold a session. The verdict is derived from the
methods every time it is needed, never stored: Kratos's GHSA-wc43-73w7-x2f5 was a
stored "available level" going stale.

The library issues or interprets `pwd`, `otp`, `hwk` (a WebAuthn assertion from
a credential that is not backup-eligible), `swk` (backup-eligible), `pop` (a key
proof, §6.14) and `mfa` (the assertion itself verified the user). A `Policy`
maps each method to a `Factor` (class `Knowledge`, `Possession` or `Federated`,
and whether it is phishing-resistant); `Standard()` classifies `pwd`, `otp`,
`hwk` and `swk`, and the application extends a copy with its own (`pop`, a
recovery code, an emailed code, a federated login).
`Satisfies(methods, requirement)` answers `AnyFactor`, `MultiFactor` or
`PhishingResistant`.

- A method absent from the policy counts for nothing, and so does an undefined
  requirement: unknown is never a pass.
- A first factor is a `Knowledge` or `Federated` method; multi-factor needs a
  first factor plus a `Possession` method, never two first factors: a password
  plus a federated login proves nothing about a device the user holds. Whether a
  federated login alone vouches for more is the application's call, outside
  `Satisfies`.
- `mfa` counts only beside `hwk` or `swk` from the same assertion: `{swk, mfa}`
  is multi-factor (a user-verifying authenticator is a multi-factor
  cryptographic authenticator in NIST SP 800-63B-4); `{mfa}` alone is nothing.
- `hwk` versus `swk` comes from the backup-eligibility flag the authenticator
  asserts. Neither says the key is hardware the verifier checked, so `amr` claims
  no AAL3; an attestation policy (later) can.
- **`pop` is new in alpha.4 and outside `Standard()`.** `keyproof` issues RFC
  8176 `pop`, proof of possession of a key, which says nothing of hardware or
  software (§6.14). A key the client derives from a secret the user types is
  knowledge, not possession, and not phishing-resistant: a phishing page can
  collect the secret and derive the same key. Classed as `Possession`, `pop`
  would make a password plus such a key two factors. So a key-proof sign-in
  counts toward no factor until the application classifies `pop`, knowing where
  its keys come from (fail closed). `swk` keeps its meaning, a WebAuthn
  assertion from a backup-eligible credential, and `Standard()` classifies it as
  before.
- Freshness is a separate question from strength: `Fresh(authTime, within, now)`
  answers "recent enough for a settings change". Kratos once conflated the two
  and it was a reported vulnerability.
- `Satisfies` is table-tested over every subset of the methods in the policy.

The method set holds only methods this application verified itself: a flat set
cannot say which assertion `mfa` came from, so an upstream identity provider's
`amr` claim never enters it; a federated sign-in is one application-defined
`Federated` method. The application persists the set as a JSON array on its
session row or in its token, beside the time of authentication.

### 6.2 `webauthn`: ceremonies (G1)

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
   owner confirms, or deletes the credential. While marked it proves no
   session either: the session stamp reader leaves it out, so a session it
   minted ends at its next request while the mark stands. To clear the mark,
   the application first revokes every session family of the subject, the
   requester's included, and clears the mark only once that revoke succeeded;
   a failed revoke leaves the mark standing and the clear fails. So no session
   the marked credential minted, or that rode a request across the mark,
   survives the clear, and the clearing device signs in again (§6.13). The
   error is a `*CloneSuspectedError` naming the subject and the credential,
   with `New` set when this ceremony set the mark. A canonical DER ECDSA
   signature is required.
9. `RecordAssertion` must apply; `applied=false` fails the ceremony. A failed
   write is never a pass.

**Not in G1.** An attestation policy (`direct`/`enterprise`, an AAGUID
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

**Session stamp.** `Stamp(c Credential) string` is a credential's session
stamp (§6.13): the kind `webauthn` over its credential ID and public key, each
behind its 4-byte big-endian length, as `keyproof.Stamp` frames a key, so an
application never frames the bytes itself. `webauthn` does not import
`session`.

### 6.3 `hash`: password hashing (G3)

Modelled on Kratos's `hash/` package, which gets the shape right.

```go
type Hasher interface {
    Hash(ctx context.Context, password []byte) (string, error)
    Understands(encoded string) bool
}

// Verify walks a registry of comparators. Generation uses one algorithm;
// verification handles every format ever imported.
func Verify(ctx context.Context, password []byte, encoded string) (Result, error)

type Result struct {
    OK          bool
    NeedsRehash bool   // algorithm differs from policy, or parameters are below it
    NewEncoded  string // set iff OK && NeedsRehash, computed while the plaintext is in hand
}
```

- **bcrypt in G3; argon2id, the eventual default, later.** G3 ships `Verify`,
  the bounds, the limiter and a bcrypt `Hasher`, so `v2.0.0` verifies what v1
  hashed up to bcrypt cost 15 (§9). Every encoding carries its algorithm and
  parameters (bcrypt's `$2b$<cost>$`, PHC for the rest), so the column is `TEXT`.
- **`NeedsRehash` compares parameters, not only the algorithm.** Kratos's
  `Understands` is true for any argon2id hash regardless of cost, so it rehashes
  on an algorithm change but not on a cost increase; `Params(encoded)` closes
  that.
- **Rehash is reported, never performed.** `NewEncoded` is computed eagerly
  because the plaintext exists only during `Verify`; the application writes it
  if it wants to. Failure to write must never deny a user who proved their
  password.
- **A rehash keeps the salt when it can.** A password's session stamp is a
  digest of the salt that `Salt(encoded)` reads (§6.13), so a rehash that keeps
  the salt ends no session. `golang.org/x/crypto/bcrypt` takes no salt from its
  caller and G3 ships bcrypt only, so in G3 a bcrypt cost raise draws a fresh
  salt, and that user's password sessions end once. Once argon2id ships, every
  rehash targets argon2id and keeps the old salt when its length equals what
  argon2id's own `Hash` draws (16 bytes, a bcrypt salt's length); any other
  length, such as a short imported salt, gets a fresh one, and that user's
  password sessions end once. The path that reuses a salt is unexported and
  reachable only from `Verify`'s rehash, so a newly set password never takes an
  old salt: `Hash` draws a fresh random salt every time, and a reset gets a new
  stamp. `Salt` never returns an empty salt: an encoding it cannot read, or one
  whose salt is empty, is an error.
- **Parameter bounds are mandatory.** Cost parameters live inside the stored
  string, so a hostile or corrupted row is an out-of-memory primitive
  (`m=16777216` is 16 GiB per verification). Kratos's bounds apply, each
  algorithm's with its importer: argon2 memory ≤ 1 GiB, iterations ≤ 10,
  parallelism ≤ 16; bcrypt cost ≤ 15; scrypt N ≤ 2^17, r ≤ 8, p ≤ 10; pbkdf2
  iterations ≤ 10^7. `ValidateImported(encoded)` refuses a bad hash before a
  bulk import persists it; `Verify` applies the same bounds.
- **A concurrency limiter**, which Kratos lacks: a buffered channel of size N
  (default `GOMAXPROCS`) acquired with a `select` on `ctx.Done()`, and
  `ctx.Err()` checked immediately before the KDF call, so a client that hung up
  while queued costs no KDF run.
- **argon2id's `p` is a fixed constant**, not `runtime.NumCPU()`, so hashes do
  not differ across a fleet.
- **The bcrypt hasher refuses input over 72 bytes** with a named error rather
  than truncating (F-10). The policy is per hasher: argon2id has no such limit.

### 6.4 `token`: opaque secrets (G3)

One primitive behind password reset, email verification and invitations: mint a
256-bit `crypto/rand` value, return the plaintext exactly once, hand the store
only a digest (F-05).

- **HMAC, not a bare hash**, keyed by a rotation list `[][32]byte`: sign with
  `[0]`, verify against each in turn, so a store leak alone does not permit
  precomputation. A password hash is the wrong tool: these are high-entropy
  server-generated values, and a per-attempt KDF is a DoS lever.
- **A greppable prefix** on the plaintext (`ga_rst_`, `ga_vrf_`), so secret
  scanners and log redaction can match it.

### 6.5 `oidcrp`: relying party (G3)

`HandleCallback` returns **verified claims**. It does not look up a user, does
not create one, and does not know what a user is, which makes F-01
inexpressible.

```go
type Verified struct {
    Issuer        string
    Subject       string         // never empty; required by OIDC Core §2
    Email         string
    EmailVerified bool
    Claims        map[string]any // allow-listed
    AMR           []string       // upstream, only if the provider is configured as trusted
    ACR           string
}
```

- **Mandatory, not opt-in:** the state bound to the browser that started the
  flow (a cookie the callback checks, so an attacker's own valid state cannot
  complete in a victim's browser: login CSRF); PKCE S256; a nonce compared in
  constant time; `azp` equal to the client ID whenever it is present, at any
  audience count, and required on a multi-audience token (a `null`, non-string
  or empty `azp` counts as missing, so it cannot disarm the rule); `sub`
  required; `email_verified: false` refused; an outbound client from `httpx`.
- **`ProviderResolver`** replaces v1's boot-time static map:
  `Resolve(ctx, id) (Provider, error)`, answered from a config file or a
  per-tenant row, which makes bring-your-own-connection expressible.
- **Sealed flow state.** The state parameter carries the flow ID, provider ID
  and PKCE verifier inside an XChaCha20-Poly1305 sealed blob with a key rotation
  list; store-backed single use (`FlowStore.Take`) is the default.
- **Provider-asserted MFA fails closed.** `TrustedAAL2ACR` and `TrustedAAL2AMR`
  per provider, empty by default, so an upstream `acr` is never a second factor
  unless explicitly enumerated.
- **An outbound parameter allow-list.**
- **The library never links accounts.** Where v1 had `LinkPolicy`, v2 returns a
  `LinkProposal` the application acts on, and by default an assertion matching
  an existing address proves nothing.

### 6.6 `attempt`: failed-attempt budgets (alpha.4 slice)

```go
type Counter interface {
    Hit(ctx context.Context, key string, window time.Duration, now time.Time) (Count, error)
    Reset(ctx context.Context, key string) error
}

func (c Count) Exceeds(limit int) bool // above limit: gates a Hit
func (c Count) Reached(limit int) bool // at or above limit: gates a Peek
```

A `Count` is the number of hits in the open window and the instant the window
closes.

- **A fixed window that opens at its first hit.** A hit when no window is open
  at `now` (none exists, or its close is at or before `now`) opens one: a count
  of 1, closing at `now + window`. A hit inside an open window adds one and
  ignores its own `window`, so it never moves the close. That is one
  conditional upsert on one row, and the end of a lockout is known when it
  starts. The cost is the edge: a burst spanning the close of one window and
  the start of the next can reach twice the limit. For the count a hit returns,
  `Count.Exceeds(limit)` is true only above the limit, so a limit of five lets
  five attempts through in a window.
- **Limits and faults.** The library takes the limit and the window at
  construction, passes that window to every `Hit`, and refuses a window of zero
  or less and a limit below one. A `Hit` answered with fewer than one hit, or
  any answer naming an open window that closes at or before `now`, is a store
  fault: an infrastructure failure, never a pass.
- **When to hit.** A flow that spends its budget on every attempt hits before
  it validates, in its own transaction, so a rollback cannot undo the hit, and
  refuses when the hit's count `Exceeds` the limit. A flow that counts only
  failures reads the budget first with `Peek`, which spends nothing, refuses
  when the count has `Reached` the limit, and hits after a failure: a `Peek`'s
  count leaves out the attempt about to run, so `Exceeds` there would let one
  attempt more through. In both flows a caller that waits for each answer gets
  exactly the limit; attempts in flight together when the budget runs out each
  pass their `Peek`, so only concurrency bounds the overrun. Never gate a
  guessable secret (a password, a code) on `Peek`. `Peek` is an optional
  capability, a separate `Peeker` interface (§4.2 rule 5); a window closed at
  `now` reads as none.
- **Reset** forgets a key. Reset only a key that names the account that just
  succeeded, never one shared with others (an address's networks): an attacker
  who signs in to an account of their own would otherwise refill the budget
  they spend against someone else's.
- **Keys hold no identifier.** `Key` builds a budget key from a MAC under the
  application's key ring (§6.12) over a purpose and the parts it is keyed on
  (an identifier, one of an address's networks from `httpmw`: an IPv6 address
  has two, each its own budget), each part framed by its length so that
  `("a", "bc")` and `("ab", "c")` differ. The store holds only that digest, so
  a leaked table names no account and no address. Rotating the
  ring's active key changes every key and so resets every budget once, and
  doubles each budget while the promotion rolls out. Keys compare as bytes and
  are at most 256 bytes.
- **Fail closed.** A counter error is an infrastructure failure, never
  "unthrottled": the caller answers it as a server error and lets nothing
  through. No in-memory counter ships for production: a count per process
  multiplies the budget by the number of instances and forgets it at every
  restart. The suite's memory counter is for tests and examples.

The policy (how many, how long, keyed on what) stays with the application; the
library supplies the mechanism and the uniform-response discipline.

### 6.7 `normalize`: identifier normalisation (later)

PRECIS profiles for email and phone, ported from Kratos's `x/normalize.go`,
closing the homoglyph and zero-width-joiner duplicate-account attack. Strict at
registration, graceful at lookup, and the graceful path re-runs the whole
pipeline after stripping forbidden runes.

### 6.8 `audit` (alpha.4 slice)

The event vocabulary, a `Logger` interface, the explicit `Discard` and a
`log/slog` adapter. Events are emitted **from the primitives**; there are no
wrappers (F-22, F-34).

- **The logger is required.** Every constructor that emits takes a `Logger` and
  refuses a nil one, whether a nil interface or a typed nil pointer; an
  application that wants no events passes `audit.Discard`, by name. A `Logger`
  returns an error, and an error fails the call that emitted the event, as an
  infrastructure failure, so an event is never silently lost. A revocation (a
  `session` `Revoke`, revoking a subject's families, a purge) is written before
  its event and stands when `Log` fails: the call still returns the error, and
  the application must not roll the revocation back for it, as for a flow's
  `Take` (§4.2 rule 1). A nil-tolerant logger would let optional wiring decide
  whether security events exist (§1), and a silent default is the blinded
  observability of F-22 and F-34. In the alpha.4 slice that covers `session`,
  `keyproof` and the `httpmw` origin guards. `webauthn` gains its required
  logger in the breaking batch (§2): a new required argument is an
  incompatible change. The logger is a constructor argument, never a method on
  a published interface (§4.2 rule 5).
- **Who supplies what.** A primitive emits what only it knows (method, subject
  ID, credential ID, outcome) with the caller's `ctx`. Request facts (IP
  address, user agent, request ID) are put on `ctx` by the application's own
  middleware and added by its `Logger`, so no primitive sees an `http.Request`.
- **Personal data.** Events are typed structs that only this package defines,
  never a free-form map, and carry no credential material (token, digest, key or
  signature). The subject is the pseudonymous subject ID; the vocabulary has no
  email, username or address field. The adapter wraps a `*slog.Logger` the
  application builds, so `slog.HandlerOptions.ReplaceAttr` redacts whatever the
  application adds. For each event it asks that logger's handler whether it is
  `Enabled` at the event's level, then calls its `Handle` and returns the
  handler's error, which the `*slog.Logger` methods drop. A handler that is not
  enabled is an error and `Handle` is not called, so the call fails closed and
  `Handle` still runs only when `Enabled` holds, as slog's contract wants. Its
  constructor refuses a logger whose handler is not enabled at info level, the
  level of every event but a refusal. The cost: raising the handler's level at
  run time fails every call whose event the new level disables, which at
  warning is every event but a refusal.
- **Vocabulary.** Each event has a stable snake_case kind; a refusal logs at
  warning level, everything else at info.
  - `session`: `SessionMinted` (subject, family, the family it replaced,
    methods), `SessionRefused` (the family when the token matched one, a
    reason), `SessionRevoked` (subject, family), `SubjectSessionsRevoked`
    (subject, the family kept, how many) and `SubjectSessionsPurged`
    (subject).
  - `keyproof`: `KeyProofRegistered` and `KeyProofSignedIn` (subject,
    purpose), `KeyProofReplaced` (subject) and `KeyProofRefused` (the purpose
    when the flow was readable, a reason).
  - `httpmw`: `RequestRefused` (a reason).
  - Reasons, a closed set: `malformed`, `unknown`, `not_active`, `expired`,
    `idle`, `credential_changed`, `mint_raced`, `flow`, `signature`, `input`,
    `subject`, `origin`, `fetch_site`.
- **Emission in the other packages.** `webauthn` emits once the breaking batch
  gives it its required logger; a package of G2 or G3 takes the logger from its
  first release. All of it ships in a prerelease before `v2.0.0` freezes the
  API.

### 6.9 `httpmw`: cookie, origin guards, client address (alpha.4 slice)

Helpers around the application's own handlers; it serves no ceremony (decision
6). The alpha.4 slice builds the three below. Credential extraction comes with
`jwtx` in G3, and Content-Type and CORS rules stay in the application.

- **The session cookie.** `NewCookie` writes one cookie whose name must start
  with `__Host-`, with `Path=/`, no `Domain`, and `Secure` and `HttpOnly`
  forced. The prefix makes the browser enforce the rest, so neither a sibling
  subdomain nor a plain-HTTP response can plant or overwrite the cookie.
  `SameSite` is a required choice of `Strict` or `Lax`; the zero value and
  `None` are refused, because the right value depends on whether the
  application must recognise its session on a navigation from another site, and
  `None` sends the cookie on every cross-site request. A clear repeats every
  attribute, so sign-out removes the cookie it set. The value is 1 to 512
  base64url characters. Reading answers nothing for an absent, empty, oversized
  or non-base64url value and for a request carrying two cookies of that name
  (which one is genuine is unknowable), so a bad value never reaches a store.
- **The localhost profile.** `NewLocalhostCookie` is the explicit development
  constructor: a name of its own that must not start with `__` (browsers
  reserve the prefixes for `Secure` cookies), `HttpOnly`, `Path=/`, no `Domain`
  and no `Secure`. Its writer refuses to write unless the request's host is
  `localhost`, `127.0.0.1` or `[::1]`. That check has a limit: behind a reverse
  proxy on the same host the request's host is loopback, so the development
  profile must never serve production traffic.
- **Origin guards.** Both check only unsafe methods (anything but `GET`, `HEAD`
  and `OPTIONS`), so no state change may sit on a safe method. Both answer a
  refusal through the application's own refusal handler and emit
  `RequestRefused`, without the header values. The trusted origins are
  validated at construction: a non-empty list of exact origins, `https` or
  `http://localhost`, lowercase, with no path; `*` and `null` are refused.
  - `OriginGuard` is lenient: the standard library's
    `http.CrossOriginProtection` with the trusted origins added.
    `Sec-Fetch-Site: same-origin` or `none` passes; any other value passes only
    with a trusted `Origin`; without `Sec-Fetch-Site`, a request with no
    `Origin` passes (a client that is not a browser) and an `Origin` must be
    trusted or name the request's own host. That host match ignores the
    scheme, so on a browser that sends no `Sec-Fetch-Site`, a plain-HTTP page
    of the application's own host, which a network attacker can inject where
    HSTS is absent, passes against its `https` endpoints: an application behind
    `OriginGuard` sends HSTS, or guards those endpoints with `RequireOrigin`.
    Its reason is `fetch_site` when the request carried `Sec-Fetch-Site`, else
    `origin`.
  - `RequireOrigin` is strict, for endpoints only the application's own pages
    call (decision 22): the request must carry an `Origin` equal, byte for byte,
    to a trusted origin, and a `Sec-Fetch-Site`, when present, must be
    `same-origin` or `same-site`; an absent one passes. A missing `Origin`,
    `null` and an untrusted or look-alike origin are refused with the reason
    `origin`; `Sec-Fetch-Site: cross-site` and `none` with `fetch_site`.
- **The client address.** A required proxy policy says whom to believe: exactly
  one of direct (the peer is the client) or a list of trusted proxy networks
  with the header they write. The zero policy is refused, so trust is never a
  default. Behind trusted proxies, a request whose peer is not one of them is
  answered with the peer and its header is ignored entirely. Otherwise the
  header's addresses (several header lines read as one list) are walked from
  the right, and the first that is not a trusted proxy is the client:
  everything left of it was written by a party no trusted proxy vouches for.
  When every address is trusted, the leftmost is the answer. An empty or
  unparsable result, including a trusted peer that sent no header, is an error,
  never an empty address. An IPv4-mapped IPv6 address is unmapped and a zone is
  stripped, so one client has one spelling. `Network` buckets an address for
  budgets (§6.6): its /32 for IPv4; for IPv6 both its /64 and its /48, and an
  attempt from an IPv6 address spends both budgets, each with the same limit. A
  host picks any address in its /64 at will, and a free tunnel can route a whole
  /48, so a budget per address or per /64 would be a fresh budget per attempt.

**Credential extraction (G3).** With `jwtx`, `httpmw` gains cookie and
bearer-header extractors that verify a credential with `jwtx` or `session` and
put the verified fact on the request context through typed functions and an
unexported key. Decided already:

- Verification asks `jwtx` for an access token rather than checking the type
  afterwards, so a refresh token is refused (F-02).
- Every extraction and verification failure is the same unauthorized error: a
  malformed header, a wrong scheme, a missing or empty cookie and a bad token are
  indistinguishable, and an empty cookie never reaches a store.
- It authenticates an existing session and never creates one; a sign-in mints
  a new family (§6.13, F-14).
- A missing verifier is a construction error, never a pass: one constructor that
  returns an error, no panicking variant.
- The application owns the error response and authorization; the middleware
  reports unauthorized. v1's `ErrorHandler`, `DefaultErrorHandler` and
  `ErrForbidden` are not carried.

### 6.10 `oauthrs`: protected resource (G1)

The resource-server side of OAuth 2.0, for an application whose tokens come
from an authorization server it does not run.

- **Reading.** `BearerToken` reads the Authorization header only: one header,
  the scheme case-insensitive, a b64token of at most 4096 bytes. It never reads
  the body, so a form token is never seen, and it refuses a request carrying
  `access_token` in its query, header or not: that URL is already in a log.
  Every reading and verifying failure is `ErrInvalidToken`, as in `httpmw`.
- **Verifying.** `Introspector.Verify` asks an RFC 7662 endpoint for an access
  token rather than checking the type afterwards (F-02): `active`, `token_use`
  equal to `access_token`, `iss` equal to the configured issuer, a subject, a
  client and a future `exp`. Ory Hydra answers a refresh token `active` too, and
  RFC 7662 does not define `token_use`, so an endpoint that omits it is refused,
  not trusted. The `ext` member comes back undecoded, for the application's own
  struct.
- **Outbound.** The application's `*http.Client` must carry a timeout; the
  package never follows a redirect, which would carry the token to a host nobody
  configured, and reads at most 64 KiB. A failure to get an answer matches no
  sentinel: it is a server error, never a refused token.
- **Cache.** Off by default. At most 60 s, never past a token's `exp`, keyed by
  the token's SHA-256, bounded in entries, and holding verified tokens only: a
  refusal is never cached, and a revoked token stops working within the TTL.
  Concurrent calls for one token share one request, which runs on a context that
  does not end when one caller hangs up; each caller still stops at its own.
- **Metadata and challenges.** `Resource` validates the resource identifier,
  the issuers and the scopes once and serves the RFC 9728 document as fixed
  bytes, at the URL that inserts the well-known segment between host and path.
  `WriteChallenge` writes `invalid_token` (401) or `insufficient_scope` (403)
  with `resource_metadata` and scopes from the resource's own set, and never an
  `error_description`: a reason is for logs. A request that presented no bearer
  token (`HasBearer` false) gets `WriteAuthRequired` instead: the same 401 and
  attributes with no error code, as RFC 6750 section 3.1 asks of a request that
  lacks any authentication information.

### 6.11 `hydra`: authorization-server admin client (G1)

An application that delegates its authorization server to Ory Hydra (decision 12) still owns sign-in and consent. This client reads Hydra's login and consent
requests and carries the application's answer back, lists and revokes consent
sessions, ends login sessions, and lists and deletes registered clients.

- It decides nothing: the subject, the scopes granted and the claims put on the
  access token are the application's arguments, so §1 holds.
- An empty challenge, one Hydra does not know (404) and one it reports as
  an expired one (Hydra v26 answers 401 `request_unauthorized`; 409 and 410 are
  kept defensively) are `ErrInvalidChallenge` whatever status Hydra used, so
  the browser is answered alike (§5). Any other 401 is an infrastructure
  failure. Answering a challenge twice
  before the browser follows the redirect is not an error: Hydra overwrites the
  first answer.
- `OAuthClient` carries the metadata that enables OIDC request objects
  (`RequestObjectSigningAlg`, `JWKS`, `JWKSURI`, `RequestURIs`) so the
  application can refuse such clients; `JWKS` is nil only when absent, null or
  `{}`: any object with a member (`{"keys":[]}` included, which Hydra still
  honors for a request object) is registered.
- A list that pages (consent sessions, clients) is read through the next-page
  links; a link it cannot follow, or more than 50 pages of consent sessions, is
  an error rather than a shorter list, so a sweep never misses a grant.
- A revocation names what it revokes: one consent request, or a subject with
  one client or all of them; a subject's login sessions, or one session.
- The outbound rules of `oauthrs` apply, with a 1 MiB cap. The admin API has no
  authentication of its own: the application reaches it over a network it
  controls.

### 6.12 `keyring`: key ids, subkeys, MAC and seal (alpha.4 slice)

One master secret, or a few during a rotation, keys every MAC and every sealed
value the slice makes, each use under a subkey of its own.

- **Keys.** A ring holds one to four keys, each an ID, a secret and a state:
  exactly one `Active` key, which makes MACs and seals, and the rest
  `VerifyOnly`, which only verify and open. The zero state is refused. An ID is
  1 to 32 letters, digits, `.`, `_` or `-`. A secret is at least 32 bytes and
  differs from every other key's, because two IDs sharing a secret would make a
  rotation that rotates nothing. The ring copies the secrets and is immutable.
- **Subkeys.** Every use derives its own key with HKDF-SHA-256 (no salt) over
  the secret, with the info string `go-auth/keyring/v1/<kind>/<purpose>`, where
  the kind is `mac` or `seal`. A purpose is 1 to 64 lowercase letters, digits,
  `.`, `_` or `-`, starting with a letter, so it holds no `/` and the info
  string reads one way. A MAC for one purpose says nothing about another, and
  no MAC key is ever a seal key.
- **MAC.** `MAC` computes HMAC-SHA-256 under the active key's subkey and returns
  the 32-byte tag with the active key's ID, which the application stores beside
  the digest. `MACs` returns one tag per key, the active one first, for finding
  a row by digest when the presented value carries no key ID (a session token).
  `VerifyMAC` compares in constant time; an unknown ID is false.
- **Seal.** `Seal` encrypts with XChaCha20-Poly1305 under the active key's seal
  subkey and a random 192-bit nonce, which makes a repeat negligible. The
  purpose, the key ID and the caller's associated data (the owner of the value)
  are framed into the authenticated data, each behind its 4-byte big-endian
  length. `Seal` returns the active key's ID, which the application stores
  beside the value; the output stays a version byte (1), the nonce and the
  ciphertext. `Open` takes that ID back and reverses the seal, and every
  failure (an unknown key ID, a short input, another version, purpose, owner or
  key, a flipped bit) is the one sentinel `ErrOpen`, which tells the caller
  nothing about which part failed.
- **Rotation is two-phase.** Ship the new key as `VerifyOnly` to every instance,
  then promote it to `Active` and demote the old one to `VerifyOnly`; drop the
  old key once nothing made under it is still needed. Promoting first would let
  an instance still on the old ring meet a MAC or a sealed value under a key it
  does not know.
- **The master secret** arrives as bytes the application read from wherever it
  keeps secrets; the library reads no file and no environment variable. Losing
  it invalidates every digest and every sealed value made under it, which in
  this slice ends every session and resets every attempt budget, and nothing
  else: no credential depends on it.

### 6.13 `session`: the single-cookie profile (alpha.4 slice)

One opaque token in one `__Host-` cookie (§6.9), checked against the store on
every request. A family is one sign-in: it begins when the application has
verified a credential and ends when it expires, is revoked, or its credential
changes. Attributes on a session, refresh rotation and `jwtx` tokens are out of
this profile.

- **Tokens.** The token is 32 random bytes, written as unpadded base64url. The
  store keeps only its keyed digest, `keyring`'s MAC under the purpose
  `session.token`, with the ID of the key that made it, so read access to the
  session table yields nothing to replay (§1.3, adversary 3). `Verify` decodes
  the value with `base64.RawURLEncoding.Strict()`, which refuses nonzero
  trailing bits, so one token has one spelling, and refuses anything but 43
  characters decoding to 32 bytes before any store call. The MAC covers the 32
  decoded bytes. `Verify` computes it under every key of the ring and looks
  each up, and accepts a row only when its digest and key ID equal the
  candidate's, compared in constant time: a store that answers with another row
  is refused.
- **The store.** The core is six methods, each one atomic unit whose doc states
  its SQL shape: `Create` (a pending family; family ID and digest unique),
  `Activate` (pending to active, once, before the pending deadline), `Get` (by
  family), `Lookup` (by digest, compared as bytes), `Revoke` (one family of one
  subject) and `RevokeSubject` (every pending or active family of a subject,
  or every one but a family it is told to keep). Three capabilities are
  separate interfaces (§4.2 rule 5): `Toucher` records the last visit and
  never moves it backwards; `Lister` lists a subject's active, unexpired
  families, without digests, for a device list; `Purger` erases a subject.
  Without `Toucher`, idle time runs from creation, which only shortens
  sessions; without `Lister` or `Purger`, the matching call answers that the
  store lacks the capability.
- **Revocation is a required, named choice.** The only mode is `LiveSessions`:
  every request reads its family's row, so a revoke takes effect at the next
  request. The zero value is refused, so if a mode that trades revocation delay
  for fewer reads is ever added, it can only be chosen by name (§7, bar 2).
- **Limits are required.** An overall lifetime from creation, an idle limit
  from the last recorded visit, and a touch interval that throttles last-visit
  writes. Idle is at most the overall lifetime and at least twice the touch
  interval: the recorded visit can lag the real one by up to one interval, so
  the throttle never cuts the idle limit by more than half. A session is valid
  until each limit, not at it. A clock that moves backwards neither refuses a
  session nor moves its recorded visit back. The expiry `Verify` returns for
  the cookie is the earlier of the family's end and now plus the idle limit.
- **Minting.** A sign-in the application verified (subject, methods, the
  proving credential's stamp, the time of authentication, and optionally the
  family it replaces) becomes a session in this order. If it names a family to
  replace, that family is read first. Then: read the subject's current stamps
  (below); create the family pending; read the stamps again; activate it;
  revoke the replaced family, through the subject-scoped revoke (below). A
  family to replace that is unknown, already ended or another subject's, when
  read or when revoked, is ignored alike: no error, nothing of it changes, and
  the answer names no replaced family, so the answer never tells whether that
  family exists or whose it is. A stamp missing from the first reading refuses
  with nothing written; missing from the second, or an activation that does
  not apply (the family was revoked meanwhile), revokes the new family; each
  answers `ErrRefused`. A failed reading or store call is an infrastructure
  failure that matches no sentinel: before the family is created it writes
  nothing, and after, it revokes the new family. The token leaves the process
  only after every step succeeded, so a family a failed revoke leaves behind is
  one nobody holds a token for. The
  pending state closes the race with a credential change: a change before the
  second reading is seen by it; an application that revokes a subject's
  families on a change catches a family still pending, whose activation then
  fails; after activation, the stamp ends the session at its next request. A
  pending family can be activated only within a minute of its creation.
- **The stamp** is an opaque string naming the credential state a session was
  minted under: a kind and a SHA-256 digest that changes whenever the
  credential's secret does. For a WebAuthn credential (`webauthn.Stamp`, §6.2)
  it digests the credential ID and the public key, and for a key proof
  (`keyproof.Stamp`, §6.14) the lookup ID and the public key, each behind its
  4-byte big-endian length. One public key under two IDs therefore has two
  stamps, and removing or marking one ends only its own sessions; those helpers
  build the stamp, so no application frames the bytes itself. For a password it
  digests the salt of its encoding (`hash.Salt`, §6.3). Every newly set
  password gets a fresh random salt, so a password reset ends the sessions the
  old password minted. A rehash that keeps the salt leaves the stamp unchanged,
  and the application may write `NewEncoded` before or after `Mint`. One that
  cannot keep it (in G3, every bcrypt cost raise, §6.3) ends the subject's
  password sessions once; the new session is then stamped from the encoding
  the store holds when `Mint` runs, so a failed write of `NewEncoded` never
  denies the user, and a `NewEncoded` written after `Mint` ends that session
  too. The application supplies a reader that returns the stamps of every
  credential of the subject that may prove a session. A WebAuthn credential
  marked clone-suspected may not (§6.2, check 8), so the reader leaves it out
  while the mark stands. `Mint` checks the proving stamp twice and `Verify`
  checks it on every request, so replacing, removing or marking the proving
  credential ends its sessions at their next request, while the library still
  owns no list of credentials (decision 20). A `Verify` that finds its stamp
  gone revokes the family, on a store the application does not roll back (as
  for a flow's `Take`, §4.2 rule 1), so a session refused while its stamp was
  gone stays ended if the credential comes back. A session that made no
  request while a clone mark stood would outlive its clearing, so an
  application that clears a mark first revokes every session family of the
  subject, keeping none, the requester's included, and clears the mark only
  once that revoke succeeded; a failed revoke leaves the mark standing and the
  clear fails. No session the marked credential minted, or that rode a
  request across the mark, survives the clear; the clearing device signs in
  again, and so may the credential. An empty list is a stamp gone: `Verify`
  refuses and revokes the family, and `Mint` refuses. A reader error in
  `Verify` is an infrastructure failure that matches no sentinel, answered as
  a server error. A stamp has a kind as well as a digest so that stamps of
  different kinds of credential never collide: a passkey and a key proof both
  stamp an ID and a public key, framed alike.
- **Re-authentication changes the token.** The store has no rotation: `Mint`
  with a family to replace creates a new one, ends the old one when it is the
  subject's own and still live, and returns the new ID with the one it ended.
  A token is never re-keyed in place, so a sign-in always yields a token
  the old cookie never held (F-14), with no store method beyond the core.
- **Revoking is subject-scoped** (decision 21). `Revoke` takes the subject from
  the caller's own verified session along with the family ID and ends nothing
  of another subject's, so a family ID read from a device list or a log cannot
  end someone else's session. It answers another subject's family exactly as
  it answers an unknown or already ended one: nothing ended.
- **Erasure.** A purge writes a tombstone for the subject and deletes its
  families in one transaction, and `Create` checks the tombstone in its own
  insert, so a later `Mint` for that subject is refused and one racing the purge
  cannot leave a live family behind. The SQL shape: `PurgeSubject` and `Create`
  both first upsert one row per subject; a purge sets its tombstone there, and
  `Create`'s upsert is `ON CONFLICT DO UPDATE ... WHERE NOT tombstoned`, which
  waits on the purge's row lock and re-checks once it commits. Alternatively
  both run SERIALIZABLE. SQLite serialises writers, so there the race cannot
  occur. The tombstone keeps the pseudonymous subject ID. Deleting expired and
  revoked rows is the application's housekeeping; the library deletes nothing.
- **Errors.** Every refused `Verify` is `ErrInvalidSession`, whatever the cause
  (malformed, unknown, not active, expired, idle, stamp no longer current, a
  record that breaks the store contract); a refused `Mint` is `ErrRefused`. The
  cause reaches the audit log as a reason.

### 6.14 `keyproof`: a client-held key (alpha.4 slice)

Proof that a client holds the private half of an Ed25519 key, by a signature
over a one-time challenge. The client may derive the key from a secret the user
holds or keep it in the browser; the server keeps nothing secret, only the
public key.

- **The signed message** is exactly the bytes `go-auth/keyproof/v1`, 0x00, the
  purpose, 0x00, the origin, 0x00 and the 32-byte challenge. A purpose matches
  `^[a-z][a-z0-9._-]{0,31}$`. The origin is the one web origin the verifier
  is configured with, validated like a WebAuthn origin (§6.2) and written
  exactly as a browser's `location.origin` writes it (no default port), so
  client and server build the same bytes. Neither can hold the separator byte,
  and the challenge has a fixed length at the end, so the message reads one
  way: a signature for one purpose or origin is never one for another.
- **Challenges** are 32 random bytes held in `store.FlowStore`, single use, for
  five minutes (usable until then, not at it), bound to their purpose and,
  except for a sign-in, to a subject. Issuing one takes no lookup ID, so it
  answers alike whether or not any key exists; it writes a flow, so the
  application rate-limits it. `Begin(ctx, flows, c, purpose, subject)` names
  the ceremony `c`, a `Ceremony` (a string type): one of `Register`,
  `Replace`, `SignIn` and `StepUp`. An unknown ceremony is an error and writes
  nothing, and so is `SignIn` with a subject, or `Register`, `Replace` or
  `StepUp` without one.
  Each ceremony writes a flow of its own kind and its finish takes only that
  kind, as `webauthn` does: the `Register` and `Replace` finishes take only
  their own, and the `SignIn` finish takes the sign-in kind when the `Expect`
  names no subject and the step-up kind when it names one. So a challenge
  issued for one ceremony never completes another, whatever purposes the
  application gives them.
- **Every finish takes the caller's `Expect`**, as `webauthn` does: the purpose
  always, and the subject for a step-up, a registration and a replacement. The
  flow's purpose and subject must equal the `Expect`'s exactly, as `webauthn`
  compares them, the empty subject included: a flow bound to a subject is
  refused where none is expected, and an unbound flow where one is. So a flow
  begun anonymously or for someone else can neither add a key to a subject nor
  satisfy that subject's step-up, and a step-up flow never finishes a sign-in.
  A registration adds the key to the expected subject; a replacement replaces a
  key of the expected subject.
- **Registration and replacement need proof of possession:** a signature by the
  new key over the message for the flow's challenge. A public key of small
  order is refused before the signature is checked, because the standard
  verifier accepts the identity point with a trivial signature over any message:

  ```go
  id := append([]byte{1}, make([]byte, 31)...)                    // the identity point
  ed25519.Verify(id, anyMessage, append(id, make([]byte, 32)...)) // true: R = identity, S = 0
  ```

  A key anyone can sign for proves nothing. The refusal covers the canonical
  and non-canonical encodings of every point whose order divides 8.

- **Sign-in** takes the flow first, so every attempt that reaches it consumes
  it, then runs exactly one Ed25519 verification: against the stored key or,
  for an unknown lookup ID, against a decoy key generated once per process. An
  unknown key and a wrong signature are therefore the same sentinel at the same
  cost, and log the same reason. A stored key that is not 32 bytes or is of
  small order is a store fault, checked before the verification: an
  infrastructure failure that matches no sentinel, never a panic and never
  `ErrInvalidCredentials`. The check runs on the decoy path too, so it costs
  the same either way. For a step-up, the key's subject must equal the
  expected one, checked after the verification.
- **Keys.** A key belongs to exactly one subject; a subject may hold several
  keys, and the application decides how many. The message's purpose names the
  ceremony, not the key: any key of a subject signs any purpose. An application
  with keys of different kinds keeps them in different stores.
- **Replacement** is a compare-and-set on the old key: the store swaps keys only
  while the row still holds that subject and that old key, so of two concurrent
  replacements one applies and the stale one is refused. A new key equal to the
  old one is refused. Replacement does not authenticate the caller: the
  application requires a fresh sign-in first.
- **Lookup IDs** are 16 to 64 bytes, unique across subjects. A replacement may
  keep its key's lookup ID; a registration whose ID is held, or a replacement
  whose new ID is held by another key, fails with `store.ErrDuplicate` and
  changes nothing (§5). The client supplies the lookup ID, because a new device
  that holds only its secret must compute it to find the account. The client
  must derive the lookup ID and the key from at least 128 bits of secret
  randomness, never from a typed phrase: otherwise `ErrDuplicate` at
  registration tells whether a phrase is in use, and a stored public key lets
  whoever reads it test phrases offline. The library cannot check this.
- **Method and stamp.** A sign-in yields the method `pop`, which `Standard()`
  leaves unclassified: it counts toward no factor until the application
  classifies it (§6.1). `Stamp(k Key) string` names a key the way `session`
  stamps a credential, with the kind `keyproof` over `k`'s lookup ID and public
  key, each behind its 4-byte big-endian length, so one public key held under
  two lookup IDs has two stamps. Replacing or removing a key ends the sessions
  it minted at their next request, and one refused while that key was gone, a
  subject's last key included, stays ended if the key comes back (§6.13);
  `keyproof` does not import `session`.

`keyproof` is a package of its own, not part of `token` or `recovery`
(decision 18): its secret is held by the client, reused at every sign-in and
unkeyed on the server, which stores a public key, while `token` and `recovery`
hand out one-time secrets the server generated and store keyed digests of them.

---

## 7. Batteries, deferred

Batteries would compose primitives into working flows. That convenience is
exactly what produced F-01, F-11, F-12, F-15, F-29, F-30 and F-35, so v2 ships
building blocks and a runnable example (`examples/passkeys`) instead. Batteries
come when a second application needs the same flow, and must clear four bars:

1. **No fail-open on wiring the library cannot verify** (F-35). Every battery
   dependency is a constructor argument validated at construction, with no
   nil-tolerant field and no zero-value-usable type. A battery that cannot
   answer a question refuses.
2. **The default never decides security.** No enum whose wrong value is a
   bypass; two behaviours that genuinely differ are two constructors with names
   you have to type.
3. **No accreted identity decisions** (F-01 began as a convenience).
   `batteries/` may not import a user store; it takes application callbacks and
   returns decisions.
4. **No blinded observability** (F-22, F-34). No decorators: primitives emit,
   batteries pass a logger through.

---

## 8. Testing

Every fix ships with a test that fails when the fix is reverted; tests are named
for the attack and cite the RFC or CVE class; adversarial suites per package
mirror the defect classes; a weekly mutation run reports how
hard the suite bites; fuzz targets cover every parser reachable with
attacker-controlled bytes. Vulnerability reproductions are tests in the package,
never standalone programs, which rot and ship in the module zip.

**Conformance suites the application runs against its own store.** `authtest`
is an importable package. `FlowStoreSuite` and `WebAuthnStoreSuite` cover what
an application otherwise gets wrong: `Take` and `Ensure` race N goroutines and
exactly one wins (or all agree); a credential ID held by one subject cannot be
inserted for another; `RecordAssertion` loses cleanly to a concurrent update;
expiry is enforced on read, not by a sweeper; every exported field round-trips,
and so does a credential as a registration stores it; not-found is never
confused with success; `ErrDuplicate` means the credential ID is held and
nothing else; handles compare as bytes, never as text under a collation. The
races prove atomicity only when their callers hold separate database connections
at once, so each store the harness builds opens its pool's connections first.
The alpha.4 slice's suites (`attempttest`, `sessiontest`, `keyprooftest`) follow
the same pattern under §4.2 rules 8 to 10.

**Mutant stores.** A suite that passes a correct store says nothing about
whether it would catch a broken one. So each of the slice's suites also runs
against deliberately broken copies of its memory store, one invariant broken in
each (a read-modify-write in place of one statement, a window that slides, a
revoke that ignores the subject, a purge that leaves no tombstone, a compare
that folds case), each in a re-executed copy of the test binary so that its
failure does not fail the parent run; the parent requires the copy to fail on
the named subtest that guards that invariant. The reference stores in
`examples/sqlitestore` run the same suites on a real database, which proves the
SQL shapes the store contracts document. SQLite serialises writers, so it
cannot show a race that needs read committed isolation (a purge racing a
create); those shapes stand on their documented SQL.

**A virtual authenticator.** `authtest.NewAuthenticator` (ES256 and Ed25519,
attestation `none`, settable flags and counters, and hooks that forge a wrong
origin, RP ID hash, challenge or type) gives every check in §6.2 a test that
produces the attack, not a mock that pretends to. A real browser drives the
example in CI, because only a browser shows that what `toJSON()` sends is what
the library accepts, and the suites run against a reference SQLite store
(`examples/sqlitestore`).

---

## 9. Compatibility with v1

v2 is a new import path, so nothing breaks by upgrading: a consumer moves when it
chooses. v1.x receives security fixes for twelve months from the `v2.0.0`
release, with the end date stated in `SECURITY.md`.

- `UserStore` is gone. The application already has a user table; it uses it
  directly and calls the library for verification only.
- WebAuthn credentials registered by v1 carry over as second factors. A v1
  credential's user handle is the subject ID, so the application seeds its
  `HandleStore` with that value for those subjects before any `Begin` runs for
  them; `BeginRegistration` and `BeginSecondFactor` call `Ensure`, which stores a
  fresh random handle for a subject that has none, permanently, so either one
  before seeding strands the v1 handle. Their backup flags move from v1's
  metadata keys into the typed fields; a credential whose flags were never
  recorded is imported as Version 1 and takes them from its next assertion
  (§6.2). That handle may be guessable (§5).
- Password digests carry forward unchanged: `hash` verifies bcrypt and reports
  `NeedsRehash` when a digest's cost is below policy; once argon2id lands, the
  same signal moves a deployment to it on next sign-in. One break: v1 accepted
  bcrypt cost up to 31, and v2 refuses a digest above 15 (§6.3), because a
  stored cost is a CPU-exhaustion lever. A deployment that hashed above 15
  rehashes at 15 or lower before it moves.
- TOTP `$gat1$` secrets and `$gab1$`/`$gab2$` recovery digests stay verifiable in
  G2, with golden vectors.
- Reset and verification token digests carry forward, but the HMAC keying is new,
  so live tokens are invalidated. Their TTLs are one and twenty-four hours; the
  window closes on its own.
- `middleware` maps to `httpmw`, and `session.SessionTokenLocation` to its
  extractors and cookie writer; `audit.AuditLogger` and `StdLogger` map to
  `audit`'s `Logger` and its `log/slog` adapter. v1's configurable redaction
  becomes a vocabulary without personal fields plus `ReplaceAttr`.
- `middleware.BasicAuthMiddleware`, the vendor provider constructors and the
  audit wrappers have no replacement; the migration guide names what to write
  instead.

**Parity.** Each G2 and G3 design pass starts from v1's exported API in its area
(`git show origin/v1:<package>`) and carries a symbol-by-symbol table mapping
each symbol to its v2 home or to a removal in §3. G3 does not exit until the
tables cover every non-test file of v1. The alpha.4 slice's pass decided
contracts only: the tables for `audit`, `attempt`, `httpmw` and `session` stay
with the G2 and G3 passes of those areas.

---

## 10. Decisions

1. **The library never owns identity.** No `UserStore`, no lookup, no
   provisioning, no linking. Every v1 finding that could not be fixed in place
   sat on the wrong side of that line (§1).
2. **Typed stores for durable credentials; one opaque, single-use `FlowStore`
   for ceremony state** (§4, FAQ).
3. **Stores are passed per call, every atomic invariant is a named store
   method, the suite round-trips every field, and a published interface never
   gains a method.** The application owns its transactions, and the contract
   stays checkable as it grows (§4.2).
4. **A passkey counts as two factors only with user verification.** NIST SP
   800-63B-4 treats a user-verifying authenticator as a multi-factor
   cryptographic authenticator. Kratos counts a passkey as one factor (it
   reverted counting it as two, #3853); here the rule is explicit and tested
   (§6.1).
5. **Passkey sign-in is discoverable only.** No identifier-first flow and no
   `allowCredentials` before the subject is authenticated, which removes the
   enumeration question instead of mitigating it (§5).
6. **No ceremony HTTP handlers in the core.** Building blocks and a runnable
   example; batteries deferred until a second application needs a flow (§7).
   `httpmw` reads and writes credentials around the application's handlers and
   serves no ceremony, so it is in the core.
7. **One module, with the boundary enforced by `depguard`.** See the FAQ.
8. **`go-webauthn/webauthn`, pinned exactly; its checks are kept here too.** It
   is effectively single-maintainer, so every bump reads its changelog and runs
   the full suite, and the §6.2 checks stay in this package even where
   go-webauthn also performs them. Go 1.26.12 is the floor: go-webauthn v0.18
   requires Go 1.26, and earlier 1.26 patch releases have known standard-library
   vulnerabilities. JSON goes through the standard library's `encoding/json`,
   because go-webauthn's options rely on its `omitzero`.
9. **v2 is built on a `v2` branch until `v2.0.0`**, so `main` never offers less
   than v1 did; branches and releases are in `docs/ci.md`.
10. **`hash` ships bcrypt in G3**, so `v2.0.0` verifies every kind of credential
    v1 did (§6.3, FAQ).
11. **`httpmw` and `audit` are in G3**, so `v2.0.0` replaces v1 except the
    removals in §3. Decision 17 ships `audit` and part of `httpmw` earlier.
12. **No OIDC provider in this module; go-auth is a relying party.** An identity
    provider issues tokens about users, which is identity on the other side of
    the line, and building one is the highest-risk option: an extra-large
    effort with its own certification, CVE stream and maintenance burden, where
    Ory Hydra (an OpenID Certified provider) and zitadel/oidc (a certified
    relying party with provider support) exist. If demand
    appears, it is a separate, opt-in module over zitadel/oidc, never the core.
13. **Prereleases may change the API; `v2.0.0` freezes it** under §4.2 rule 5.
    A break is declared with `!` in the pull request title.
14. **Attestation `none` in G1.** The AAGUID is kept for naming only; an
    attestation policy, and any AAL3 claim, come later.
15. **Login CSRF is closed by construction.** `oidcrp` binds every flow's state
    to the browser that started it, with no opt-out: v1 offered the binding
    opt-in and left its unbound entry points exposed (F-16), and a sealed,
    single-use state alone does not stop an attacker's own state completing in
    a victim's browser.
16. **A resource server and an admin client, not an authorization server.**
    `oauthrs` verifies tokens an external server issued, and `hydra` carries the
    application's sign-in and consent decisions to that server. Neither creates
    identity, and decision 12 stands.
17. **The alpha.4 slice ships ahead and breaks no API.** The `webauthn`
    key-material guard and `Stamp`, `keyring`, `audit`, `attempt`, part of
    `httpmw`, the single-cookie `session` and `keyproof` ship as
    `v2.0.0-alpha.4`, ahead of the remaining G2 and G3 work. The release adds
    API and changes none, except that every `Finish` now refuses PRF or
    hmac-secret output that alpha.3 accepted; the breaking batch ships later,
    declared with `!` (§2).
18. **`keyproof` is its own package, not part of `token` or `recovery`.** Its
    secret is held by the client, reused at every sign-in and unkeyed on the
    server, which stores a public key; `token` and `recovery` hand out one-time
    secrets the server generated and store keyed digests of them. One contract
    for both would serve two threat models (§6.14).
19. **Suites for new stores live in `authtest/<pkg>test` sub-packages**, so an
    application that runs one suite compiles neither go-webauthn nor what the
    other suites need (§4.2).
20. **A session carries a credential stamp.** It names the credential state the
    session was minted under and is compared at mint and on every request
    through a reader the application supplies, so replacing or removing a
    credential ends its sessions at their next request, and marking it
    clone-suspected ends them too (clearing the mark first revokes every family
    of the subject, the requester's included, and a failed revoke leaves the
    mark standing), while the library still owns no list of credentials
    (§6.13).
21. **Session revocation is subject-scoped.** `Revoke` takes the subject with
    the family ID and ends nothing of another subject's, answering it as an
    unknown one, so an exposed family ID can neither end someone else's
    session nor show that it exists (§6.13).
22. **A strict origin guard beside the standard one.** `OriginGuard` keeps the
    standard library's leniency (a request with no `Origin` passes, for clients
    that are not browsers, and without `Sec-Fetch-Site` an `http` page of the
    application's own host passes); `RequireOrigin` demands a trusted `Origin`
    on the endpoints only the application's own pages call, so there a request
    without one is refused rather than trusted (§6.9).

---

## 11. FAQ

**Why typed stores, not opaque records?** An earlier draft proposed opaque,
versioned records for every credential kind, so that a store could not drop a
field it did not know. Typed won because:

- **The application owns its data.** Typed columns can be queried, indexed,
  cascaded on account deletion, scrubbed column by column and reported on
  ("which members of this tenant lack a phishing-resistant method" is one query,
  not a decode of every member's records).
- **No lock-in.** Leaving the library leaves ordinary columns, not a
  library-specific encoding, and an existing schema adopts v2 without a data
  migration.
- **Atomic updates stay narrow.** A counter update is one conditional `UPDATE`
  on one column; a rename and a sign-in never conflict. Opaque records make every
  change a whole-record compare-and-swap.
- **Opaque records cannot express what WebAuthn needs** without growing a
  revision and declared unique lookup keys: refusing a credential ID another
  subject holds and finding a subject by user handle are cross-record lookups.

What it costs, and what pays for it: a store can drop a field again (§4.2 rule
4 catches it in CI, rule 3 refuses the security-critical ones at run time);
adding a field no longer comes free (structs may grow, interfaces may not);
atomicity lives in the application's SQL (rule 2 names every such operation and
`authtest` races it); each application writes more store code per kind (a
reference SQL store can absorb that once a second consumer exists). Ceremony
state stays opaque because nothing about it needs querying, it lives minutes,
and only the library reads it.

**Why one module, not two?** Shipping `batteries/` as its own module would make
the boundary a hard dependency fact and let a batteries defect avoid forcing a
core release. It also doubles the release train, needs `replace` directives
throughout development and complicates release-please: real costs for a
solo-maintained library. A `depguard` rule gives the same guarantee at CI.

**Why bcrypt before argon2id?** `v2.0.0` must verify every digest v1 stored, and
v1 stored bcrypt. argon2id generation and the other importers need their own
bounds and parameter policy, so they get a design pass of their own; until then
`NeedsRehash` compares a bcrypt digest's cost with policy, and a cost raise
draws a fresh salt, which ends that user's password sessions once (§6.3).

**Why not an OIDC server?** Decision 12.

---

## 12. Lessons from the v1 audit

The v1 audit registered 35 findings: 23 in the original review of v1.1.1, six
more from writing the missing WebAuthn tests, and five from two independent
adversarial reviews of the fix work itself, plus the half-wired MFA gate found
after release. A G1 row is a shipped rule; a G2 or G3 row is a rule that phase's
section here already decides, or the v1 fix it keeps, because `v2.0.0` replaces
v1 (decision 11). Strengthening a kept fix is that phase's design decision. The
full register, with each finding's proof, fix and consumer notes, is [on the
`v1`
branch](https://github.com/meysam81/go-auth/blob/v1/docs/security-hardening.md).

| Finding                | What went wrong in v1                                                                                     | In v2                                                                                                                                                        |
| ---------------------- | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| F-01                   | OIDC identity assigned from an unverified email claim (the CVE-2023-28131 class)                          | G3 `oidcrp` returns verified claims and never looks up, links or creates a user; `email_verified: false` refused (§6.5)                                      |
| F-02                   | a refresh token authenticated as an access token                                                          | verification asks for one token type; `httpmw` accepts access tokens only                                                                                    |
| F-03, F-04             | issuer and audience minted but never verified; RS256 and ES256 documented but unusable                    | G3 `jwtx` keeps v1's fix: the signing method pinned, `iss` and `aud` verified when configured, and the key and algorithm paired at construction              |
| F-05, F-06             | reset and verification tokens, TOTP secrets and backup codes stored in replayable form                    | G3 `token` hands a store only an HMAC digest (§6.4); G2 `recovery` keeps keyed digests; G2 `totp` keeps v1's sealing of a secret when a cipher is configured |
| F-07                   | TOTP enrolment armed before the user proved possession                                                    | G2 `totp` keeps v1's fix: a secret stays pending until confirmed with a valid code                                                                           |
| F-08, F-31             | a TOTP code replayed inside its window, including by adding a space                                       | G2 `totp`: a durable replay guard (§2), keyed on exactly the value the validator compares                                                                    |
| F-09, F-29             | account existence leaked by sign-in timing and by `BeginLogin`                                            | one sentinel and the same work on every path; passkey sign-in is discoverable only (§5)                                                                      |
| F-10                   | passwords over 72 bytes silently truncated                                                                | the bcrypt hasher refuses over-length input                                                                                                                  |
| F-11, F-12, F-26       | a swallowed rollback failure, a reset token left live, a counter write failure printed and swallowed      | `errcheck` with `check-blank`; a failed write is never a pass; atomic named store methods                                                                    |
| F-13, F-14             | credential changes revoked nothing; session identifiers never rotated                                     | stores per call, so revocation commits with the change; each sign-in mints a new `session` family; a credential change ends its sessions (§6.13)             |
| F-15                   | HTTP Basic middleware ran bcrypt on every request with no path to a second factor                         | removed (§3)                                                                                                                                                 |
| F-16, F-17, F-18, F-19 | OIDC state unbound to the browser; no PKCE; no nonce; `azp` unchecked on multi-audience tokens            | G3 `oidcrp`: all mandatory, the browser binding included (§6.5, decision 15)                                                                                 |
| F-20                   | discovery and token exchange on an unbounded default client                                               | G3 `httpx` keeps v1's bounded client (a timeout and a response-size cap) and refuses non-public addresses (§2)                                               |
| F-21                   | identity provider claims copied into the application's own JWT                                            | claims are allow-listed; an upstream `amr` never enters the method set                                                                                       |
| F-22, F-34             | hand-mirrored audit decorators missed new methods, then recorded every refresh and revocation anonymously | primitives emit their own events; no wrappers                                                                                                                |
| F-23                   | untested code in the paths that mattered; the linter ran on defaults                                      | `.golangci.yml`; coverage floors that only rise and refuse an unlisted package; fuzz targets; revert-the-fix tests                                           |
| F-24                   | a 300-nanosecond challenge TTL: an untyped `300` passed as a `time.Duration`                              | G1: the ceremony timeout is a bounded `time.Duration` (`Config.Timeout`, 30 s to 15 min)                                                                     |
| F-25, F-28             | a cloned authenticator was undetectable; Level 3 backup flags were not persisted                          | typed credential fields, a conditional counter update and a clone mark (§6.2)                                                                                |
| F-27                   | WebAuthn ceremonies and OIDC flows shared one state namespace                                             | `Flow.Kind`, purpose and subject are checked on every `Take`                                                                                                 |
| F-30                   | `NewMicrosoftProvider` disabled ID token issuer verification                                              | no vendor constructors; discovery from an issuer URL (§3)                                                                                                    |
| F-32                   | a store that dropped a new control field was read as "no such control" and the flow proceeded             | a missing field fails closed (§4.2 rule 3); `authtest` round-trips every exported field                                                                      |
| F-33                   | the TOTP payload tag sat outside everything that authenticated it                                         | G2 `totp` keeps v1's fix: a sealed secret carries its state tag and a digest of its subject inside the ciphertext                                            |
| F-35                   | a half-wired `Authenticator` let the password alone pass MFA                                              | no security answer from optional wiring; enrolment is read from the store (§1)                                                                               |

Three of the fix-work defects share one shape: a control whose input can go
missing must refuse, not proceed. A mutation gate proves a fix is load-bearing,
not that it is correct; the replay bypass (F-31) survived revert-the-fix testing
because the fix was present, keyed on the wrong value. A security change
therefore also gets an adversarial review that attacks the fix itself.
