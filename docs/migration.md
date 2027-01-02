# Migration guide

What an application that uses this library changes when it moves to a newer version: first between two
prereleases of v2, then [from v1 to v2](#from-v1-to-v2).

## Between prereleases

Newest first.

### A purge that a failover cut in two

No signature, no store method and no stored value changes.

- `redisstore.SessionStore.Purge`, and so `session.Manager.Purge`, answers an error that matches no sentinel when the
  server lost the first of its two scripts before the second ran, as in a failover: when the tombstone is gone, or the
  subject has a session that the first script did not see. It answered nil, and when the subject
  had signed in meanwhile, that session stayed usable and no later `Purge` or `RevokeSubject` found it. Repeat a `Purge`
  that failed, as before: it begins again and erases every session of the subject.

### A key set that was not asked for, and a right password that is refused

No signature, no store method and no stored value changes.

- `oidcrp`: a provider has its key sets read again early at most four times a minute, each URL once, by the instants
  you pass. A sign-in that wants one more is an outage, where the set was read again before. One that finds the table of
  all providers full is an outage too, where it was `ErrInvalidCallback` with a `signature` refusal in the log.
- `redisstore.CheckServer` refuses a ring of which it could ask no shard. It passed one whose options name no shard
  while all that `SetAddrs` had added were down.
- `attempt.PasswordGuard.ChargeSources` takes `matched` as true at `Proceed` and `Friction`, where it was an error: for a
  right password that your account checks refuse and that you answer as a mismatch. Answer an account whose address is
  not verified that way. Whoever signs up with an address and signs in with the password they chose reads from any
  other answer that the address had no account.

### A confirming request under a key the ring lacks

No signature, no store method and no stored value changes.

- `session.Manager.Reauthenticate` with a `Ticket`: a `Token` that is not found, beside a ticket under a key the ring
  lacks, is now a fault, which matches no sentinel and records no event. It was `ErrRefused` with `unknown`. You see it
  only when a key became active before every instance had it, or after a rollback to a ring without it. An application
  that ends a refused session signed its owner out there. Answer it as any other fault. A token that is found and is
  rotated, or of another family, is refused as before.

### Sessions adopted once, values under a key the ring lacks, and bounded caches

`session.Manager.Digest` is gone; `session.Manager.Adopt` takes its place. No other signature, no store method and no
stored value changes. `sqlstore` gains a schema step.

- A backfill of sessions from another system calls `Adopt` for each of them, where it called `Digest` and then `Create`
  and `Activate` of the store: pass the cookie value, the methods and proofs, the fingerprint and the three instants. It
  answers false for a session that was moved before. A digest names the key that made it, so a backfill that ran again
  after a key was promoted took a session it had moved before for a new one, and one that was signed out in between
  worked again. `Adopt` gives the family an id that is made of the cookie value without a key, so that cannot happen
  under any ring. Sessions that you moved with `Digest` are recognized while the ring holds the key they were moved
  under: before you retire that key, stop running the backfill or remove the ended sessions from its source.
  Give each session the same `ExpiresAt` on every run, and adopt only values from a cryptographic random source.
- Until the backfill is complete, end a session in the other system as well: on a sign-out, on a revoke and on every
  change of a credential. `End` answers nil for a cookie that was not moved yet and `RevokeSubject` does not reach its
  session, so the next run would move it and the cookie would work. That is not new. Nor does `Adopt` see a session that
  ends while it is moved: read the fingerprint before the old row, and the row again afterwards ([Sessions](#sessions)).
- `session`: a value under a key the ring lacks is now a fault, which matches no sentinel and records no event. Before,
  a `Since` and a `Ticket` were `ErrRefused` with `credential_changed`, sealed attributes were `ErrInvalidSession`, and
  a sealed successor was `ErrRetry`. You see it only when a key became active before every instance had it, or after
  a rollback to a ring without it.
- `session.Manager.End` still answers nil for a token that names no session. A token carries no key id, so an instance
  whose ring lacks the key that a session was written under cannot find that session: a sign-out there ends nothing, and
  the session lives until another instance ends it or it expires. Ship a key to every instance before any instance
  writes under it, and this does not happen.
- `token.Manager.Import`: run it only where the ring holds every key in use. An instance that lacks the key of the first
  import does not see that import, and a second one there lets a spent secret be used once more. That is not new.
- `keyring`: retire a key only when every session that began or was refreshed under it has expired. A refresh gives a
  session a token of the new key, but the tokens rotated under the old one are then unknown, and a stolen one no longer
  ends the session. The package comment says so now; the behavior is not new.
- `oidcrp`: after a request for a provider's key set failed, a sign-in whose key is not in the held set is an outage
  until a set was read, a minute at most. It was `ErrInvalidCallback`, with a refusal in the log. No more requests are
  made than before.
- `oidcrp`: the cache of discovery documents and key sets holds at most 16 MiB, and 256 KiB of it for one provider. A
  document over that is still used, and read again for every call: only one with an id or a name of more than a hundred
  kilobytes gets there.
- `redisstore.SessionStore.EraseSuccessors`, and so `session.Manager.Sweep`, goes on where a call that was cut off
  stopped. Keep one `SessionStore` for the life of the process. A call after one that was cut off can take up to twice
  as long as a whole one. A family the server cannot read is still an error, and no longer holds up the others.
- `sqlstore`: step 2 of the schema adds two indexes, for `DeleteSubject` and for the sweep of the counters of
  challenges. `Migrate` applies it; writes to the two tables wait while PostgreSQL builds them. With a migrator of your
  own, copy the step from `Schema`. A release that knows step 1 goes on working beside it.

### `mfa` leaves a session with the passkey that verified the user

`session.ReauthRequest` gains one optional field, `UserVerified`. No other signature and no stored format changes.

To gain or keep `mfa` through a passkey, name the passkey that verified the user in this request; without the name that
passkey counts as one factor, and a session that rests on it alone is single-factor. Do it on every `ReauthRequest` whose
request verified an assertion, the one with a `Ticket` included. With `v` the `webauthn.Verified`:
`if slices.Contains(v.Methods, amr.MFA) { req.UserVerified = v.Proof }`.

- Without the name, `Reauthenticate` keeps `mfa` only when the session has it already and every passkey the session
  recorded is still among the proofs. It drops `mfa` from a step-up that verified the user and does not say so, and when
  a passkey of the session was removed, replaced or left out by you. That holds also when the session had two passkeys
  and one is left, because it does not record which of them verified the user. Before, `mfa` stayed, and a security key
  that only tests presence could go on as two factors.
- What is left must still meet the floor: a password and a passkey do, a passkey alone does not, and the call is then
  refused with `factor_required`, so the person signs in again.
- The passkey must be in `Proofs`, so naming the one you have just removed keeps nothing. Never name one that was only
  verified earlier: the library cannot tell.
- A session that rests on a password and a code keeps its strength. A step-up of it with a passkey must name the passkey
  to add `mfa`.
- Nothing changes for `Mint`, `Refresh` and `Restamp`, or for a request that keeps every passkey of a session that has
  `mfa`. Read what was kept from the `Methods` of the returned `Session`.

### A Redis client that keeps deadlines, and stores that fail half-way

No signature changes.

- `redisstore`: make the client with `ContextTimeoutEnabled: true`, or the constructors refuse it. By default
  go-redis ignores the deadline of a context, so `session.Config.Deadline` bounded nothing while the server hung. A
  `ReadTimeout` or `WriteTimeout` of `-2` is refused for the same reason, whatever that option says: `-1` leaves the
  bound to the context. An `AutoPipeliner` is refused too: pass the client it was made from.
- `totp.Manager.Reseal` stops at the first store call that fails, where it used to go on to the current secret after
  the pending one had failed. The error says which secret is left. Run it again for that subject, in a new
  transaction if the store is bound to one.
- `oauthrs` and `hydra`: an error of your HTTP client that carries a sentinel of this module, `store.ErrNotFound`
  aside, is kept as text, so it no longer matches `ErrInvalidToken`, `ErrInvalidChallenge` or any other, that of `httpx`
  included. An error that carries none stays reachable.
- `oauthrs` and `hydra` refuse an `Endpoint` or `AdminURL` that has a port and no host, such as `http://:4445`, or a
  host without a letter or a digit. A request to it could go to the machine itself: write `localhost`.
- A `recovery.Store` of your own refuses a sheet that holds an empty digest, or `recoverytest` fails it.
  `recovery.Manager` makes no such sheet.

### Foreign advances, lost re-keys, and sentinels inside store errors

No signature changes.

- A `challenge.Store` of your own adds `AND subject = ? AND session = ?` to the UPDATE of `Advance`, or
  `challengetest` fails it: an `Advance` that names another subject or session than the record's is answered like
  one for a record that is not there, and changes nothing. `challenge.Manager` always named those of the record.
- An error of the store's `Rekey` now revokes the session; before, it stayed. So an error of `Reauthenticate` or
  `Restamp` that is neither a refusal nor `ErrRetry` may have ended the session, and does not tell you whether it
  did: one from before the re-key leaves the session as it was, and one from the re-key or after it leaves it ended,
  or still live if the revoke failed too. Do not repeat the call: call `Revoke` to be sure, and have the person sign
  in again once it succeeds.
- A sentinel of any package inside a store's error no longer matches in what the library returns, `store.ErrNotFound`
  aside: such an error is kept as text, the whole of it, with whatever else it wrapped. That holds beside an answer
  too: `store.ErrDuplicate` joined with another sentinel, from `Import` or a passkey's `Insert`, is an outage and no
  longer that answer. An error that carries none stays reachable.

### `hydra`: what the consent list leaves out, and large records

No signature changes.

- `ListConsentSessions` never named a grant whose consent request had `Skip` true, nor one accepted with a
  `remember_for` once that has run out: Ory Hydra v26.2.0 leaves both out, though their tokens are live. If you
  revoke from the ids it returns, call `RevokeConsentSessions` with `Subject` and `All`, or with `Subject` and
  `Client`, instead.
- `ListClients` asks for 50 clients on a page, and for fewer when they are large; until now the server chose. A
  loop that stops after a number of pages may need more of them. `ListConsentSessions` asks for pages of the same
  size and stops at 100 of them, no longer at 50.
- Both lists read up to 16 MiB of a page, so an HTTP client with a response cap of its own needs a larger one,
  and its `Timeout` must leave the server the time to build a page of 50 records, however large, and to send
  that much of it.
  One record that alone is over that is an `*OversizedRecordError` with its id (`""` when the part read does not show it) and the token of the next page:
  remove the record and list again.
- With Ory Hydra's dynamic client registration on, bound the body of a registration in front of the server.
- A test double must accept the `page_size` parameter.
- `New` refuses an `AdminURL` that ends in a bare `?` or `#`.

### `oauthrs`: no joined answer without a cache

No signature changes.

- With `CacheTTL` 0, concurrent calls for one token no longer share a request: each takes one of the
  `MaxConcurrent` requests and asks for itself. Raise `MaxConcurrent` if many requests carry one token at once, or
  set a `CacheTTL`; a revocation then lags by at most that plus the time of one request.
- A verified token is cached only when it weighs at most 8 KiB with its `sub`, its `client_id` and 16 bytes for
  each scope and each audience element counted too. A heavier one is still accepted, and asked about every time.
- `HasBearer` is true for a header with blanks before the scheme or a tab after it. `BearerToken` refuses it as
  before, so its challenge now says `invalid_token`.
- `NewIntrospector` and `NewResource` refuse a URL that ends in a bare `?`, and `NewIntrospector` one that ends in
  a bare `#`.

### Stricter about what a store, a key or a caller hands over

No call changes its signature, and a store that keeps its contract needs no change.

- `webauthn`: a subject is valid UTF-8 without a NUL byte, in both `Begin`s and in the `Expect` of a
  `Finish`; another is a plain error.
- `webauthn`: an Ed25519 key of small order is refused at registration, and a credential already stored
  with one fails every assertion with `ErrInvalidCredentials`. Remove the credential and have its owner
  register a new one.
- `authtest/sessiontest` fails a `session.Store` that answers a zero instant with a plain no: `Activate`,
  `Rekey`, `Rotate`, `List`, `SetAttrs`, `Revoke` and `RevokeSubject` return an error there. The contract
  asked for it before; the suite now checks it.
- `authtest/sessiontest` has one more subtest for a store that rotates, `EraseSuccessorsCountsWhatItDropped`, and a
  store of your own must pass it: `EraseSuccessors` writes and counts only the tokens that still hold a successor, not
  every one that was rotated. In SQL, add `AND successor IS NOT NULL` to its update.
- `challenge` refuses a `Proven` whose proof is of a kind `amr` does not define, as a programming error.
  Only a `Policy` that names such a number could pass one before. Use `amr.OtherInput` for a credential
  the library has no kind for.
- `keyring.New` states the length of a key id of 32 bytes in its errors and no longer the id. Give a key
  a shorter id if an error should name it.

### `webauthn`: a logger, a confirmation state, and stricter ceremonies

`webauthn.Config.Audit` is required: `New` fails without it. Pass `audit.NewSlog(logger)`, your own
`audit.Logger`, or `audit.Discard()`.

In your credential store:

- Add a column for `Credential.Confirmation` and write 1 (`Confirmed`) for every credential already
  stored, or 2 (`Unconfirmed`) for one you know was created with `Conditional: true`. A credential read
  back with 0 is a store fault and fails its ceremonies, so backfill before the new version serves
  traffic. Write the field in `Insert`, read it in `List`, and never write it in `RecordAssertion`.
- In `RecordAssertion`, add `uv_initialized = CASE WHEN :uv = 1 THEN 1 ELSE uv_initialized END`. Never
  assign the value: a later assertion would undo an earlier one.
- `RecordAssertion` writes `u.Version` as it is given. It is no longer always `CurrentVersion`, so a
  store that writes that by itself must stop: an imported credential (`ImportedVersion`) with a non-zero
  counter keeps its version when an assertion claims backup eligibility.
- `MarkCloneSuspected` gets a context that the end of the request does not cancel and that ends after ten
  seconds. Pass it to your database. When the assertion runs in a transaction, begin that with a context
  that outlives the request: `database/sql` rolls back one whose context ends.
- Run `webauthntest.Suite`: it checks the first three.

What changes without a compile error:

- `Verified.Methods` holds `mfa` only when the stored `UVInitialized` was already true. A key registered
  without user verification yields one factor until it has been used once as a second factor begun with
  `TrustUserVerification`, which you set only when you verified another factor, such as the password, in
  the same exchange.
- A passkey created with `Conditional: true` is stored `Unconfirmed`. Its assertions verify, but
  `FingerprintInputs` answers it as suspended. Until sessions are built on that answer, read
  `Confirmation` from your store before you accept its sign-in (`Verified` does not carry it), and set it
  to `Confirmed` only after a step-up and an assertion of that same passkey.
- A backup-eligible credential is no longer marked for its counter. A mark already set stays until you
  clear it. A synced passkey imported with a non-zero counter stays judged as bound to its device, so it
  can still be marked.
- A registration with any attestation but `none` is refused, except packed self attestation with a zero
  AAGUID. An RSA key under 2048 bits is refused at registration.
- Origins are compared byte for byte. `New` refuses one that no browser sends, so remove a default port
  from your configuration: `https://example.com:443` becomes `https://example.com`. A client that is not
  a browser must send the origin exactly as you configured it.
- Client code must send unpadded base64url in every member of the response.
  `PublicKeyCredential.toJSON()` does (measured with Chrome 158). An encoder of your own must drop the
  `=` padding, use `-` and `_`, and add no line breaks.
- An RSA key over 8192 bits is refused at registration, and a stored one at its next assertion.
- `Subject.ID`, and the subject given to `BeginSecondFactor`, are at most 255 bytes.
- A conditional registration that is open during the upgrade is refused once; the browser offers it
  again.

### `hydra`: only Hydra's own answers count

No call changes its signature. A 404 is `ErrInvalidChallenge`, or a done
deletion, only with the error body Ory Hydra v26.2.0 sends for that call; any other 404 is now a plain error, so a
test double must answer `{"error":"Not Found","error_description":"Unable to locate the requested resource"}` for a
challenge and `{"error":"Unable to locate the resource","error_description":""}` for a client. The revocations and
`DeleteClient` need status 204 exactly. An accept or reject whose `redirect_to` is not an absolute `http` or `https` URL is
an error, and so is a page token the server repeats. `AcceptConsent` gains `GrantAudience`: leave it nil to grant
none, as before; set it when the resource server uses `oauthrs.RequireAudience`. The package comment said that a later
answer to a challenge overwrites the first. Each answer has a redirect of its own, and the one the browser follows
counts (measured on Ory Hydra v26.2.0). An accept is final once issued, so run every check before it. A sign-in or a
grant begins when the browser follows the accept's redirect, and a revocation covers those that have begun. When it must
also cover what was accepted just before it, revoke again once `ttl.login_consent_request` has passed since the accept.
`DeleteClient` refuses an id that ends in a slash, as it did an empty one, `.` and `..`: such an id does not survive as a
path segment. Its error matches no sentinel.

### `oauthrs`: `NewIntrospector` requires seven more choices

Code compiles and then fails at start-up until `Audience`, `Auth`, `TokenUse`, `ClientTokens`,
`MaxConcurrent`, `RefusalCacheTTL` and `Leeway` are set. To keep the earlier behaviour as closely as v2
allows:

| Field             | Value                                                                                                          |
| ----------------- | -------------------------------------------------------------------------------------------------------------- |
| `Audience`        | `AudienceCheckedByCaller()`; then choose `RequireAudience` if the server grants audiences                      |
| `Auth`            | `NoIntrospectionAuth()`                                                                                        |
| `TokenUse`        | `RequireAccessTokenUse`                                                                                        |
| `ClientTokens`    | `AcceptSubjectIsClientID`                                                                                      |
| `MaxConcurrent`   | `1024`                                                                                                         |
| `RefusalCacheTTL` | `NoRefusalCache`                                                                                               |
| `Leeway`          | `time.Minute` (`nbf` was not read before; `NoLeeway` refuses a fresh token when this host's clock runs behind) |

Still new under those values: a token bound to a key (`cnf`, or `token_type` `DPoP`) and one whose `nbf`
is ahead are refused, `Verify` fails with a plain error while every request slot is in use, `CacheTTL`
counts from the start of the request, and a token whose `ext`, scope and audience exceed 8 KiB together is
not cached. An answer whose `nbf` is not a whole number, or whose `token_type` is not a string, is now a
plain error. So is an answer that repeats a member the package reads or spells it in another case (`Sub`
for `sub`), and any call while `Now` returns the zero time. The scope member splits on spaces only.

### `authtest`: one package per suite

| Before                                                                                    | After                                                                                                                                                |
| ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `authtest.FlowStoreSuite(newStore)`                                                       | `flowtest.Suite(flowtest.Harness{New: newStore, Atomic: []string{"Put", "Take"}})`                                                                   |
| `authtest.WebAuthnStoreSuite(authtest.WebAuthnHarness{NewStores: ..., NewSubject: ...})`  | `webauthntest.Suite(webauthntest.Harness{New: ..., NewSubject: ..., Atomic: []string{"Insert", "RecordAssertion", "MarkCloneSuspected", "Ensure"}})` |
| `authtest.NewMemoryFlowStore(clock)`                                                      | `flowtest.NewMemoryStore()`                                                                                                                          |
| `authtest.NewMemoryWebAuthnStore()`, `authtest.MemoryWebAuthnStore`                       | `webauthntest.NewMemoryStore()`, `webauthntest.MemoryStore`                                                                                          |
| `authtest.NewAuthenticator`, `Authenticator`, `AuthenticatorConfig`, `Ceremony`, `Tamper` | the same names in `webauthntest`                                                                                                                     |
| `authtest.FillNonZero`                                                                    | removed; the suites fill records themselves                                                                                                          |

Name a method in `Atomic` only when your store runs it as one statement or one script. For any other,
give `Seam`: a constructor of a store that calls `between` after the method's first data access and
before its second. Give each store a pool that already holds 32 open connections.

In your credential store: refuse a zero `u.At` in `RecordAssertion` and a zero `at` in
`MarkCloneSuspected`, with an error that matches no sentinel and without a write. The suite now checks
both, that an assertion never clears a clone mark, that a mark never rolls back an assertion, and that
one subject cannot mark another's credential. Credential IDs, like flow ids and kinds, compare as bytes:
the suites store pairs that differ only in letter case, in their last byte or in length.

### `store`: the flow store takes the clock and the kind

| Before                               | After                       |
| ------------------------------------ | --------------------------- |
| `Put(ctx, id, f)`                    | `Put(ctx, id, f, now)`      |
| `Take(ctx, id)`                      | `Take(ctx, id, kind, now)`  |
| `authtest.NewMemoryFlowStore(clock)` | `flowtest.NewMemoryStore()` |

In your store: drop its clock and compare with `now`; add `AND kind = :kind` to the `UPDATE` of `Take`;
refuse a zero `now` in both methods, and in `Put` an empty id, one over 255 bytes, one that is not UTF-8
or holds NUL, and an empty kind. An id stays held until its flow expires, consumed or not, so purge with
`DELETE FROM flows WHERE expires_at < :now` and no longer delete consumed rows early. A refused `Take`
writes nothing. Run `flowtest.Suite`: it checks the two methods. It cannot see your purge, so
test that statement yourself.

In your handlers: nothing, unless they call `Put` or `Take` themselves, which now need `now` and, for
`Take`, the kind, or replace the library's flow ids. A `Finish` refuses an id that is not 43 characters
of the base64url alphabet before it calls the store. Give flows of your own ids from `store.AppFlowID`.

`webauthn.Config.Now` now also decides when a flow expires. The stored columns, kinds and payloads are
unchanged.

### `amr`: `fed` is classified, and `Factor` names its credential kind

`amr.Standard()` classifies `fed` as a federated sign-in backed by `FederatedInput`. If your
application gives `fed` another meaning, reclassify it: `amr.Standard().With("fed", yourFactor)`; the
zero `Factor` makes it count for nothing, as before.

`amr.Factor` has a third field, `Input`: use keyed literals, and set `Input` on your own methods before
they can back a session.

## From v1 to v2

v2 has an import path of its own, `github.com/meysam81/go-auth/v2`. Both versions build into one program
(tried with v1.1.4), so an application can move one capability at a time. v2 needs the Go version that its `go.mod` names.

The application keeps its user table. v2 returns facts and never looks a user up;
[section 3 of the design](design.md#3-what-v2-removes) lists what it removes and why, and the
[parity table](#parity-table) below has every exported identifier of v1.

[`examples/complete`](../examples/complete) is an application whose code keeps the orders this guide
describes, `carried.go` those of a move. Tests named here without a package are tests of it.

### Order of adoption

Each step can ship alone.

| Step | Capability                     | What the application writes                                                                                                | What people notice                                                                            |
| ---- | ------------------------------ | -------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| 1    | keys and events                | a new secret for `keyring`, 32 random bytes and never a v1 signing or cipher key; a logger for `audit.NewSlog`             | nothing                                                                                       |
| 2    | passwords                      | a password version and a credential epoch beside the hash; `hash` with `ImportBcrypt`, in two releases                     | nothing: a hash moves to argon2id at the next sign-in after the second release                |
| 3    | passkeys                       | a `CredentialStore`, a `HandleStore` and a `FlowStore`; user handles seeded before any `Begin`                             | a carried passkey does not sign in by itself until it was used once beside another factor     |
| 4    | authenticator apps, codes      | the stores; v1 stops changing second factors, then the secrets are converted; a verifier of its own for old recovery codes | nothing                                                                                       |
| 5    | reset and verification links   | a `token.Store`, which for a password reset is also a `token.Finder`                                                       | a link mailed before the switch stops working, unless the application goes on accepting it    |
| 6    | sessions                       | a `session.Store`, a `CredentialReader` over all of the above, an `Admitter`                                               | everyone signs in once, unless the live sessions are moved                                    |
| 7    | attempt budgets, the HTTP edge | an `attempt.Counter` and `attempt.Marks`; the cookie, guards and middleware of `httpmw`                                    | a renamed cookie signs people out, unless both names are read for the lifetime of one session |
| 8    | sign-in through a provider     | `oidcrp.Provider` values and a table that links an identity to an account                                                  | a sign-in under way at the switch fails once                                                  |

`sqlstore` has all of these stores for SQLite and PostgreSQL, those of the passkeys in `sqlstore/webauthnstore`. Run
the suites of `authtest` on a store of your own before it serves anyone.

### Data

For each kind of data: deploy a release that reads both forms before one that writes the new form. A
rollback then still reads what it finds.

#### Passwords

v1 wrote bcrypt, at cost 12 unless `Config.BcryptCost` said otherwise. `hash.Policy` verifies those strings when
`Config.Bcrypt` is `ImportBcrypt`, and hands back an argon2id string in `Result.NewEncoded`. It takes two
releases:

1. The first verifies with `hash.Policy` and still sets passwords with the bcrypt code you have. It does not write
   `NewEncoded`.
2. The second sets passwords with `Policy.Hash` and writes `NewEncoded` after a match.

You can go back from the second to the first. You cannot go back past the first: code without `hash` signs
in nobody whose string is argon2id. A later raise of `MaxStoredMemoryKiB` or `MaxBytes` ships one release before the
change that needs it.

- **A cost above 15 is refused**, though v1 took up to 31. `Policy.ValidateImported` finds such rows. They need a
  new string first, from a sign-in that v1 still handles or from a reset.
- **A password over 72 bytes** was never stored by v1: each of its releases fails to hash one. A string from another
  writer, which cut the password at 72 bytes, refuses its owner, who resets.
- **Two columns are new.** The password version rises with every set, change, reset, invalidation and removal and
  never with a rehash. The credential epoch is the next section. The suite `authtest/hashtest` checks the two writes of
  the password column, that of a password and that of a rehash; it cannot see the epoch.

#### The credential epoch

`amr.CredentialState.Epoch` is a number per account that v1 did not have. Add it as `NOT NULL DEFAULT 1`: zero
means unanswered and refuses the whole state. It rises by one, in the same transaction, with every change of what can
sign the account in: a password set, changed, reset, invalidated or removed; another credential enrolled or
removed; a provider linked or unlinked; a clone mark set or cleared.

Ship the column before anything reads it. A release that does not know it does not raise it, and no fingerprint shows
a change that such a release makes: revoke the sessions of the account after one.

#### Secrets of authenticator apps

v1 kept one string for each account:

```text
$gat1$<state>$e$<base64>   sealed by Config.Cipher; <state> is p for pending, a for active
$gat1$p$r$<base32>         pending, written without a Cipher
<base32>                   active, written without a Cipher; also what v1.1.1 and older wrote
```

What the `Cipher` sealed is `$gat1$<state>$e$<binding>$<base32>`. The binding is the hexadecimal SHA-256 of
`github.com/meysam81/go-auth/auth/totp/account-binding/v1`, a NUL byte and the user id.

v2 has no verifier for these. Open the value with your `Cipher`, check that the state and the binding are those of the
row, and give the base32 secret to `totp.Manager.Import`, which seals it anew and stores it as enabled.
`sqlstore.TOTPStore` is a store that `Import` takes. The owner's app goes on working.

- **Pending values are not converted.** The owner enrols again.
- **A value that no `Cipher` sealed does not show who wrote it.** Convert it only if you trust the column.
- **The last step.** v1 did not record which time step it accepted last. With `lastStep` 0, a code that v1 took a moment
  ago is taken once more. The step after the present one, the highest `Import` takes, refuses every code v1 can have
  taken, and for up to a minute also the code the app shows.
- **`Import` belongs to a transaction of yours**, described under
  [second factors that are not converted](#second-factors-that-are-not-converted).

#### Recovery codes

```text
$gab1$<hex>      HMAC-SHA-256 of the code
$gab2$<base64>   a $gab1$ value, sealed by Config.Cipher
<code>           plain text, eight characters and a hyphen; v1.1.1 and older
```

The key of the HMAC is the SHA-256 of `github.com/meysam81/go-auth/auth/totp/backup-code/v1`, a NUL byte and the user
id. The message is the code, trimmed, without its hyphens and in capitals.

None of the three can become a v2 sheet: a digest does not give its code back, and v2 codes have another alphabet, and
twice the length of the plain ones. Until an owner has a new sheet from `recovery.Manager.Generate`, the application
checks old codes with code of its own, compares in constant time, and removes the digest in the statement that accepts
it. Codes you go on checking are held: answer them as `amr.Held(id)` in `CredentialState.Recovery`, with an id that
does not change. There they back a session that one of them signed in, and raise no floor: `Floor` counts `TOTP` and
`Passkeys` alone. What holds the floor up is the entry of the authenticator in `TOTP`, before its conversion the
placeholder that follows.

v1 itself never wrote an account that has codes and no authenticator secret, because it made codes only together with a
secret. If your application kept codes of its own for such an account, a placeholder derived from the unused ones would
go with the last of them, and the password alone would meet the floor. Keep a mark of your own that the account had a
second factor, which does not depend on the codes that are left, and answer the account from that mark with the same
placeholder in `TOTP` until it holds a factor of v2. The mark is then the v1 value of the rules that follow.

Do not send an old code through `recovery.Normalise`. The alphabet of v1 has the letters I, L, O and U, which `Normalise`
turns into digits or refuses. About one code of sixteen characters in eight comes through unchanged; one of eight
characters is refused.

#### Second factors that are not converted

**An account that had a second factor under v1 is answered as having one until it holds one of v2.** A reader that
finds no v2 secret and answers `NoneHeld` lowers the floor: the password alone then signs in, and whoever knows
it can enrol a factor of their own. So while an enabled v1 secret is not converted, or unused v1 codes
that you do not check are the only second factor, answer `amr.Held(id).Suspend(id)` in `CredentialState.TOTP`, with an id
that is not empty and does not change. It holds the floor up and proves nothing
(`TestMigration_UnconvertedSecondFactorIsNotPasswordOnly`). An enrolment that was never confirmed is not held.

Derive this placeholder from the v1 value each time you read; do not write it once. Stop v1 from enrolling and
removing second factors before the first conversion runs. Record beside the v1 value that it was consumed, by a
digest of it for example: a second run then brings nothing back (`TestMigration_RerunDoesNotRestoreMarker`), and a
different value, enrolled after a rollback, is held again (`TestMigration_EnrolledAfterConversionIsStillHeld`).

Consuming is one transaction that locks the account, finds the value not consumed, records it consumed and raises
the epoch. Four things do it:

1. **An enrolment** of an authenticator app or a passkey. If it leaves the value in force, removing the new factor
   later locks the account (`TestMigration_EnrolmentClearsUnconvertedFactor`,
   `TestMigration_RegisteredPasskeyConsumesMarker`).
2. **A conversion.** `totp.Manager.Import` runs in this transaction, on a store bound to it. If the value is consumed, or
   the account has changed since you read it, import nothing: the owner has replaced or removed the factor, and a late
   import would switch the old secret on again (`TestMigration_ImportClearsTheMarker`,
   `TestMigration_ImportAfterEnrolmentIsRefused`). A conversion changes what the account holds, so it ends the sessions
   of v2. Convert before you move or issue any.
3. **A removal**, behind a step-up, that would leave nothing but the placeholder, such as that of a passkey carried
   over from v1: the step-up has just proved a real second factor (`TestMigration_CarriedPasskeyClearsMarker`). A
   removal that would leave nothing but a passkey that is clone-marked or not confirmed is refused
   (`TestRemove_RefusesWhenOnlySuspendedFactorsRemain`).
4. **An operator**, as follows.

**An account whose only second factor is the placeholder cannot sign in.** The password does not meet the floor, a
reset does not lower it, and an enrolment asks for the factor that nothing can check. Count these accounts before you
switch. The way back does not rest on the password. An operator verifies the person by other means, and then one
transaction consumes the value, raises the epoch, revokes every session, invalidates the password and the links in the
mail, and drops the open challenges. The owner is told by mail, sets a password through a reset and enrols again
behind a proof of the mailbox (`TestMigration_OperatorRecoveryReenrols`). Where the sessions are in another
database, that transaction records the revoke as owed. Refuse the order for an account that still has a
factor or a code that proves something (`TestMigration_RecoverKeepsASheetThatCanProve`).

#### Reset and verification links

From v1.1.2 on, v1 stored the unkeyed SHA-256 of the token, in base64url. v2 stores a keyed digest, and
`token.Manager.Import` takes only a secret you hold in plain text, so these digests cannot be moved. They end by
themselves, after one hour for a reset and one day for a verification unless you configured otherwise. Until then the
application checks them with code of its own, or people ask for a new link.

v1.1.0 and v1.1.1 stored the token itself. `Import` takes such a token into a manager without a `Config.Prefix`
(`TestImport_TokenOfVersion1` of `token`); v1 stored no time of issue, so `IssuedAt` is the stored expiry less the
lifetime you had configured. It refuses an `ExpiresAt` more than 30 days ahead (`TestImport_RefusesBadRequest` of
`token`): for a token with a longer lifetime give an earlier one, or let people ask for a new link.

Move each link in one unit of work: lock the v1 row, require it still there, import the token and delete the row. With
two databases delete first, then import. Otherwise a link that was spent in one version works in the other.

#### Sessions

v1 looks a session up by its id, by default 32 random bytes in base64url. v2 stores a keyed digest of the token. Without
a move everyone signs in once. To keep people signed in, call `session.Manager.Adopt` for each live session:

- `Token` is the old id, and the cookie value goes on working. The id must be 22 to 128 base64url characters, which a
  `Config.SessionIDBytes` of 16 to 96 gives, and the cookie a name that you still read.
- It moves each session once, so the backfill can run again: it answers false for one that was moved before, also when
  that one was signed out since (`TestBackfill_AfterAPromotionRevivesNoSignedOutSession_CWE613`).
- **Until every session was moved, end one in v1 as well**, on a sign-out, when you block an account and on every change of a
  credential. v2 cannot end a session that was not moved yet, and the next run would move it. End it in v1 first and in
  v2 second: in the other order v2 can find nothing to end, and the run still finds the v1 session after the move.
- **Ask your account check.** `Adopt` does not, and `Verify` never does. Move nothing for an account that a sign-in
  would refuse, such as a blocked one or one whose address is not verified
  (`TestBackfill_AccountThatMayNotSignInNotMoved_CWE285`).
- The request needs the methods of the sign-in and the exact credentials behind them. v1 recorded neither. **Do not move
  a session whose proofs you cannot name.**
- **Do not move a session that is weaker than a sign-in must be now.** Ask `amr.Policy.Backed` against the present state, and
  `amr.Policy.Satisfies` with its `Floor()`. `Verify` never asks for the floor, so a session from a password alone
  would go on beside a second factor (`TestBackfill_BelowFloorNotMoved`).
- `CreatedAt` and `AuthTime` are those of the original sign-in, never of the move: whatever asks how fresh a sign-in is,
  such as `amr.Fresh`, reads them. One you do not know is an instant long past.
- `Adopt` has no field for `FederatedStandIn`. Do not move a session that would meet the floor only because a provider
  was allowed to stand in for the second factor: its person signs in again.
- `Since` is what `session.Manager.Fingerprint` answers for the subject. Read it first: before the row of the
  old session, so that a password reset after that reading refuses the session
  (`TestBackfill_CredentialChangedAfterTheRowWasRead_CWE613`), and before the state that you judge the session by
  (`TestBackfill_FactorEnrolledBetweenTheReadings`). `Adopt` refuses a request without one. If you write
  a family yourself, one without it makes every request with its cookie a server error
  (`TestBackfill_WithoutAFingerprintEveryRequestFails`).
- **When `Adopt` answers true or an error, read the old row again.** If it is gone, its owner signed out during the
  move: call `session.Manager.End` with the cookie value (`TestBackfill_SessionEndedWhileItIsMoved_CWE613`). After an
  error the session may have been moved all the same (`TestBackfill_AdoptFailsAfterItsCommit_CWE613`). If the row cannot
  be read, end the session too, since no later run looks at one that was moved
  (`TestBackfill_OldRowUnreadableAfterTheMove`). A run that dies before the second reading leaves such a session. Where
  the v1 store can hold a row locked, hold it from its reading until `Adopt` has returned: a sign-out then waits, and no
  second reading is needed.
- `ExpiresAt` is the instant you choose, the same on every run; no request compares it with `Config.Lifetime`. `backfill`
  in `carried.go` is an example.

#### JSON Web Tokens

v1 signed access and refresh tokens with the claims `uid`, `type`, `email`, `provider` and `metadata`. A `jwtx.Verifier`
refuses them: it asks for a `kid` and a `typ` of its family. A service that must take both asks v1 for the old ones for
as long as they live, 15 minutes by default. Refresh tokens are not carried over; in v2 one is an opaque session
token.

#### Passkeys and security keys

| `webauthn.Credential`           | From `storage.WebAuthnCredential`                                                                                                                                                      |
| ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Subject`, `RPID`               | `UserID`, and the RP ID of your configuration                                                                                                                                          |
| `ID`, `PublicKey`, `AAGUID`     | the same                                                                                                                                                                               |
| `Algorithm`                     | the algorithm in the public key, a COSE key                                                                                                                                            |
| `Transports`, `SignCount`       | the same                                                                                                                                                                               |
| `BackupEligible`, `BackupState` | `Metadata["webauthn_backup_eligible"]` and `["webauthn_backup_state"]`                                                                                                                 |
| `Version`                       | `CurrentVersion` when `Metadata` has both. Without them `ImportedVersion`, and the next assertion records them, unless it claims backup eligibility and the stored counter is not zero |
| `Confirmation`                  | `Confirmed`; zero is refused                                                                                                                                                           |
| `UVInitialized`                 | false: v1 did not record it                                                                                                                                                            |
| `CreatedAt`                     | `CreatedAt`. Where it is zero (v1 itself never set it), an instant that you choose once at the import and store: a zero one is refused                                                 |
| `LastUsedAt`                    | `UpdatedAt`                                                                                                                                                                            |

Seed the user handles first. The handle of a v1 credential is the user id, so call `HandleStore.Ensure` with it for each
subject. `BeginRegistration` and `BeginSecondFactor` store a random handle, for good, where there is none. A credential of
v1 that the authenticator kept discoverable sends the old handle, and is refused from then on.

Such a credential works as a second factor. It does not sign in by itself yet, also where the authenticator kept it
discoverable: it counts as one factor, and an account that holds a passkey needs two, so `session.Manager.Mint`
refuses (`TestPasskeySignIn_WithoutEstablishedUVIsSecondFactorOnly`). Once it has been used in a `BeginSecondFactor`
with `TrustUserVerification`, beside the password, an assertion that verified the user counts as two and signs in
alone. Before you switch, count the accounts with no password and no linked identity: nothing stands beside their
passkey, so they cannot sign in. Give them a way to set a password, such as a reset by a mailed link.

A session that is already open gains that only when its `ReauthRequest`
[names the passkey](#mfa-leaves-a-session-with-the-passkey-that-verified-the-user). A user id is easier to guess than the
random handle of v2; [section 5 of the design](design.md#5-errors-and-enumeration) says what that gives away.

#### Sign-in through a provider

A sign-in under way at the switch fails once. An identity is keyed by provider id, issuer and subject, never by an
address. v1 kept the provider and the subject on the user, as `User.Provider` and `User.ProviderSubject`; v1.1.1 and
older kept the subject in `User.Metadata["provider_sub"]` alone. It kept no issuer: for a provider with several, such as
Microsoft with one for each tenant, the row alone does not give the key.

Each provider has a redirect URI of its own: `oidcrp.Static` refuses two providers with one, unless both set
`SharedRedirect`, which is only for connections that a request chooses. v1 had one `Config.RedirectURL` for all of
them, so register the new addresses with the providers before the switch.

v2.0 has no preset for GitHub, and nothing here has been tried against it; the row of `NewGitHubProvider` in the
[parity table](#provider) says what an application can do instead.

### Code

What changes shape everywhere:

- **A constructor returns an error for what is missing**, the key ring and the `audit.Logger` included where the
  package uses them. `audit.Discard()` says that you want no events.
- **Stores are passed to each call** and never held, so a call can run in your transaction. `sqlstore` refuses on a
  transaction the writes that [the design](design.md), section 6.19, lists.
- **`now` is an argument** of a call that judges or stores an instant. `webauthn`, `oauthrs` and the middleware of
  `httpmw` have a clock in their configuration instead.
- **A refusal matches one sentinel.** An error that matches none is an outage or a mistake in the call: answer it as a
  server error, never as a failed sign-in.
- **Most events of a refusal have an `audit.Reason`.** `hash`, `httpx`, `hydra`, `jwtx`, `keyring` and `oauthrs` record
  no event themselves.

In the pairs below, v1 comes first. The v2 code is taken from the examples that run as tests of the package it
shows, where the variables it uses are defined.

**A password.** The application finds the row; `Equalise` does the same work where there is none.

```go
user, err := authenticator.Authenticate(ctx, email, password)
```

```go
res, err := policy.Verify(ctx, input, encoded)
```

**A session.** The fingerprint is read before the password. A password that changes in between refuses the mint.

```go
sessions, err := session.NewManager(session.Config{Store: store, SessionTTL: 24 * time.Hour})
// ...
s, err := sessions.Create(ctx, session.CreateSessionRequest{UserID: user.ID})
```

```go
m, err := session.New(session.Config{
	Ring: ring, Audit: audit.Discard(), Policy: amr.Standard(),
	Lifetime: 30 * 24 * time.Hour, Idle: 7 * 24 * time.Hour, Deadline: 5 * time.Second, TouchEvery: time.Minute,
	Revocation: session.LiveSessions(0), Rotation: session.Rotating(10*time.Second, 2*time.Second, 100_000), Reads: session.ReadYourWrites,
})
```

```go
since, err := m.Fingerprint(ctx, a, "user-1")
if err != nil {
	return session.Issued{}, err
}
// Here the password digest is read and verified. It was version 1.
return m.Mint(ctx, st, a, session.AdmitAll(), session.MintRequest{
	Subject: "user-1", Methods: []amr.Method{amr.PWD}, Proofs: []amr.Proof{{Kind: amr.PasswordInput, ID: amr.PasswordVersion(1)}},
	Since: since, AuthTime: now, Phase: session.PhaseSignIn,
}, now)
```

**The middleware.** The guard stands outside, and an outage has an answer of its own. `must` panics on an error.

```go
signedIn := middleware.NewSessionMiddleware(middleware.SessionConfig{
	SessionManager: sessions,
	Extractor:      &middleware.CookieExtractor{CookieName: "session"},
})
```

```go
guard := must(httpmw.NewOriginGuard(httpmw.GuardConfig{Trusted: []string{"https://app.example"}, Audit: audit.Discard(), Refuse: refuseOrigin}))
signedIn := must(httpmw.NewSessionMiddleware(httpmw.SessionConfig{
	Extractors: []httpmw.Extractor{httpmw.Bearer(), httpmw.FromCookie(a.cookie)}, Manager: a.manager, Stores: a.stores,
	Unauthorized: http.HandlerFunc(unauthorized), Unavailable: outage,
}))
handler := guard(signedIn(http.HandlerFunc(hello)))
```

**A link in a mail.** One manager serves one purpose, and spending the token is one atomic step.

```go
resetToken, err := authenticator.GeneratePasswordResetToken(ctx, email)
// ...
err = authenticator.CompletePasswordReset(ctx, resetToken, newPassword)
```

```go
issued, err := resets.Issue(ctx, tokens, token.IssueRequest{Subject: "account-17"}, at)
```

```go
grant, err := resets.Consume(ctx, tokens, issued.Token, at.Add(time.Minute))
```

**An access token.** The key decides the algorithm, and your claims are a struct.

```go
tokens, err := jwt.NewTokenManager(jwt.Config{UserStore: users, SigningKey: key, Issuer: "https://app.example", Audience: []string{"api"}})
// ...
access, err := tokens.GenerateAccessToken(ctx, user)
// ...
claims, err := tokens.ValidateAccessToken(ctx, access)
```

```go
cfg := jwtx.Config{
	Family: "access", Issuer: "https://app.example", Audience: "api",
	Lifetime: 10 * time.Minute, Keys: keys, Leeway: 5 * time.Second,
}
issuer, err := jwtx.NewIssuer[accessClaims](cfg)
```

```go
token, _, err := issuer.Issue(jwtx.Claims[accessClaims]{Subject: "user-1", Custom: accessClaims{Role: "admin"}}, now)
if err != nil {
	log.Fatal(err)
}
claims, err := verifier.Verify(token, now)
```

**A code from an app.** A refusal and an outage are two answers.

```go
valid, err := codes.Validate(ctx, user.ID, code)
```

```go
fact, err := m.Verify(context.Background(), totptest.NewMemoryStore(), "account-1", code, time.Now())
switch {
case errors.Is(err, totp.ErrInvalidCode):
	return "401: that code is not right"
case errors.Is(err, totp.ErrLocked):
	return "403: this app is locked, use a recovery code"
case err != nil:
	return "500: try again" // an outage never means that no app is enrolled
}
```

**An enrolment of an app.** The secret is pending until `Confirm`, and comes without recovery codes.

```go
secret, err := codes.GenerateSecret(ctx, user.ID, user.Email)
// ...
err = codes.Confirm(ctx, user.ID, code)
```

```go
enrolment, err := m.Enrol(ctx, st, "account-1", "ann@example.com", at)
```

```go
_, err = m.Confirm(ctx, st, "account-1", code, at)
```

**Recovery codes.** They have a package and a store of their own.

```go
sheet, err := codes.RegenerateBackupCodes(ctx, user.ID)
// ...
valid, err := codes.ValidateBackupCode(ctx, user.ID, code)
```

```go
sheet, err := m.Generate(ctx, st, "account-1", at)
```

```go
fact, err := m.Spend(ctx, st, "account-1", typed, at)
```

**A new passkey.** The kind takes the place of the authenticator settings of v1.

```go
options, ceremony, err := authenticator.BeginRegistration(ctx, user.ID)
// ...
credential, err := authenticator.FinishRegistration(ctx, ceremony, response)
```

```go
sub := webauthn.Subject{ID: exampleSub, Name: "user@example.test"}
begun, err := env.rp.BeginRegistration(ctx, env.flows, env.creds, env.creds, sub,
	webauthn.RegistrationOptions{Kind: webauthn.Passkey, Purpose: "enroll"})
```

```go
cred, err := env.rp.FinishRegistration(ctx, env.flows, env.creds,
	webauthn.Expect{FlowID: begun.FlowID, Purpose: "enroll", Subject: sub.ID}, response)
```

**A sign-in with a passkey.** v1 began with a user id. v2 signs in without one, and `Verified` names the subject.

```go
options, ceremony, err := authenticator.BeginLogin(ctx, user.ID)
```

```go
begun, err := env.rp.BeginPasskey(ctx, env.flows, webauthn.PasskeyOptions{Purpose: "login"})
```

**A provider.** The binding to the browser is not optional, and no account comes back.

```go
request, err := client.GetAuthorizationURLWithBinding(ctx, oidc.AuthURLOptions{Provider: "corp"})
// ...
result, err := client.HandleCallbackWithBinding(ctx, state, code, binding)
```

```go
begun, err := rp.Begin(r.Context(), flows, providers, oidcrp.BeginRequest{
	ProviderID: "forge", Intent: oidcrp.SameOriginPost, Purpose: oidcrp.SignIn, ReturnTo: "/inbox",
}, time.Now())
```

```go
cb := oidcrp.Callback{Request: r, Route: r.PathValue("provider")}
// cb.Subject and cb.Session come from the session of the request, if it has
// one that the application verified.
res, err := rp.Complete(r.Context(), flows, providers, cb, time.Now())
```

### What behaves differently under a familiar name

- **A session has two limits.** `Idle` starts again with a refresh and with use, as often as `TouchEvery` says. Nothing
  extends `Lifetime`; v1's `Refresh` extended the only limit it had.
- **A credential change ends the other sessions of its subject.** The application raises the epoch and calls
  `RevokeSubject`; if the revoke is late or lost, `Verify` refuses those sessions, because their fingerprint no longer fits.
  This needs `LiveSessions`: a service that trusts an access token without reading its session takes it until it
  expires.
- **An event that cannot be recorded fails the call.** A grant is then not handed out, and a removal stands. In v1 an
  error of the logger was reported and passed over.
- **The cookie of `httpmw.NewCookie` has the `__Host-` prefix**: Secure, HttpOnly, on `/`, for one host, `SameSite` Lax or
  Strict.
- **No lifetime and no threshold that v1 had a default for has one now**, but the time for a WebAuthn ceremony, which is
  five minutes.
- **A TOTP secret is disabled after too many failures in a row**, `Config.MaxFailures`. The account still needs its second
  factor then.
- **A refresh token used again after the grace window ends its session.** The token of v1 stayed good until it expired
  or was revoked.

### Before you remove v1

- Every store of your own passes its suite in `authtest`.
- The parity table has no row that you still depend on.
- No stored value is left in a form of v1, or the code that reads it is yours and has a date for its removal.
- Every account that had a second factor under v1 is answered as holding one.
- Every change of a credential raises the epoch.

## Parity table

Every exported identifier of the v1 packages, the examples aside, with its place in v2. `Type.Field` is a field of a
struct and `Type.Method` a method. "Removed" means that v2 has no counterpart; what
follows is the reason, or what to do instead.

<!-- prettier-ignore-start -->

### `audit`

| v1 symbols | v2 |
| --- | --- |
| `Actor`, `Actor.Email`, `Actor.Provider`, `Actor.Roles`, `Actor.UserID`, `Actor.Username`, `Resource`, `Resource.Attributes`, `Resource.ID`, `Resource.Name`, `Resource.Type`, `Source`, `SourceExtractor`, `Source.DeviceID`, `Source.IPAddress`, `Source.Location`, `Source.RequestID`, `Source.UserAgent` | Removed. An event names the subject by the application's opaque id and has no field for a username, an address, a role or a request. An application adds request context in its own `Logger`, from the `ctx` it receives |
| `AuditEvent`, `AuditEvent.Actor`, `AuditEvent.Error`, `AuditEvent.EventResult`, `AuditEvent.EventType`, `AuditEvent.Metadata`, `AuditEvent.Resource`, `AuditEvent.SessionID`, `AuditEvent.Source`, `AuditEvent.Timestamp`, `AuditEvent.TraceID`, `EventType` | One typed event struct per action in `audit`, identified by `audit.Kind` |
| `AuditLogger`, `AuditLogger.Log` | `audit.Logger` |
| `BasicAuthWrapper`, `BasicAuthWrapper.Authenticate`, `BasicAuthWrapper.ChangePassword`, `BasicAuthWrapper.Register`, `BasicAuthWrapper.ResetPassword`, `BasicAuthWrapper.SetLogErrorHandler`, `NewBasicAuthWrapper`, `NewSessionManagerWrapper`, `NewTokenManagerWrapper`, `SessionManagerWrapper`, `SessionManagerWrapper.Create`, `SessionManagerWrapper.Delete`, `SessionManagerWrapper.Get`, `SessionManagerWrapper.Refresh`, `SessionManagerWrapper.SetLogErrorHandler`, `SessionManagerWrapper.Update`, `SessionManagerWrapper.Validate`, `TokenManagerWrapper`, `TokenManagerWrapper.GenerateAccessToken`, `TokenManagerWrapper.GenerateTokenPair`, `TokenManagerWrapper.RefreshAccessToken`, `TokenManagerWrapper.RevokeAllUserTokens`, `TokenManagerWrapper.RevokeRefreshToken`, `TokenManagerWrapper.SetLogErrorHandler`, `TokenManagerWrapper.ValidateToken` | Removed. The primitives emit their own events |
| `DefaultAuditor` | Removed. A logger is a required constructor argument |
| `DefaultLogErrorHandler`, `LogErrorHandler` | Removed. A logger error fails the call |
| `DefaultStdLogger`, `NewStdLogger`, `ProductionStdLogger`, `StdLogger`, `StdLogger.Log`, `StdLoggerConfig`, `StdLoggerConfig.Flags`, `StdLoggerConfig.Logger`, `StdLoggerConfig.Output`, `StdLoggerConfig.Prefix`, `StdLoggerConfig.RedactionConfig` | `audit.NewSlog` over the application's `*slog.Logger`; the output, the prefix and the redaction are those of its handler |
| `EventAuthLogin`, `EventAuthLogout` | `password_succeeded`, `password_refused` and `session_minted`; `session_revoked` |
| `EventAuthPasswordChange`, `EventAuthPasswordReset`, `EventAuthRegister` | Removed. Registration and password changes are application actions; the application logs them |
| `EventOIDCAuthorize`, `EventOIDCCallback`, `EventOIDCExchange` | `federation_started`; `federation_verified` or `federation_refused` for the callback and the exchange together |
| `EventResult`, `EventResultDenied`, `EventResultFailure`, `EventResultSuccess` | Removed. A refusal that is recorded is an event of its own, which `audit.Slog` writes at warning; most have an `audit.Reason`. A failure of the infrastructure is the error of the call, and has no event of its own |
| `EventSessionCreate`, `EventSessionDelete`, `EventSessionRefresh`, `EventSessionValidate` | `session_minted`; `session_revoked`, `subject_sessions_revoked`; `session_refreshed`; `session_refused`. A request that passes leaves no event |
| `EventTokenGenerate`, `EventTokenRefresh`, `EventTokenRevoke`, `EventTokenValidate` | The session events: `session_minted`, `session_refreshed`, `session_reuse_detected`, `session_revoked`, `session_refused`. `jwtx` takes no logger and records nothing. `token_issued`, `token_consumed` and `token_refused` are about the one-time links of `token` |
| `EventUserCreate`, `EventUserDelete`, `EventUserRead`, `EventUserUpdate` | Removed. The library owns no users |
| `EventWebAuthnLoginBegin`, `EventWebAuthnLoginFinish`, `EventWebAuthnRegisterBegin`, `EventWebAuthnRegisterFinish` | `passkey_registered`, `passkey_signed_in`, `second_factor_verified`, `webauthn_refused`, `passkey_clone_suspected`. A `Begin` that succeeds leaves no event |
| `NewNoOpAuditor`, `NoOpAuditor`, `NoOpAuditor.Log` | `audit.Discard()` |
| `RedactionConfig`, `RedactionConfig.ApplyRedaction`, `RedactionConfig.CustomRedactor`, `RedactionConfig.MetadataRedactionKeys`, `RedactionConfig.RedactEmail`, `RedactionConfig.RedactIPAddress`, `RedactionConfig.RedactMetadata`, `RedactionConfig.RedactUsername`, `StdLogger.SetRedactionConfig` | Removed. No event has a field for an address, a username or an IP address; `slog.HandlerOptions.ReplaceAttr` redacts what an application adds |

### `auth/basic`

| v1 symbols | v2 |
| --- | --- |
| `Config.RequireMFAWhenEnrolled`, `EnforceMFA`, `ErrMFARequired`, `MFAEnforcement` | The floor of `session`: a mint for a subject that holds a second factor asks for two factors, and is refused with `session.ErrRefused` without them; `Admission.Require` raises the floor |
| `AllowPasswordOnly` | Removed. The one waiver is `Admission.FederatedStandsIn`, for a sign-in through a provider |
| `Authenticator`, `Config`, `Config.CredentialStore`, `Config.TOTPManager`, `Config.UserStore`, `NewAuthenticator` | Removed. No composed authenticator: the application holds its user row and calls `hash`, `token`, `attempt`, `totp`, `session` |
| `Authenticator.Authenticate` | `attempt.PasswordGuard` with `hash.Policy.Verify` and `Equalise`, then `session.Manager.Mint` |
| `Authenticator.AuthenticateWithTOTP` | `challenge.Manager` and `totp.Manager.Verify` |
| `Authenticator.ChangePassword` | `hash.Policy.Verify` and `Hash`, then `session.Manager.RevokeSubject` and `Reauthenticate` |
| `Authenticator.CompletePasswordReset`, `Authenticator.ResetPassword` | `token.Manager.Check` (the store implements `Finder`), `hash.Policy.Hash`, `token.Manager.Consume`, `session.Manager.RevokeSubject`; the documentation of `token` and `hash` has the order |
| `Authenticator.ConfirmTOTP`, `Authenticator.EnableTOTP` | `totp.Manager.Enrol`, `Confirm` |
| `Authenticator.DisableTOTP` | `totp.Manager.Remove`, then `RevokeSubject` |
| `Authenticator.GenerateEmailVerificationToken`, `Authenticator.ResendEmailVerificationToken` | `token.Manager.Issue` with a verification purpose |
| `Authenticator.GeneratePasswordResetToken`, `GenerateResetToken`, `PasswordResetToken`, `PasswordResetToken.ExpiresAt`, `PasswordResetToken.Token`, `PasswordResetToken.UserID` | `token.Manager.Issue` |
| `Authenticator.IsTOTPEnabled`, `Authenticator.IsTOTPPending` | `totp.Store.Current`, `Pending` |
| `Authenticator.RegenerateTOTPBackupCodes` | `recovery.Manager.Generate` |
| `Authenticator.Register`, `RegisterRequest`, `RegisterRequest.Email`, `RegisterRequest.Metadata`, `RegisterRequest.Name`, `RegisterRequest.Password`, `RegisterRequest.Username` | Removed. The application writes the row; `hash.Policy.Hash` encodes the password |
| `Authenticator.ValidatePasswordResetToken` | `token.Manager.Check` |
| `Authenticator.VerifyEmail` | `token.Manager.Consume`, or `Check` for a link that stays valid |
| `Config.BcryptCost`, `DefaultBcryptCost` | Removed. `hash` writes argon2id (`hash.Argon2id`); bcrypt is verify-only (`hash.ImportBcrypt`) |
| `Config.EmailVerificationTTL`, `Config.PasswordResetTTL`, `DefaultEmailVerificationTTL`, `DefaultPasswordResetTTL` | `token.Config.TTL`, required, no default |
| `Config.RequireEmailVerification`, `ErrEmailAlreadyVerified`, `ErrEmailNotVerified` | `session.Admitter`: the application refuses the mint; address state is its own |
| `ErrInvalidCredentials` | `hash.ErrMismatch`; one client answer for every refusal |
| `ErrInvalidToken` | `token.ErrInvalidToken` |
| `ErrPasswordContainsNUL`, `ErrPasswordTooLong`, `ErrWeakPassword` | `hash.ErrRejected` with `*hash.RejectedError`, whose `Reason` is a `hash.Rejection` (`ContainsNUL`, `TooLong`, `TooShort`, `Blocklisted`). The list of refused passwords is a `hash.Blocklist`, a required choice (`hash.NoBlocklist()` declares none) |
| `ErrRegistrationRollbackFailed`, `ErrUserExists`, `ErrUserNotFound` | Removed with the user store |
| `ErrResetTokenNotRevoked`, `ErrVerificationTokenNotRevoked` | Removed. `Consume` is one atomic step, and can commit in the transaction that writes the password or the address |
| `ErrTOTPNotConfigured` | Removed. There is no authenticator that could lack its manager |
| `MaxPasswordLength` | `hash.Config.MaxBytes`, 256 to 4096, required |
| `MinPasswordLength` | `hash.NewPassword.MinRunes`, at least 8 characters (v1 counted bytes) |

### `auth/jwt`

| v1 symbols | v2 |
| --- | --- |
| `AccessToken`, `TokenManager.GenerateAccessToken`, `TokenType` | `jwtx.Issuer.Issue`; the header `typ` names the family |
| `Claims`, `Claims.Email`, `Claims.Provider`, `Claims.TokenID`, `Claims.RegisteredClaims`, `Claims.Type`, `Claims.UserID` | `jwtx.Claims[T]`; the subject replaces the user id, `ID` the token id, `SessionID` names the session family; address and provider go in `Custom` if the application wants them |
| `Claims.Metadata`, `Config.MetadataAllowlist` | `jwtx.Claims[T].Custom`, a typed struct |
| `Config`, `NewTokenManager`, `TokenManager` | `jwtx.Issuer`, `jwtx.Verifier`, `jwtx.Config` |
| `Config.AccessTokenTTL`, `Config.Audience`, `Config.Issuer` | `jwtx.Config` (`Lifetime`, `Audience`, `Issuer`), required; one audience |
| `Config.PrivateKey`, `Config.PublicKey`, `Config.SigningKey`, `Config.SigningMethod`, `ErrInvalidKeyConfig` | `jwtx.KeySet` (`NewKeySet`, `RingKeys`); one algorithm per key, with a `kid`: HS256 from the key ring, or ES256, RS256 and EdDSA. The other methods v1 took are gone |
| `Config.RefreshTokenTTL`, `Config.TokenStore`, `ErrTokenStoreRequired`, `RefreshToken`, `TokenManager.RefreshAccessToken`, `TokenManager.RevokeRefreshToken`, `TokenManager.ValidateRefreshToken` | `session` rotation: `Rotating`, `Manager.Refresh`, `Manager.Revoke`. A refresh token is an opaque session token, not a JWT |
| `Config.UserStore`, `ErrUserStoreRequired` | Removed with the user store |
| `ErrInvalidToken`, `ErrUnexpectedTokenType` | `jwtx.ErrInvalidToken` |
| `ErrTokenRevoked`, `TokenManager.RevokeAllUserTokens` | `session.Manager.RevokeSubject` with `LiveSessions`; a bare JWT is not revocable |
| `ParseUnverified` | Removed. Reading unverified claims invites trusting them |
| `TokenManager.GenerateTokenPair`, `TokenPair`, `TokenPair.AccessToken`, `TokenPair.ExpiresAt`, `TokenPair.ExpiresIn`, `TokenPair.RefreshToken`, `TokenPair.TokenType` | `session.Manager.Mint` (refresh token) with `jwtx.Issuer.Issue` (access token) |
| `TokenManager.ValidateAccessToken`, `TokenManager.ValidateToken` | `jwtx.Verifier.Verify`, or `httpmw.NewAccessMiddleware` |

### `auth/oidc`

| v1 symbols | v2 |
| --- | --- |
| `AllowAccountCreation`, `CallbackResult.IsNewUser`, `CallbackResult.User`, `Config.CreatePolicy`, `Config.LinkPolicy`, `Config.UserStore`, `CreatePolicy`, `ErrAccountCreationRefused`, `ErrAccountLinkRequired`, `LinkPolicy`, `UserMetadataKeyProviderSubject` | Removed. The library returns facts; lookup, creation and linking are the application's |
| `AuthURLOptions`, `AuthURLOptions.Provider` | `oidcrp.BeginRequest` |
| `AuthURLOptions.Metadata`, `CallbackResult.Metadata`, `ErrReservedMetadataKey`, `StateMetadataKeyBinding`, `StateMetadataKeyNonce`, `StateMetadataKeyPKCEVerifier`, `StateMetadataPrefix` | `oidcrp.BeginRequest.AppData`, returned on the result and on a provider error |
| `AuthURLOptions.RedirectURL`, `Config.RedirectURL` | `oidcrp.Provider.RedirectURI`, one per provider; none per request |
| `AuthURLOptions.Scopes` | `oidcrp.Provider.Scopes`; none per request |
| `AuthorizationRequest`, `AuthorizationRequest.Binding`, `AuthorizationRequest.State`, `AuthorizationRequest.URL`, `BindingCookieName` | `oidcrp.Begun`: the redirect URL and the binding cookie |
| `CallbackResult`, `CallbackResult.UserInfo`, `Client.HandleCallbackWithBinding` | `Client.Complete`, returning `oidcrp.Result` |
| `CallbackResult.RedirectURL` | `oidcrp.Result.ReturnTo`, a path that `SafeReturnPath` accepts |
| `Client`, `Config`, `NewClient` | `oidcrp.Client`, `oidcrp.New`, `oidcrp.Config` |
| `Client.GetAuthorizationURL`, `Client.HandleCallback`, `StateBindingUnbound` | Removed. Browser binding is mandatory |
| `Client.GetAuthorizationURLWithBinding` | `Client.Begin` |
| `Client.GetProvider`, `Client.ListProviders` | Removed. The application owns its resolver |
| `Config.ClaimAllowlist` | `oidcrp.Provider.Claims`; what it lists is in `Verified.Claims` |
| `Config.HTTPClient`, `DefaultHTTPClient`, `DefaultHTTPTimeout`, `DefaultMaxResponseBytes`, `ErrResponseTooLarge` | `httpx.Client`, the only client `oidcrp.Config.HTTP` takes. `httpx.Config` requires `Timeout`, at most 60 seconds, and `MaxResponseBytes`, at most 32 MiB; an answer over the cap is an infrastructure error. For requests of its own, an application that keeps its transport sets `httpx.DialControl` on the dialer, as the `httpx` contract says; the scheme rule, the redirect rule and the body cap are then its own |
| `Config.Providers`, `Provider` | `oidcrp.Provider` values behind a `ProviderResolver` (`Static`) |
| `Config.StateStore` | `store.FlowStore`, passed per call |
| `DefaultStateTTL` | `oidcrp.Config.FlowTTL`, required, no default |
| `ErrBindingMismatch`, `ErrInvalidState`, `ErrMissingBinding`, `ErrMissingNonce`, `ErrMissingSubject`, `ErrNonceMismatch` | `oidcrp.ErrInvalidCallback`; the reason is in the event |
| `ErrCorruptState`, `ErrStateControlMissing` | An infrastructure error: a flow record that does not decode matches no sentinel |
| `ErrExchangeFailed`, `ErrUserInfoFailed` | `oidcrp.ErrInvalidCallback` when the provider refuses the code (`invalid_grant`, or a word of `Provider.GrantErrors`) or its account does not fit; an infrastructure error when it reports another error for the code, such as `invalid_client`, or does not answer |
| `ErrEmailNotVerified` | Removed. An address the provider does not vouch for is `Verified.UnprovenEmail` |
| `ErrMissingEmail` | Removed. `Verified.Email` is empty when the provider proves none |
| `ErrProviderMisconfigured`, `ErrProviderNotFound` | `Provider.Validate` and `oidcrp.Static` say at start what is wrong. An unknown or invalid provider is `oidcrp.ErrRefused` from `Begin` and `oidcrp.ErrInvalidCallback` from the callback, like any other refusal |
| `Provider.ExtractUserInfo`, `Provider.GetOAuth2Config`, `Provider.GetOIDCProvider`, `Provider.Name` | Removed. A provider is data, not an interface |
| `UserInfo`, `UserInfo.EmailVerified`, `UserInfo.Email`, `UserInfo.Name`, `UserInfo.Picture`, `UserInfo.Provider`, `UserInfo.RawClaims`, `UserInfo.Subject`, `UserInfo.Username` | `oidcrp.Verified`: `Email` when the provider proves the address and `UnprovenEmail` when not, `ProviderID`, `Issuer` and `Subject` as the key of the identity, the rest in `Claims` |

### `auth/totp`

| v1 symbols | v2 |
| --- | --- |
| `Cipher`, `Cipher.Decrypt`, `Cipher.Encrypt`, `Config.Cipher`, `ErrCipherRequired` | `keyring.Ring`, required; secrets are always sealed |
| `Config`, `Manager`, `NewManager` | `totp.Manager`, `totp.New`, `totp.Config` |
| `Config.ActivateOnGenerate`, `Config.AllowLegacyPlaintextSecrets`, `ErrSecretNotEncrypted` | Removed. A secret from `Enrol` is pending until a code proves it, and one from `Import` is enabled; there is no plaintext form |
| `Config.BackupCodeCount`, `DefaultBackupCodeCount` | `recovery.Config.Count`, 8 to 20, required |
| `Config.CredentialStore` | `totp.Store`, passed per call |
| `Config.Issuer` | `totp.Config.Issuer` |
| `Config.ReplayGuard`, `DefaultReplayGuardMaxEntries`, `ErrReplayGuardFull`, `MemoryReplayGuard`, `MemoryReplayGuard.Seen`, `NewMemoryReplayGuard`, `ReplayGuard`, `ReplayGuard.Seen` | `totp.Store.AdvanceStep`: the replay guard is durable and part of the store |
| `DefaultBackupCodeLength` | 16 characters, fixed in `recovery`, in another alphabet |
| `Enrollment`, `EnrollmentConfirmed`, `EnrollmentNone`, `EnrollmentPending`, `LookupEnrollment`, `Manager.IsEnabled`, `Manager.IsPending`, `Secret.Pending` | `totp.Record.State` from `Store.Current` and `Pending` |
| `ErrAlreadyEnabled`, `ErrNotEnabled`, `ErrNotPending`, `ErrPendingConfirmation` | Removed. State is read from the store; a refused code is `ErrInvalidCode` |
| `ErrCodeReused`, `ErrInvalidCode` | `totp.ErrInvalidCode` |
| `ErrCorruptSecret`, `ErrSecretTampered` | A sealed value that does not open is a store fault |
| `Manager.Confirm` | `Manager.Confirm` |
| `Manager.Disable` | `totp.Manager.Remove` |
| `Manager.GenerateCurrentCode` | Removed at run time; `totptest.Code` for tests |
| `Manager.GenerateQRCodeURL`, `Secret.QRCode` | Removed. The application renders `Enrolment.URI` |
| `Manager.GenerateSecret` | `Manager.Enrol` |
| `Manager.RegenerateBackupCodes` | `recovery.Manager.Generate` |
| `Manager.Validate` | `Manager.Verify`, which takes no recovery code |
| `Manager.ValidateBackupCode` | `recovery.Manager.Spend` |
| `Secret`, `Secret.Secret`, `Secret.URL` | `totp.Enrolment` (`Secret`, `URI`) |
| `Secret.BackupCodes` | `recovery.Generated.Codes` |
| `TimeStep` | Removed. 30 seconds is fixed |

### `auth/webauthn`

| v1 symbols | v2 |
| --- | --- |
| `Authenticator`, `Config`, `NewAuthenticator` | `webauthn.RP`, `webauthn.New`, `webauthn.Config` |
| `Authenticator.BeginLogin`, `Authenticator.FinishLogin` | `RP.BeginPasskey`/`FinishPasskey`, or `BeginSecondFactor`/`FinishSecondFactor` |
| `Authenticator.BeginRegistration`, `Authenticator.FinishRegistration` | `RP.BeginRegistration`, `FinishRegistration` |
| `Authenticator.DeleteCredential` | The application's own query, or `Delete` of `sqlstore/webauthnstore` |
| `Authenticator.GetUserCredentials` | `CredentialStore.List` |
| `Config.AuthenticatorAttachment`, `Config.ResidentKey`, `Config.UserVerification` | Removed. Fixed by `CredentialKind` and the ceremony |
| `Config.CredentialStore`, `Config.SessionStore`, `Config.UserStore` | Stores passed per call: `CredentialStore`, `HandleStore`, `store.FlowStore` |
| `Config.RPDisplayName` | `Config.RPName` |
| `Config.RPID`, `Config.RPOrigins`, `Config.Timeout` | `Config.RPID`, `Origins`, `Timeout` (a `time.Duration`) |
| `ErrAuthenticationFailed`, `ErrRegistrationFailed`, `ErrSignCountNotPersisted` | `webauthn.ErrInvalidCredentials`; a failed write is an infrastructure error |
| `ErrCredentialCloned` | `webauthn.ErrCloneSuspected` |
| `ErrCredentialNotFound`, `ErrUserNotFound` | `webauthn.ErrUnknownCredential`, discoverable sign-in only |

### `middleware`

| v1 symbols | v2 |
| --- | --- |
| `BasicAuthConfig`, `BasicAuthConfig.Authenticator`, `BasicAuthConfig.ErrorHandler`, `BasicAuthConfig.Realm`, `BasicAuthMiddleware`, `BasicAuthMiddleware.Middleware`, `NewBasicAuthMiddleware`, `NewBasicAuthMiddlewareWithError` | Removed, and nothing replaces it: sign in once and use a session |
| `ClaimsKey`, `ContextKey`, `SessionDataKey`, `SessionIDKey`, `UserIDKey`, `UserKey`, `WithSessionID`, `WithUserID` | Removed. Typed accessors `httpmw.SessionFrom` and `ClaimsFrom` |
| `CookieExtractor`, `CookieExtractor.Extract`, `CookieExtractor.CookieName` | `httpmw.FromCookie` |
| `CookieWriter`, `CookieWriter.Clear`, `CookieWriter.Write`, `CookieWriter.CookieName`, `CookieWriter.MaxAge`, `CookieWriter.SameSite`, `ErrInvalidCookieConfig`, `NewSecureCookieWriter`, `SecureCookieConfig`, `SecureCookieConfig.CookieName`, `SecureCookieConfig.MaxAge`, `SecureCookieConfig.SameSite`, `SessionTokenWriter`, `SessionTokenWriter.Clear`, `SessionTokenWriter.Write` | `httpmw.Cookie` (`NewCookie`, `Set`, `Clear`, `Read`) and `CookieConfig`; `Set` takes the expiry of the session |
| `CookieWriter.Domain`, `CookieWriter.HttpOnly`, `CookieWriter.Path`, `CookieWriter.Secure`, `SecureCookieConfig.Domain`, `SecureCookieConfig.Path` | Removed. A `__Host-` cookie is Secure, HttpOnly, for one host and on `/` |
| `DefaultErrorHandler`, `ErrForbidden`, `ErrorHandler`, `JWTConfig.ErrorHandler`, `SessionConfig.ErrorHandler` | Removed; the response callbacks of the `httpmw` configs replace it, and authorization is the application's |
| `ErrMissingDependency` | A constructor error |
| `ErrUnauthorized` | The `Unauthorized` handler of the `httpmw` configs |
| `GetClaims` | `httpmw.ClaimsFrom` |
| `GetSessionData`, `GetSessionID`, `GetUserID` | `httpmw.SessionFrom` |
| `GetUser` | Removed with the user store |
| `HeaderExtractor`, `HeaderExtractor.Extract` | `httpmw.Bearer`; a custom header or scheme is an application `Extractor` |
| `HeaderExtractor.HeaderName`, `HeaderExtractor.Scheme` | Removed. `Authorization: Bearer` only |
| `JWTConfig`, `JWTConfig.Extractor`, `JWTConfig.TokenManager`, `JWTMiddleware`, `JWTMiddleware.Middleware`, `NewJWTMiddleware`, `NewJWTMiddlewareWithError` | `httpmw.NewAccessMiddleware` or `NewStatelessAccessMiddleware` |
| `MultiExtractor`, `MultiExtractor.Extract`, `MultiExtractor.Extractors` | An ordered list of `httpmw.Extractor` in the middleware config |
| `NewSessionMiddleware`, `NewSessionMiddlewareWithError`, `SessionConfig`, `SessionConfig.Extractor`, `SessionConfig.SessionManager`, `SessionMiddleware`, `SessionMiddleware.Middleware` | `httpmw.NewSessionMiddleware` |
| `SessionTokenExtractor`, `SessionTokenExtractor.Extract` | `httpmw.Extractor` |

### `provider`

| v1 symbols | v2 |
| --- | --- |
| `BaseOIDCProvider`, `BaseOIDCProvider.ExtractUserInfo`, `BaseOIDCProvider.GetOAuth2Config`, `BaseOIDCProvider.GetOIDCProvider`, `BaseOIDCProvider.HTTPClient`, `BaseOIDCProvider.Name`, `NewOIDCProvider`, `NewOIDCProviderWithClient` | `oidcrp.GenericOIDC(issuer)` and `Provider` |
| `ErrAuthorizedPartyMismatch`, `ErrMissingAuthorizedParty`, `ErrNoIDToken` | `oidcrp.ErrInvalidCallback` |
| `ErrNoUserInfo`, `ErrUserInfoTooLarge`, `MaxUserInfoBytes` | `oidcrp.ErrInvalidCallback`, or an infrastructure error; `httpx.Config.MaxResponseBytes` caps every answer |
| `ErrProviderMisconfigured` | `Provider.Validate` |
| `NewAppleProvider` | Removed, without a preset, and no test here runs against Apple. `oidcrp` refuses an answer by `form_post`, and does not make the signed token that v1 told you to generate as the client secret |
| `NewAuth0Provider`, `NewGitLabProvider`, `NewOktaProvider` | `oidcrp.GenericOIDC(issuer)`; no test here runs against any of the three |
| `NewDiscordProvider`, `NewLinkedInProvider`, `NewSlackProvider` | Removed, without a preset, and no test here runs against any of the three. `oidcrp.GenericOIDC(issuer)` is for a provider that speaks OpenID Connect; for another, see `NewOAuth2Provider` |
| `NewGitHubProvider` | Removed, without a preset: v2.0 has none for GitHub, and nothing here has been tried against GitHub. An application that signs in with GitHub keeps v1 for it, or writes an `oidcrp.Provider` of its own and tests that |
| `NewGoogleProvider` | `oidcrp.Google()` |
| `NewMicrosoftProvider` | `oidcrp.Microsoft()`: work and school accounts, with the issuer checked per tenant |
| `NewOAuth2Provider`, `NewOAuth2ProviderWithClient`, `OAuth2Provider`, `OAuth2Provider.ExtractUserInfo`, `OAuth2Provider.GetOAuth2Config`, `OAuth2Provider.GetOIDCProvider`, `OAuth2Provider.Name` | An `oidcrp.Provider` with `Protocol: oidcrp.OAuth2` and its `Endpoints`. Its user endpoint answers an object with an `id`, its emails endpoint a list of objects with `email`, `primary` and `verified`. An account without an `id` is refused, and a list without exactly one primary entry gives no address |

### `session`

| v1 symbols | v2 |
| --- | --- |
| `Config`, `Manager`, `NewManager` | `session.Manager`, `session.New`, `session.Config` |
| `Config.SessionIDBytes`, `DefaultSessionIDLength` | Fixed: 32 random bytes |
| `Config.SessionTTL`, `CreateSessionRequest.TTL`, `DefaultSessionTTL` | `Config.Lifetime` and `Idle`, required; no per-session lifetime |
| `Config.Store` | `session.Store`, passed per call |
| `CreateSessionRequest`, `CreateSessionRequest.UserID` | `session.MintRequest` |
| `CreateSessionRequest.Email`, `CreateSessionRequest.Metadata`, `CreateSessionRequest.Provider`, `Manager.Update`, `Session.Data` | `session.Attrs`, sealed, and `Manager.SetAttrs` |
| `ErrOrphanedSession`, `ErrRotationRolledBack`, `Manager.Rotate` | A new family per sign-in (`MintRequest.Replaces`) and `Manager.Reauthenticate` |
| `ErrSessionExpired`, `ErrSessionNotFound` | `session.ErrInvalidSession` |
| `ErrSessionSweepFailed` | `RevokeSubject` returns the failure itself |
| `Manager.Create` | `Manager.Mint` |
| `Manager.Delete` | `Manager.Revoke` |
| `Manager.Get`, `Manager.Validate` | `Manager.Verify` |
| `Manager.Refresh` | `Manager.Refresh`, which rotates the token; v1 extended the expiry, which v2 never does |
| `NullSessionLocation`, `NullSessionLocation.ClearSessionID`, `NullSessionLocation.GetSessionID`, `NullSessionLocation.SetSessionID`, `SessionTokenLocation`, `SessionTokenLocation.ClearSessionID`, `SessionTokenLocation.GetSessionID`, `SessionTokenLocation.SetSessionID` | `httpmw.Cookie` and `httpmw.Extractor` |
| `Session`, `Session.ID` | `session.Session` |

### `storage`

| v1 symbols | v2 |
| --- | --- |
| `CredentialStore` | Split into `webauthn.CredentialStore`, `totp.Store`, `recovery.Store`, `token.Store` and the application's password column |
| `CredentialStore.DeleteEmailVerificationToken`, `CredentialStore.DeletePasswordResetToken`, `CredentialStore.StoreEmailVerificationToken`, `CredentialStore.StorePasswordResetToken`, `CredentialStore.ValidateEmailVerificationToken`, `CredentialStore.ValidatePasswordResetToken`, `InMemoryCredentialStore.DeleteEmailVerificationToken`, `InMemoryCredentialStore.DeletePasswordResetToken`, `InMemoryCredentialStore.StoreEmailVerificationToken`, `InMemoryCredentialStore.StorePasswordResetToken`, `InMemoryCredentialStore.ValidateEmailVerificationToken`, `InMemoryCredentialStore.ValidatePasswordResetToken` | `token.Store` |
| `CredentialStore.DeleteTOTPSecret`, `CredentialStore.GetTOTPSecret`, `CredentialStore.StoreTOTPSecret`, `InMemoryCredentialStore.DeleteTOTPSecret`, `InMemoryCredentialStore.GetTOTPSecret`, `InMemoryCredentialStore.StoreTOTPSecret` | `totp.Store` (`Current`, `PutPending`, `Enable`); delete is `totp.Manager.Remove` (`Store.Delete`) |
| `CredentialStore.DeleteWebAuthnCredential`, `CredentialStore.GetWebAuthnCredentials`, `CredentialStore.StoreWebAuthnCredential`, `CredentialStore.UpdateWebAuthnCredential`, `InMemoryCredentialStore.DeleteWebAuthnCredential`, `InMemoryCredentialStore.GetWebAuthnCredentials`, `InMemoryCredentialStore.StoreWebAuthnCredential`, `InMemoryCredentialStore.UpdateWebAuthnCredential` | `webauthn.CredentialStore` (`Insert`, `List`, `RecordAssertion`); delete is `sqlstore/webauthnstore` `CredentialStore.Delete`, or the application's own query on its own table |
| `CredentialStore.GetPasswordHash`, `CredentialStore.StorePasswordHash`, `InMemoryCredentialStore.GetPasswordHash`, `InMemoryCredentialStore.StorePasswordHash` | The application's own column |
| `CredentialStore.UseBackupCode`, `InMemoryCredentialStore.UseBackupCode` | `recovery.Store.Spend` |
| `ErrAlreadyExists` | `store.ErrDuplicate` |
| `ErrBackupCodeUsed`, `ErrExpired`, `ErrInvalidBackupCode`, `ErrTokenRevoked` | Removed. One sentinel per failure in each package |
| `ErrNotFound` | `store.ErrNotFound` |
| `InMemoryCredentialStore`, `NewInMemoryCredentialStore` | The memory stores of `authtest`, one sub-package per contract, for tests only |
| `InMemoryCredentialStore.WebAuthnCounters` | `webauthntest.NewMemoryStore` |
| `InMemoryOIDCStateStore`, `InMemoryOIDCStateStore.DeleteState`, `InMemoryOIDCStateStore.GetState`, `InMemoryOIDCStateStore.StoreState`, `NewInMemoryOIDCStateStore`, `OIDCState`, `OIDCStateStore`, `OIDCStateStore.DeleteState`, `OIDCStateStore.GetState`, `OIDCStateStore.StoreState`, `OIDCState.BindingHash`, `OIDCState.CodeVerifier`, `OIDCState.CreatedAt`, `OIDCState.Metadata`, `OIDCState.Nonce`, `OIDCState.Provider`, `OIDCState.RedirectURL` | `store.FlowStore` and `store.Flow`; memory store in `flowtest` |
| `InMemorySessionStore`, `InMemorySessionStore.CreateSession`, `InMemorySessionStore.DeleteSession`, `InMemorySessionStore.GetSession`, `InMemorySessionStore.RefreshSession`, `InMemorySessionStore.UpdateSession`, `InMemoryTokenStore`, `InMemoryTokenStore.RevokeAllUserTokens`, `InMemoryTokenStore.RevokeRefreshToken`, `InMemoryTokenStore.StoreRefreshToken`, `InMemoryTokenStore.ValidateRefreshToken`, `NewInMemorySessionStore`, `NewInMemoryTokenStore` | `sessiontest.NewMemoryStore` |
| `InMemoryUserStore`, `InMemoryUserStore.CreateUser`, `InMemoryUserStore.DeleteUser`, `InMemoryUserStore.GetUserByEmail`, `InMemoryUserStore.GetUserByID`, `InMemoryUserStore.GetUserByUsername`, `InMemoryUserStore.UpdateUser`, `NewInMemoryUserStore`, `User`, `UserStore`, `UserStore.CreateUser`, `UserStore.DeleteUser`, `UserStore.GetUserByEmail`, `UserStore.GetUserByID`, `UserStore.GetUserByUsername`, `UserStore.UpdateUser`, `User.CreatedAt`, `User.EmailVerified`, `User.Email`, `User.ID`, `User.Metadata`, `User.Name`, `User.ProviderSubject`, `User.Provider`, `User.UpdatedAt`, `User.Username` | Removed. The application owns its user table |
| `SessionData`, `SessionData.CreatedAt`, `SessionData.Email`, `SessionData.ExpiresAt`, `SessionData.Metadata`, `SessionData.Provider`, `SessionData.UserID`, `SessionStore`, `SessionStore.CreateSession`, `SessionStore.DeleteSession`, `SessionStore.GetSession`, `SessionStore.RefreshSession`, `SessionStore.UpdateSession` | `session.Record`, `TokenRow` and `session.Store` |
| `TokenStore`, `TokenStore.RevokeAllUserTokens`, `TokenStore.RevokeRefreshToken`, `TokenStore.StoreRefreshToken`, `TokenStore.ValidateRefreshToken` | `session.Store` and `Rotator` |
| `WebAuthnCounterStore`, `WebAuthnCounterStore.CompareAndSwapWebAuthnCounter` | `webauthn.CredentialStore` (`RecordAssertion`) |
| `WebAuthnCredential`, `WebAuthnCredential.AAGUID`, `WebAuthnCredential.CreatedAt`, `WebAuthnCredential.ID`, `WebAuthnCredential.PublicKey`, `WebAuthnCredential.SignCount`, `WebAuthnCredential.Transports`, `WebAuthnCredential.UserID` | `webauthn.Credential` (`UserID` is `Subject`) |
| `WebAuthnCredential.AttestationType`, `WebAuthnCredential.Metadata` | Removed. Attestation is `none`: the self attestation a client passes through unchanged (`packed`, no certificate, a zero AAGUID) is accepted and dropped, and every other format is refused. The backup flags are typed fields |
| `WebAuthnCredential.UpdatedAt` | `Credential.LastUsedAt` |

<!-- prettier-ignore-end -->
