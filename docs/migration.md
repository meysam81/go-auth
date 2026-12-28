# Migration guide

What an application that uses this library changes when it moves to a newer version.

## Between prereleases

Newest first.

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
  One record that alone is over that is an `*OversizedRecordError` with its id and the token of the next page:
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
| `authtest.NewMemoryFlowStore()`                                                           | `flowtest.NewMemoryStore()`                                                                                                                          |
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

| Before                               | After                           |
| ------------------------------------ | ------------------------------- |
| `Put(ctx, id, f)`                    | `Put(ctx, id, f, now)`          |
| `Take(ctx, id)`                      | `Take(ctx, id, kind, now)`      |
| `authtest.NewMemoryFlowStore(clock)` | `authtest.NewMemoryFlowStore()` |

In your store: drop its clock and compare with `now`; add `AND kind = :kind` to the `UPDATE` of `Take`;
refuse a zero `now` in both methods, and in `Put` an empty id, one over 255 bytes, one that is not UTF-8
or holds NUL, and an empty kind. An id stays held until its flow expires, consumed or not, so purge with
`DELETE FROM flows WHERE expires_at < :now` and no longer delete consumed rows early. A refused `Take`
writes nothing. Run `authtest.FlowStoreSuite`: it checks the two methods. It cannot see your purge, so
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
